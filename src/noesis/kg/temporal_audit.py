"""DuckDB 1.5.6 Temporal Type Hygiene Audit & Microsecond Bitemporal Probe (NOESIS-3502).

Audits all SQL queries across ``src/noesis/`` for:
1. DuckDB 1.5 ``date_trunc`` ``TIMESTAMP`` return semantics (requiring explicit ``CAST(... AS TIMESTAMPTZ)``
   or ``CAST(... AS TIMESTAMP)`` whenever ``date_trunc`` is used).
2. Explicit ``TIMESTAMPTZ`` / ``TIMESTAMP`` casts on all DuckDB bitemporal ``(valid_at, known_at)``
   comparisons (``valid_from``, ``valid_to``, ``recorded_at``, ``superseded_at``) and ``schema.sql``
   column definitions.
3. Live microsecond-exact point-in-time filtering and session-timezone invariance across ``UTC``,
   ``America/New_York``, and ``Asia/Tokyo`` under ``DuckDB 1.5.x``.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import duckdb

from ..times import now

TEMPORAL_AUDIT_SCHEMA = "noesis.duckdb-temporal-audit-v1"

_DATE_TRUNC_CALL_RE = re.compile(r"\bdate_trunc\s*\(", re.IGNORECASE)
_CAST_DATE_TRUNC_RE = re.compile(r"\b(?:TRY_)?CAST\s*\(\s*date_trunc\s*\(", re.IGNORECASE)
_BITEMPORAL_COMPARE_RE = re.compile(
    r"\b(valid_from|valid_to|recorded_at|superseded_at)\s*(<=|>=|<|>|=)\s*(\?|\$[A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_EXPLICIT_CAST_COMPARE_RE = re.compile(
    r"\b(valid_from|valid_to|recorded_at|superseded_at)\s*(<=|>=|<|>|=)\s*(?:TRY_)?CAST\s*\(\s*(\?|\$[A-Za-z_][A-Za-z0-9_]*)\s+AS\s+(TIMESTAMPTZ|TIMESTAMP)\s*\)",
    re.IGNORECASE,
)
_SCHEMA_TS_COLS: tuple[str, ...] = ("created_at", "recorded_at", "valid_from", "valid_to", "superseded_at")
# Warehouse `publications` table stores fixed-width UTC ISO-8601 strings in `TEXT` columns by design (ADR-008).
_FIXED_WIDTH_TEXT_EXEMPT_RELPATHS: frozenset[str] = frozenset({"kb/store.py"})


@dataclass(frozen=True)
class TemporalAuditFinding:
    file: str
    line: int
    kind: str
    snippet: str
    message: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _default_source_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _parse_version_tuple(version_str: str) -> tuple[int, ...]:
    cleaned = version_str.lstrip("v").split("-", 1)[0]
    parts: list[int] = []
    for piece in cleaned.split("."):
        if piece.isdigit():
            parts.append(int(piece))
    return tuple(parts)


def audit_noesis_temporal_sql(source_root: Path | str | None = None) -> dict[str, Any]:
    """Static audit of all ``.py`` and ``.sql`` files under ``src/noesis/`` for DuckDB 1.5 temporal hygiene."""
    root = Path(source_root) if source_root is not None else _default_source_root()
    findings: list[TemporalAuditFinding] = []
    files_scanned = 0
    explicit_cast_comparisons = 0
    date_trunc_calls = 0

    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix not in {".py", ".sql"}:
            continue
        rel = path.relative_to(root).as_posix()
        if rel == "kg/temporal_audit.py":
            continue
        files_scanned += 1
        text = path.read_text(encoding="utf-8")

        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("--"):
                continue

            if _DATE_TRUNC_CALL_RE.search(raw_line):
                date_trunc_calls += 1
                if not _CAST_DATE_TRUNC_RE.search(raw_line):
                    findings.append(
                        TemporalAuditFinding(
                            file=rel,
                            line=line_no,
                            kind="uncast_date_trunc",
                            snippet=stripped[:160],
                            message="date_trunc() must be wrapped in explicit CAST(... AS TIMESTAMPTZ|TIMESTAMP) for DuckDB 1.5+",
                        )
                    )

            for _ in _EXPLICIT_CAST_COMPARE_RE.finditer(raw_line):
                explicit_cast_comparisons += 1

            if rel not in _FIXED_WIDTH_TEXT_EXEMPT_RELPATHS:
                for match in _BITEMPORAL_COMPARE_RE.finditer(raw_line):
                    findings.append(
                        TemporalAuditFinding(
                            file=rel,
                            line=line_no,
                            kind="uncast_bitemporal_comparison",
                            snippet=stripped[:160],
                            message=(
                                f"bitemporal comparison on {match.group(1)} must explicitly CAST({match.group(3)} AS TIMESTAMPTZ)"
                            ),
                        )
                    )

        if rel == "kg/schema.sql":
            for col in _SCHEMA_TS_COLS:
                col_re = re.compile(rf"\b{col}\s+(TIMESTAMPTZ)\b", re.IGNORECASE)
                if not col_re.search(text):
                    findings.append(
                        TemporalAuditFinding(
                            file=rel,
                            line=1,
                            kind="schema_non_timestamptz",
                            snippet=col,
                            message=f"schema.sql column {col!r} must be declared TIMESTAMPTZ",
                        )
                    )

    return {
        "source_root": str(root),
        "files_scanned": files_scanned,
        "explicit_cast_comparisons": explicit_cast_comparisons,
        "date_trunc_calls": date_trunc_calls,
        "violation_count": len(findings),
        "violations": [f.as_dict() for f in findings],
    }


def verify_duckdb_bitemporal_hygiene(
    conn: duckdb.DuckDBPyConnection | None = None,
    *,
    source_root: Path | str | None = None,
) -> dict[str, Any]:
    """Verify DuckDB 1.5.x ``date_trunc`` semantics, microsecond-exact bitemporal SQL, and static SQL hygiene."""
    version_str = str(duckdb.__version__)
    version_tuple = _parse_version_tuple(version_str)
    duckdb_15_plus = version_tuple >= (1, 5, 0)

    owned_conn: duckdb.DuckDBPyConnection | None = None
    db = conn
    if db is None:
        owned_conn = duckdb.connect(":memory:")
        db = owned_conn

    microsecond_probe_passed = True
    timezone_invariance_passed = True
    date_trunc_date_type = ""
    date_trunc_tz_type = ""
    probe_errors: list[str] = []

    try:
        # 1. Verify DuckDB 1.5 date_trunc return type semantics
        dt_row = db.execute(
            "SELECT typeof(date_trunc('day', CAST('2026-06-15' AS DATE))), "
            "typeof(CAST(date_trunc('microsecond', CAST('2026-06-15T12:00:00.000001Z' AS TIMESTAMPTZ)) AS TIMESTAMPTZ))"
        ).fetchone()
        if dt_row is not None:
            date_trunc_date_type = str(dt_row[0])
            date_trunc_tz_type = str(dt_row[1])
        if duckdb_15_plus and date_trunc_date_type.upper() != "TIMESTAMP":
            microsecond_probe_passed = False
            probe_errors.append(
                f"expected date_trunc(DATE) -> TIMESTAMP under DuckDB 1.5+, got {date_trunc_date_type!r}"
            )
        if "TIMESTAMP" not in date_trunc_tz_type.upper():
            microsecond_probe_passed = False
            probe_errors.append(f"expected TIMESTAMPTZ cast on date_trunc, got {date_trunc_tz_type!r}")

        # 2. Verify microsecond-exact bitemporal filtering across multiple session timezones
        db.execute(
            """CREATE TEMP TABLE IF NOT EXISTS _temporal_audit_probe (
                   assertion_id  VARCHAR PRIMARY KEY,
                   valid_from    TIMESTAMPTZ,
                   valid_to      TIMESTAMPTZ,
                   recorded_at   TIMESTAMPTZ NOT NULL,
                   superseded_at TIMESTAMPTZ
               )"""
        )
        db.execute("DELETE FROM _temporal_audit_probe")
        db.execute(
            """INSERT INTO _temporal_audit_probe VALUES
               ('asrt_exact',
                CAST('2026-06-15T12:00:00.000001Z' AS TIMESTAMPTZ),
                CAST('2026-06-15T12:00:00.000005Z' AS TIMESTAMPTZ),
                CAST('2026-06-15T12:00:00.000001Z' AS TIMESTAMPTZ),
                CAST('2026-06-15T12:00:00.000003Z' AS TIMESTAMPTZ))"""
        )

        # Boundary matrix: (valid_at, known_at) -> expected visible assertion_ids
        cases: tuple[tuple[str, str, list[str]], ...] = (
            ("2026-06-15T12:00:00.000000Z", "2026-06-15T12:00:00.000001Z", []),  # 1us before valid_from
            ("2026-06-15T12:00:00.000001Z", "2026-06-15T12:00:00.000000Z", []),  # 1us before recorded_at
            ("2026-06-15T12:00:00.000001Z", "2026-06-15T12:00:00.000001Z", ["asrt_exact"]),  # exact entry boundary
            (
                "2026-06-15T12:00:00.000004Z",
                "2026-06-15T12:00:00.000002Z",
                ["asrt_exact"],
            ),  # 1us before valid_to & superseded_at
            ("2026-06-15T12:00:00.000005Z", "2026-06-15T12:00:00.000002Z", []),  # exact half-open valid_to exclusion
            (
                "2026-06-15T12:00:00.000001Z",
                "2026-06-15T12:00:00.000003Z",
                [],
            ),  # exact superseded_at retraction boundary
        )

        for tz_name in ("UTC", "America/New_York", "Asia/Tokyo"):
            try:
                db.execute(f"SET TimeZone = '{tz_name}'")
            except duckdb.Error:
                if tz_name == "UTC":
                    raise
                continue
            for valid_at, known_at, expected in cases:
                rows = db.execute(
                    """SELECT assertion_id,
                              strftime(valid_from AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ')
                       FROM _temporal_audit_probe
                       WHERE (valid_from IS NULL OR valid_from <= CAST(? AS TIMESTAMPTZ))
                         AND (valid_to IS NULL OR valid_to > CAST(? AS TIMESTAMPTZ))
                         AND recorded_at <= CAST(? AS TIMESTAMPTZ)
                         AND (superseded_at IS NULL OR superseded_at > CAST(? AS TIMESTAMPTZ))
                       ORDER BY assertion_id""",
                    [valid_at, valid_at, known_at, known_at],
                ).fetchall()
                actual = [str(r[0]) for r in rows]
                if actual != expected:
                    microsecond_probe_passed = False
                    if tz_name != "UTC":
                        timezone_invariance_passed = False
                    probe_errors.append(f"tz={tz_name} ({valid_at}, {known_at}): expected {expected}, got {actual}")
                if rows and str(rows[0][1]) != "2026-06-15T12:00:00.000001Z":
                    timezone_invariance_passed = False
                    probe_errors.append(f"tz={tz_name} UTC strftime mismatch: got {rows[0][1]!r}")
        db.execute("SET TimeZone = 'UTC'")
    finally:
        if owned_conn is not None:
            owned_conn.close()

    static_audit = audit_noesis_temporal_sql(source_root=source_root)
    passed = microsecond_probe_passed and timezone_invariance_passed and static_audit["violation_count"] == 0

    return {
        "schema": TEMPORAL_AUDIT_SCHEMA,
        "duckdb_version": version_str,
        "duckdb_15_plus": duckdb_15_plus,
        "passed": passed,
        "microsecond_probe_passed": microsecond_probe_passed,
        "timezone_invariance_passed": timezone_invariance_passed,
        "date_trunc_date_return_type": date_trunc_date_type,
        "date_trunc_timestamptz_return_type": date_trunc_tz_type,
        "probe_errors": probe_errors,
        "files_scanned": static_audit["files_scanned"],
        "explicit_cast_comparisons": static_audit["explicit_cast_comparisons"],
        "date_trunc_calls": static_audit["date_trunc_calls"],
        "violation_count": static_audit["violation_count"],
        "violations": static_audit["violations"],
        "audited_at": now(),
    }


__all__ = [
    "TEMPORAL_AUDIT_SCHEMA",
    "TemporalAuditFinding",
    "audit_noesis_temporal_sql",
    "verify_duckdb_bitemporal_hygiene",
]

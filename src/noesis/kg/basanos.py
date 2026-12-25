"""ADR-0015 Basanos Noesis Seams: Air-Gapped Audit KB & Spec-Claim Crosswalk (BASANOS-214, BASANOS-224).

Implements:
- ``BASANOS-214`` (``init_audit_kb``): initializes an isolated ``engagement_airgap`` Knowledge Base
  (``kb_audit_<engagement_id>.duckdb``, ``custody_class="engagement_airgap"``, ``live_network=False``),
  ingesting target RFCs, ADRs, whitepapers, and OpenAPI specs with exact ``INV-01`` UTF-8 SHA-256
  character spans, failing closed with ``custody_lattice_violation`` on any live network egress or
  Public garden export attempt.
- ``BASANOS-224`` (``spec_claim_crosswalk``): matches normative specification clauses
  (``MUST``/``SHALL``/numeric bounds/expiry constants/invariants) stored in an ``engagement_airgap``
  KB against ``p1`` code symbols, verifying exact ``INV-01`` UTF-8 SHA-256 spans and flagging
  quantitative discrepancies (e.g., spec *"tokens expire after 72h"* vs. code ``86400 * 7``).
"""

from __future__ import annotations

import ast
import contextlib
import math
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..errors import NoesisError
from ..kb.text import normalise, sentences, sha256
from ..packs.d005_triage import triage_reachable_cves
from ..times import now
from ..verifier.spans import check_span
from .federation import (
    CustodyLatticeViolation,
    check_live_network_allowed,
    check_public_garden_export_allowed,
)
from .registry import (
    AssertionInput,
    EntityInput,
    EvidenceSpanInput,
    KbFederationConfig,
    KbManifest,
    KbPolicyConfig,
    KbRecord,
    KbRegistry,
)

AUDIT_KB_SCHEMA = "noesis.audit-kb-v1"
SPEC_CROSSWALK_SCHEMA = "noesis.spec-claim-crosswalk-v1"

_ENGAGEMENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,53}$")
_AUDIT_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS audit_spec_documents (
    doc_id        VARCHAR PRIMARY KEY,
    source_path   VARCHAR NOT NULL,
    doc_kind      VARCHAR NOT NULL,
    title         VARCHAR NOT NULL,
    doc_sha256    CHAR(64) NOT NULL,
    char_count    BIGINT NOT NULL,
    byte_count    BIGINT NOT NULL,
    body          VARCHAR NOT NULL,
    ingested_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_spec_spans (
    span_id           VARCHAR PRIMARY KEY,
    doc_id            VARCHAR NOT NULL,
    source_path       VARCHAR NOT NULL,
    doc_kind          VARCHAR NOT NULL,
    doc_sha256        CHAR(64) NOT NULL,
    start_char        BIGINT NOT NULL,
    end_char          BIGINT NOT NULL,
    quote             VARCHAR NOT NULL,
    quote_sha256      CHAR(64) NOT NULL,
    clause_kind       VARCHAR NOT NULL,
    normative_level   VARCHAR,
    comparator        VARCHAR,
    spec_value        DOUBLE,
    spec_unit         VARCHAR,
    canonical_value   DOUBLE,
    canonical_unit    VARCHAR,
    dimension         VARCHAR
);
"""

_NORMATIVE_STRONG_RE = re.compile(
    r"\b(MUST\s+NOT|SHALL\s+NOT|MAY\s+NOT|MUST|SHALL|REQUIRED|NEVER|ALWAYS|FORBIDDEN|PROHIBITED|INVARIANT)\b"
)
_NORMATIVE_SOFT_RE = re.compile(
    r"\b(must\s+not|shall\s+not|should\s+not|must|shall|should|never|always|invariant|"
    r"expire[sd]?|expir(?:y|ation)|ttl|timeout|valid\s+for|at\s+most|at\s+least|"
    r"no\s+more\s+than|no\s+less\s+than|cannot\s+exceed|exceed(?:s|ing)?|maximum|minimum|capped\s+at)\b",
    re.IGNORECASE,
)

_DURATION_UNIT_SECONDS: Mapping[str, tuple[str, float]] = {
    "ns": ("ns", 1e-9),
    "nsec": ("ns", 1e-9),
    "nanosecond": ("ns", 1e-9),
    "nanoseconds": ("ns", 1e-9),
    "us": ("us", 1e-6),
    "usec": ("us", 1e-6),
    "microsecond": ("us", 1e-6),
    "microseconds": ("us", 1e-6),
    "ms": ("ms", 1e-3),
    "msec": ("ms", 1e-3),
    "millisecond": ("ms", 1e-3),
    "milliseconds": ("ms", 1e-3),
    "s": ("s", 1.0),
    "sec": ("s", 1.0),
    "secs": ("s", 1.0),
    "second": ("s", 1.0),
    "seconds": ("s", 1.0),
    "m": ("min", 60.0),
    "min": ("min", 60.0),
    "mins": ("min", 60.0),
    "minute": ("min", 60.0),
    "minutes": ("min", 60.0),
    "h": ("h", 3600.0),
    "hr": ("h", 3600.0),
    "hrs": ("h", 3600.0),
    "hour": ("h", 3600.0),
    "hours": ("h", 3600.0),
    "d": ("d", 86400.0),
    "day": ("d", 86400.0),
    "days": ("d", 86400.0),
    "w": ("w", 604800.0),
    "wk": ("w", 604800.0),
    "wks": ("w", 604800.0),
    "week": ("w", 604800.0),
    "weeks": ("w", 604800.0),
}

_SIZE_UNIT_BYTES: Mapping[str, tuple[str, float]] = {
    "b": ("B", 1.0),
    "byte": ("B", 1.0),
    "bytes": ("B", 1.0),
    "kb": ("KB", 1000.0),
    "kib": ("KiB", 1024.0),
    "mb": ("MB", 1_000_000.0),
    "mib": ("MiB", 1024.0 * 1024.0),
    "gb": ("GB", 1_000_000_000.0),
    "gib": ("GiB", 1024.0 * 1024.0 * 1024.0),
}

_DURATION_RE = re.compile(
    r"(?<![A-Za-z0-9_])(\d+(?:_\d+)*(?:\.\d+)?)\s*"
    r"(milliseconds?|msec|ms|microseconds?|usec|us|nanoseconds?|nsec|ns|"
    r"seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|wks?|[smhdw])\b",
    re.IGNORECASE,
)
_SIZE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(\d+(?:_\d+)*(?:\.\d+)?)\s*(GiB|MiB|KiB|GB|MB|KB|bytes?|B)\b",
    re.IGNORECASE,
)
_RATE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(\d+(?:_\d+)*(?:\.\d+)?)\s*(%|(?:percent|bps|basis\s+points?)\b)",
    re.IGNORECASE,
)
_BOUND_NUM_RE = re.compile(
    r"(?:at\s+most|at\s+least|no\s+more\s+than|no\s+less\s+than|less\s+than|greater\s+than|"
    r"not\s+exceed|cannot\s+exceed|exceed(?:s|ing)?|max(?:imum)?(?:\s+of)?|min(?:imum)?(?:\s+of)?|"
    r"capped\s+at|within|after|for|<=|>=|<|>|=)\s*(\d+(?:_\d+)*(?:\.\d+)?)\b",
    re.IGNORECASE,
)
_OPENAPI_FIELD_RE = re.compile(
    r'^(\s*(?:"?(?:description|summary|maximum|minimum|maxLength|minLength|x-[a-zA-Z0-9_-]+)"?)\s*:\s*.+?)\s*$',
    re.MULTILINE,
)

_RUST_NUM_SUFFIX_RE = re.compile(r"\b(\d+(?:_\d+)*)_?(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|f32|f64)\b")
_RUST_DURATION_RE = re.compile(
    r"Duration::from_(secs|millis|micros|nanos|hours|mins|days)\s*\(([^()]+)\)",
    re.IGNORECASE,
)
_PY_TIMEDELTA_RE = re.compile(
    r"timedelta\s*\(\s*(weeks|days|hours|minutes|seconds|milliseconds)\s*=\s*([^)]+)\)",
    re.IGNORECASE,
)
_SOL_DURATION_RE = re.compile(
    r"^\s*(.+?)\s+(seconds|minutes|hours|days|weeks)\s*$",
    re.IGNORECASE,
)
_GO_DURATION_RE = re.compile(r"^\s*(.+?)\s*\*\s*time\.(Nanosecond|Microsecond|Millisecond|Second|Minute|Hour)\s*$")

_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "can",
        "do",
        "for",
        "from",
        "has",
        "have",
        "if",
        "in",
        "into",
        "is",
        "it",
        "its",
        "may",
        "must",
        "no",
        "not",
        "of",
        "on",
        "or",
        "per",
        "shall",
        "should",
        "that",
        "the",
        "their",
        "this",
        "to",
        "under",
        "was",
        "when",
        "where",
        "which",
        "will",
        "with",
        "after",
        "before",
        "within",
        "more",
        "less",
        "than",
        "most",
        "least",
        "const",
        "pub",
        "static",
        "let",
        "var",
        "def",
        "fn",
        "function",
        "int",
        "uint",
        "uint256",
        "u64",
        "u32",
        "i64",
        "usize",
        "str",
        "string",
        "bool",
        "seconds",
        "second",
        "secs",
        "sec",
        "hours",
        "hour",
        "days",
        "day",
        "minutes",
        "minute",
        "millis",
        "ms",
        "bytes",
        "byte",
    }
)

_CONCEPT_MAP: Mapping[str, frozenset[str]] = {
    "expiry_duration": frozenset(
        {"expir", "ttl", "lifetime", "timeout", "max_age", "age", "valid", "window", "lease", "duration", "inactiv"}
    ),
    "token": frozenset({"token", "jwt", "bearer", "session", "credential", "cookie", "refresh"}),
    "upper_bound": frozenset({"max", "maximum", "limit", "cap", "exceed", "ceiling", "upper", "bound"}),
    "lower_bound": frozenset({"min", "minimum", "floor", "lower", "quorum", "threshold"}),
    "size_bytes": frozenset({"size", "bytes", "length", "len", "buffer", "spill", "payload", "body", "chunk"}),
    "rate_bps": frozenset({"fee", "slippage", "rate", "bps", "percent", "pct", "ratio", "commission", "discount"}),
    "retry": frozenset({"retry", "retries", "attempt", "attempts", "backoff"}),
    "auth_guard": frozenset({"auth", "admin", "owner", "role", "guard", "permission", "scope", "signature", "signer"}),
    "batch": frozenset({"batch", "queue", "pool", "slot", "conn", "connection", "worker"}),
    "password": frozenset({"password", "passwd", "passphrase", "secret", "key"}),
}


@dataclass(frozen=True)
class SpecDocumentRecord:
    doc_id: str
    source_path: str
    doc_kind: str
    title: str
    doc_sha256: str
    char_count: int
    byte_count: int
    span_count: int
    normative_span_count: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SpecClauseSpan:
    span_id: str
    doc_id: str
    source_path: str
    doc_kind: str
    doc_sha256: str
    start_char: int
    end_char: int
    quote: str
    quote_sha256: str
    clause_kind: str
    normative_level: str | None = None
    comparator: str | None = None
    spec_value: float | None = None
    spec_unit: str | None = None
    canonical_value: float | None = None
    canonical_unit: str | None = None
    dimension: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CodeSymbol:
    symbol_id: str
    name: str
    kind: str = "const"
    file: str = ""
    line: int | None = None
    value: Any = None
    unit: str | None = None
    signature: str = ""
    doc: str = ""


def _normalize_engagement_kb_id(engagement_id: str) -> tuple[str, str]:
    raw = engagement_id.strip()
    if not raw or not _ENGAGEMENT_ID_RE.fullmatch(raw):
        raise NoesisError(
            "invalid_engagement_id",
            f"engagement_id {engagement_id!r} must match [A-Za-z0-9][A-Za-z0-9_-]{{0,53}}",
        )
    slug = raw.lower()
    if slug.startswith("kb_audit_"):
        return slug[len("kb_audit_") :], slug
    return slug, f"kb_audit_{slug}"


def _classify_doc_kind(path: Path, body: str) -> str:
    name_low = path.name.lower()
    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml", ".json") and (
        "openapi" in name_low
        or "swagger" in name_low
        or re.search(r'"?openapi"?\s*:', body[:2000], re.IGNORECASE)
        or re.search(r'"?swagger"?\s*:', body[:2000], re.IGNORECASE)
    ):
        return "openapi"
    if "adr" in name_low or re.search(r"\bADR[-_ ]?\d+\b", body[:1500]):
        return "adr"
    if "rfc" in name_low or re.search(r"\bRFC[- ]?\d+\b", body[:1500]):
        return "rfc"
    if "whitepaper" in name_low or "white paper" in body[:1500].lower():
        return "whitepaper"
    return "spec"


def _extract_title(path: Path, body: str) -> str:
    for line in body.splitlines()[:25]:
        stripped = line.strip()
        if stripped.startswith("#"):
            title = stripped.lstrip("#").strip()
            if title:
                return title[:160]
        m = re.match(r'^"?title"?\s*:\s*["\']?([^"\'\n]+)["\']?\s*$', stripped)
        if m:
            return m.group(1).strip()[:160]
    return path.stem


def _detect_comparator(text: str) -> str:
    low = text.lower()
    if any(
        phrase in low
        for phrase in (
            "must not exceed",
            "shall not exceed",
            "cannot exceed",
            "no more than",
            "at most",
            "maximum",
            "max ",
            "capped at",
            "within ",
            "no later than",
            "<=",
        )
    ):
        return "<="
    if any(phrase in low for phrase in ("less than", "below ", "under ", "< ")):
        return "<"
    if any(
        phrase in low for phrase in ("at least", "no less than", "minimum", "min ", "no fewer than", "must be >=", ">=")
    ):
        return ">="
    if any(phrase in low for phrase in ("greater than", "more than", "above ", "exceeds ", "> ")):
        return ">"
    return "=="


def _extract_quantity_from_clause(
    text: str,
) -> tuple[float | None, str | None, float | None, str | None, str | None]:
    """Return ``(value, unit, canonical_value, canonical_unit, dimension)`` from a spec clause."""
    m_dur = _DURATION_RE.search(text)
    if m_dur:
        raw_num = float(m_dur.group(1).replace("_", ""))
        raw_unit = m_dur.group(2).lower()
        # Avoid interpreting single-letter 'm' as minutes unless duration words exist in clause
        if raw_unit != "m" or re.search(
            r"\b(expir|ttl|timeout|delay|window|duration|interval|within|after|valid|every|age|lease|minute)\b",
            text,
            re.IGNORECASE,
        ):
            norm_unit, mult = _DURATION_UNIT_SECONDS[raw_unit]
            return raw_num, norm_unit, raw_num * mult, "s", "duration"

    m_size = _SIZE_RE.search(text)
    if m_size:
        raw_num = float(m_size.group(1).replace("_", ""))
        raw_unit = m_size.group(2).lower()
        norm_unit, mult = _SIZE_UNIT_BYTES[raw_unit]
        return raw_num, norm_unit, raw_num * mult, "B", "size"

    m_rate = _RATE_RE.search(text)
    if m_rate:
        raw_num = float(m_rate.group(1).replace("_", ""))
        raw_unit = m_rate.group(2).lower()
        if raw_unit in ("%", "percent"):
            return raw_num, "%", raw_num * 100.0, "bps", "rate"
        return raw_num, "bps", raw_num, "bps", "rate"

    m_num = _BOUND_NUM_RE.search(text)
    if m_num:
        raw_num = float(m_num.group(1).replace("_", ""))
        return raw_num, "count", raw_num, "count", "count"

    return None, None, None, None, None


def _extract_spec_spans(
    doc_id: str, source_path: str, doc_kind: str, doc_sha256: str, body: str
) -> list[SpecClauseSpan]:
    raw_candidates: list[tuple[int, int, str]] = []
    seen_ranges: set[tuple[int, int]] = set()

    if doc_kind == "openapi":
        for match in _OPENAPI_FIELD_RE.finditer(body):
            s, e = match.start(1), match.end(1)
            while s < e and body[s].isspace():
                s += 1
            while e > s and body[e - 1].isspace():
                e -= 1
            if s < e and (s, e) not in seen_ranges:
                seen_ranges.add((s, e))
                raw_candidates.append((s, e, body[s:e]))

    for sp in sentences(body):
        if (sp.start, sp.end) not in seen_ranges:
            seen_ranges.add((sp.start, sp.end))
            raw_candidates.append((sp.start, sp.end, sp.text))

    raw_candidates.sort(key=lambda item: (item[0], item[1]))
    extracted: list[SpecClauseSpan] = []

    for idx, (start_char, end_char, quote) in enumerate(raw_candidates):
        quote_digest = sha256(quote)
        # Fail-closed INV-01 verification before persisting any span
        check_span(body, doc_sha256, start_char, end_char, quote_digest)

        strong = _NORMATIVE_STRONG_RE.search(quote)
        soft = _NORMATIVE_SOFT_RE.search(quote) if strong is None else None
        spec_val, spec_unit, canon_val, canon_unit, dim = _extract_quantity_from_clause(quote)

        normative_level: str | None = None
        if strong:
            normative_level = re.sub(r"\s+", " ", strong.group(1)).upper()
        elif soft:
            normative_level = re.sub(r"\s+", " ", soft.group(1)).upper()

        if strong or (soft and spec_val is not None) or (spec_val is not None and dim in ("duration", "size", "rate")):
            clause_kind = "normative_bound" if spec_val is not None else "normative_invariant"
            comparator = _detect_comparator(quote) if spec_val is not None else None
        elif soft:
            clause_kind = "normative_guidance"
            comparator = None
        else:
            clause_kind = "descriptive"
            comparator = None

        extracted.append(
            SpecClauseSpan(
                span_id=f"{doc_id}:s{idx:04d}",
                doc_id=doc_id,
                source_path=source_path,
                doc_kind=doc_kind,
                doc_sha256=doc_sha256,
                start_char=start_char,
                end_char=end_char,
                quote=quote,
                quote_sha256=quote_digest,
                clause_kind=clause_kind,
                normative_level=normative_level,
                comparator=comparator,
                spec_value=spec_val,
                spec_unit=spec_unit,
                canonical_value=canon_val,
                canonical_unit=canon_unit,
                dimension=dim,
            )
        )
    return extracted


class AuditKb:
    """Handle to an isolated ``engagement_airgap`` audit Knowledge Base (``kb_audit_<id>.duckdb``)."""

    def __init__(
        self,
        engagement_id: str,
        registry: KbRegistry,
        record: KbRecord,
        documents: Sequence[SpecDocumentRecord] = (),
        clauses: Sequence[SpecClauseSpan] = (),
    ) -> None:
        self.engagement_id = engagement_id
        self.registry = registry
        self.record = record
        self.documents: tuple[SpecDocumentRecord, ...] = tuple(documents)
        self.clauses: tuple[SpecClauseSpan, ...] = tuple(clauses)

    @property
    def kb_id(self) -> str:
        return self.record.manifest.kb_id

    @property
    def manifest(self) -> KbManifest:
        return self.record.manifest

    @property
    def custody_class(self) -> str:
        return self.record.manifest.custody_class

    @property
    def live_network(self) -> bool:
        return self.record.manifest.policy.allow_live_network

    @property
    def allow_live_network(self) -> bool:
        return self.record.manifest.policy.allow_live_network

    @property
    def allow_public_garden_export(self) -> bool:
        return self.record.manifest.policy.allow_public_garden_export

    @property
    def db_path(self) -> Path:
        return self.record.db_path

    @property
    def manifest_path(self) -> Path:
        return self.record.manifest_path

    @property
    def capture_root(self) -> Path:
        return self.record.capture_root

    def assert_live_network_allowed(self, destination: str | None = None) -> None:
        check_live_network_allowed(self.manifest, destination=destination)

    def request_network_egress(self, url: str) -> None:
        """Attempt live network egress from this audit KB; always fails closed with ``custody_lattice_violation``."""
        check_live_network_allowed(self.manifest, destination=url)

    def assert_public_garden_export_allowed(self, destination: str | Path | None = None) -> None:
        check_public_garden_export_allowed(self.manifest, destination=str(destination) if destination else None)

    def export_public_garden(self, output_path: str | Path) -> dict[str, Any]:
        """Attempt Public garden export from this audit KB; always fails closed with ``custody_lattice_violation``."""
        check_public_garden_export_allowed(self.manifest, destination=str(output_path))
        return self.registry.kb_export_snapshot(self.kb_id, Path(output_path), public_garden=True)

    def load_documents(self) -> dict[str, str]:
        """Return ``{doc_sha256: body}`` from ``audit_spec_documents``."""
        with self.registry.open_store(self.kb_id, read_only=True) as store:
            rows = store.fetchall("SELECT doc_sha256, body FROM audit_spec_documents")
        return {str(row[0]): str(row[1]) for row in rows}

    def load_clauses(self, *, normative_only: bool = True) -> list[SpecClauseSpan]:
        with self.registry.open_store(self.kb_id, read_only=True) as store:
            if normative_only:
                rows = store.fetchall(
                    """SELECT span_id, doc_id, source_path, doc_kind, doc_sha256, start_char, end_char,
                              quote, quote_sha256, clause_kind, normative_level, comparator,
                              spec_value, spec_unit, canonical_value, canonical_unit, dimension
                       FROM audit_spec_spans
                       WHERE clause_kind != 'descriptive'
                       ORDER BY doc_id, start_char, end_char"""
                )
            else:
                rows = store.fetchall(
                    """SELECT span_id, doc_id, source_path, doc_kind, doc_sha256, start_char, end_char,
                              quote, quote_sha256, clause_kind, normative_level, comparator,
                              spec_value, spec_unit, canonical_value, canonical_unit, dimension
                       FROM audit_spec_spans
                       ORDER BY doc_id, start_char, end_char"""
                )
        return [
            SpecClauseSpan(
                span_id=str(r[0]),
                doc_id=str(r[1]),
                source_path=str(r[2]),
                doc_kind=str(r[3]),
                doc_sha256=str(r[4]),
                start_char=int(r[5]),
                end_char=int(r[6]),
                quote=str(r[7]),
                quote_sha256=str(r[8]),
                clause_kind=str(r[9]),
                normative_level=str(r[10]) if r[10] is not None else None,
                comparator=str(r[11]) if r[11] is not None else None,
                spec_value=float(r[12]) if r[12] is not None else None,
                spec_unit=str(r[13]) if r[13] is not None else None,
                canonical_value=float(r[14]) if r[14] is not None else None,
                canonical_unit=str(r[15]) if r[15] is not None else None,
                dimension=str(r[16]) if r[16] is not None else None,
            )
            for r in rows
        ]

    def verify_span(self, doc_sha256: str, start_char: int, end_char: int, quote_sha256: str) -> str:
        """Verify an ``INV-01`` span against both the DuckDB document body and the captured file on disk."""
        docs = self.load_documents()
        if doc_sha256 not in docs:
            raise NoesisError("unknown_document", f"document {doc_sha256} is not in {self.kb_id}")
        body = docs[doc_sha256]
        quote = check_span(body, doc_sha256, start_char, end_char, quote_sha256)
        capture_file = self.capture_root / f"{doc_sha256}.txt"
        if capture_file.is_file():
            disk_body = capture_file.read_text(encoding="utf-8")
            check_span(disk_body, doc_sha256, start_char, end_char, quote_sha256)
        return quote

    @classmethod
    def open(cls, registry: KbRegistry, kb_id: str) -> AuditKb:
        record = registry.kb_get(kb_id)
        if record.manifest.custody_class != "engagement_airgap":
            raise CustodyLatticeViolation.for_action(
                record.manifest,
                "open_audit_kb",
                f"expected custody_class='engagement_airgap', got {record.manifest.custody_class!r}",
            )
        engagement_id = kb_id[len("kb_audit_") :] if kb_id.startswith("kb_audit_") else kb_id
        with registry.open_store(kb_id, read_only=True) as store:
            tables = {
                str(r[0])
                for r in store.fetchall("SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'")
            }
            docs: list[SpecDocumentRecord] = []
            clauses: list[SpecClauseSpan] = []
            if "audit_spec_documents" in tables and "audit_spec_spans" in tables:
                doc_rows = store.fetchall(
                    """SELECT d.doc_id, d.source_path, d.doc_kind, d.title, d.doc_sha256, d.char_count, d.byte_count,
                              count(s.span_id),
                              sum(CASE WHEN s.clause_kind != 'descriptive' THEN 1 ELSE 0 END)
                       FROM audit_spec_documents d
                       LEFT JOIN audit_spec_spans s ON s.doc_id = d.doc_id
                       GROUP BY d.doc_id, d.source_path, d.doc_kind, d.title, d.doc_sha256, d.char_count, d.byte_count
                       ORDER BY d.doc_id"""
                )
                for row in doc_rows:
                    docs.append(
                        SpecDocumentRecord(
                            doc_id=str(row[0]),
                            source_path=str(row[1]),
                            doc_kind=str(row[2]),
                            title=str(row[3]),
                            doc_sha256=str(row[4]),
                            char_count=int(row[5]),
                            byte_count=int(row[6]),
                            span_count=int(row[7] or 0),
                            normative_span_count=int(row[8] or 0),
                        )
                    )
        instance = cls(engagement_id=engagement_id, registry=registry, record=record, documents=docs)
        if "audit_spec_spans" in tables:
            clauses = instance.load_clauses(normative_only=False)
            instance = cls(
                engagement_id=engagement_id,
                registry=registry,
                record=record,
                documents=docs,
                clauses=clauses,
            )
        return instance

    def as_dict(self) -> dict[str, Any]:
        normative_count = sum(1 for c in self.clauses if c.clause_kind != "descriptive")
        return {
            "schema": AUDIT_KB_SCHEMA,
            "engagement_id": self.engagement_id,
            "kb_id": self.kb_id,
            "custody_class": self.custody_class,
            "live_network": self.live_network,
            "allow_live_network": self.allow_live_network,
            "allow_public_garden_export": self.allow_public_garden_export,
            "db_path": str(self.db_path),
            "manifest_path": str(self.manifest_path),
            "capture_root": str(self.capture_root),
            "manifest_sha256": self.manifest.sha256(),
            "document_count": len(self.documents),
            "span_count": len(self.clauses),
            "normative_clause_count": normative_count,
            "documents": [d.as_dict() for d in self.documents],
        }


def _resolve_spec_file(raw_path: str | Path, base_dir: Path) -> Path:
    candidate = Path(raw_path)
    if candidate.is_file():
        return candidate.resolve()
    if not candidate.is_absolute():
        joined = base_dir / candidate
        if joined.is_file():
            return joined.resolve()
    raise NoesisError("missing_spec_file", f"specification file not found: {raw_path}")


def init_audit_kb(
    engagement_id: str,
    root_dir: str | Path,
    spec_files: Sequence[str | Path] = (),
    *,
    title: str | None = None,
    overwrite: bool = False,
    attach_public_kbs: Sequence[str] = (),
    live_network: bool = False,
    allow_public_garden_export: bool = False,
    memory: str = "512MB",
    threads: int = 2,
) -> AuditKb:
    """Initialize an isolated ``engagement_airgap`` audit KB (``kb_audit_<engagement_id>.duckdb``).

    Ingests RFCs, ADRs, whitepapers, and OpenAPI specs with exact ``INV-01`` UTF-8 SHA-256 character
    spans. Explicitly requesting ``live_network=True`` or ``allow_public_garden_export=True`` fails
    closed with ``CustodyLatticeViolation`` (``custody_lattice_violation``).
    """
    clean_engagement_id, kb_id = _normalize_engagement_kb_id(engagement_id)
    root = Path(root_dir)
    manifest = KbManifest(
        kb_id=kb_id,
        title=title or f"Engagement Airgap Audit KB — {clean_engagement_id}",
        custody_class="engagement_airgap",
        db_path=f"{kb_id}.duckdb",
        capture_root=f"captures/{kb_id}",
        federation=KbFederationConfig(attach_readonly_kbs=tuple(attach_public_kbs)),
        policy=KbPolicyConfig(
            allow_live_network=False,
            allow_public_garden_export=False,
            min_independent_origins=1,
        ),
    )

    # Fail closed if caller attempts to violate airgap invariants at creation time
    if live_network:
        raise CustodyLatticeViolation.for_action(
            manifest,
            "live_network_egress",
            "engagement_airgap audit KBs require live_network=False",
        )
    if allow_public_garden_export:
        raise CustodyLatticeViolation.for_action(
            manifest,
            "public_garden_export",
            "engagement_airgap audit KBs forbid Public garden export",
        )

    resolved_files = [_resolve_spec_file(path, root) for path in spec_files]
    registry = KbRegistry(root, memory=memory, threads=threads)
    record = registry.kb_create(manifest, overwrite=overwrite)

    docs: list[SpecDocumentRecord] = []
    all_clauses: list[SpecClauseSpan] = []

    with registry.open_store(kb_id) as store:
        store.execute(_AUDIT_TABLES_SQL)
        # Create one root engagement entity in the ADR-009 KG so standard KG tools work seamlessly
        engagement_entity_id = f"ent_{kb_id}"
        existing_root = store.fetchone("SELECT 1 FROM kg_entities WHERE entity_id = ?", [engagement_entity_id])
        if existing_root is None:
            store.add_entity(
                EntityInput(
                    entity_id=engagement_entity_id,
                    entity_kind="software_pkg",
                    canonical_name=f"Audit Engagement {clean_engagement_id}",
                    decimal_division="005",
                    wiki_slug=f"Audit Engagement {clean_engagement_id}",
                    summary_cited=f"Isolated engagement_airgap audit corpus ({kb_id}).",
                )
            )

        for idx, file_path in enumerate(resolved_files):
            body = normalise(file_path.read_bytes())
            doc_sha = sha256(body)
            doc_kind = _classify_doc_kind(file_path, body)
            doc_title = _extract_title(file_path, body)
            doc_id = f"doc_{idx:03d}_{doc_sha[:12]}"

            capture_file = record.capture_root / f"{doc_sha}.txt"
            capture_file.write_text(body, encoding="utf-8")
            with contextlib.suppress(OSError):
                os.chmod(capture_file, 0o600)

            spans = _extract_spec_spans(doc_id, str(file_path), doc_kind, doc_sha, body)
            ingested_at = now()
            store.execute(
                """INSERT INTO audit_spec_documents
                   (doc_id, source_path, doc_kind, title, doc_sha256, char_count, byte_count, body, ingested_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    doc_id,
                    str(file_path),
                    doc_kind,
                    doc_title,
                    doc_sha,
                    len(body),
                    len(body.encode("utf-8")),
                    body,
                    ingested_at,
                ],
            )
            for sp in spans:
                store.execute(
                    """INSERT INTO audit_spec_spans
                       (span_id, doc_id, source_path, doc_kind, doc_sha256, start_char, end_char,
                        quote, quote_sha256, clause_kind, normative_level, comparator,
                        spec_value, spec_unit, canonical_value, canonical_unit, dimension)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    [
                        sp.span_id,
                        sp.doc_id,
                        sp.source_path,
                        sp.doc_kind,
                        sp.doc_sha256,
                        sp.start_char,
                        sp.end_char,
                        sp.quote,
                        sp.quote_sha256,
                        sp.clause_kind,
                        sp.normative_level,
                        sp.comparator,
                        sp.spec_value,
                        sp.spec_unit,
                        sp.canonical_value,
                        sp.canonical_unit,
                        sp.dimension,
                    ],
                )

            # Mirror normative clauses into ADR-009 kg_assertions + kg_evidence_spans for KG verification
            normative_spans = [sp for sp in spans if sp.clause_kind != "descriptive"]
            for sp in normative_spans:
                store.add_assertion(
                    AssertionInput(
                        subject_id=engagement_entity_id,
                        predicate="implements_standard",
                        literal_text=sp.quote[:500],
                        origin_cluster_id=f"spec:{doc_id}",
                        recorded_at=ingested_at,
                    ),
                    evidence_spans=[
                        EvidenceSpanInput(
                            span_id=sp.span_id,
                            artifact_sha256=sp.doc_sha256,
                            locator_kind="utf8_char_range",
                            start_offset=sp.start_char,
                            end_offset=sp.end_char,
                            quote_sha256=sp.quote_sha256,
                        )
                    ],
                )

            docs.append(
                SpecDocumentRecord(
                    doc_id=doc_id,
                    source_path=str(file_path),
                    doc_kind=doc_kind,
                    title=doc_title,
                    doc_sha256=doc_sha,
                    char_count=len(body),
                    byte_count=len(body.encode("utf-8")),
                    span_count=len(spans),
                    normative_span_count=len(normative_spans),
                )
            )
            all_clauses.extend(spans)

    return AuditKb(
        engagement_id=clean_engagement_id,
        registry=registry,
        record=record,
        documents=docs,
        clauses=all_clauses,
    )


# ---------------------------------------------------------------------------
# BASANOS-224: spec_claim_crosswalk(kb, symbols)
# ---------------------------------------------------------------------------


def _split_identifier_tokens(text: str) -> list[str]:
    """Split camelCase, PascalCase, snake_case, kebab-case, and paths into lowercase tokens."""
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    expanded = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", expanded)
    raw_tokens = re.findall(r"[A-Za-z][A-Za-z0-9]*", expanded.lower())
    out: list[str] = []
    for tok in raw_tokens:
        if len(tok) <= 1 or tok in _STOPWORDS:
            continue
        out.append(_stem_token(tok))
    return out


def _stem_token(tok: str) -> str:
    if tok.startswith("expir"):
        return "expir"
    if tok.startswith("inactiv"):
        return "inactiv"
    if tok.startswith("authent"):
        return "auth"
    if tok.startswith("authoriz"):
        return "auth"
    if tok.endswith("ies") and len(tok) > 4:
        return tok[:-3] + "y"
    if tok.endswith("ing") and len(tok) > 5:
        return tok[:-3]
    if tok.endswith("ed") and len(tok) > 4:
        return tok[:-2]
    if tok.endswith("s") and not tok.endswith(("ss", "ms", "bps")) and len(tok) > 3:
        return tok[:-1]
    return tok


def _concepts_for_tokens(tokens: Sequence[str], raw_text: str = "") -> set[str]:
    tok_set = set(tokens)
    low = raw_text.lower()
    concepts: set[str] = set()
    for concept, keywords in _CONCEPT_MAP.items():
        if any(k in tok_set or any(t.startswith(k) for t in tok_set) for k in keywords) or (
            concept == "expiry_duration" and ("max_age" in low or "valid for" in low or "expire" in low)
        ):
            concepts.add(concept)
    return concepts


def _safe_eval_ast(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return _safe_eval_ast(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    if isinstance(node, ast.UnaryOp):
        operand = _safe_eval_ast(node.operand)
        if isinstance(node.op, ast.UAdd):
            return operand
        if isinstance(node.op, ast.USub):
            return -operand
        raise ValueError("unsupported unary op")
    if isinstance(node, ast.BinOp):
        left = _safe_eval_ast(node.left)
        right = _safe_eval_ast(node.right)
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Div):
            if right == 0:
                raise ValueError("division by zero")
            return left / right
        if isinstance(node.op, ast.FloorDiv):
            if right == 0:
                raise ValueError("division by zero")
            return float(left // right)
        if isinstance(node.op, ast.Pow):
            if abs(right) > 64:
                raise ValueError("exponent too large")
            return float(left**right)
        raise ValueError("unsupported binary op")
    raise ValueError(f"unsupported expression node: {type(node).__name__}")


def _eval_numeric_expr(expr: str) -> float | None:
    cleaned = _RUST_NUM_SUFFIX_RE.sub(r"\1", expr.strip().rstrip(";"))
    if not cleaned:
        return None
    try:
        tree = ast.parse(cleaned, mode="eval")
        value = _safe_eval_ast(tree)
        return value if math.isfinite(value) else None
    except (SyntaxError, ValueError, OverflowError):
        return None


def _infer_unit_from_name(name: str) -> tuple[str | None, float | None, str | None, str | None]:
    """Return ``(unit, multiplier_to_canonical, canonical_unit, dimension)`` inferred from symbol name."""
    parts = re.findall(r"[a-z]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower())
    if not parts:
        return None, None, None, None
    tail = parts[-1]
    if tail in ("ms", "millis", "millisecond", "milliseconds"):
        return "ms", 1e-3, "s", "duration"
    if tail in ("us", "micros", "microsecond", "microseconds"):
        return "us", 1e-6, "s", "duration"
    if tail in ("ns", "nanos", "nanosecond", "nanoseconds"):
        return "ns", 1e-9, "s", "duration"
    if tail in ("s", "sec", "secs", "second", "seconds"):
        return "s", 1.0, "s", "duration"
    if tail in ("min", "mins", "minute", "minutes"):
        return "min", 60.0, "s", "duration"
    if tail in ("hr", "hrs", "hour", "hours"):
        return "h", 3600.0, "s", "duration"
    if tail in ("day", "days"):
        return "d", 86400.0, "s", "duration"
    if tail in ("week", "weeks"):
        return "w", 604800.0, "s", "duration"
    if tail in ("bps",):
        return "bps", 1.0, "bps", "rate"
    if tail in ("pct", "percent", "percentage"):
        return "%", 100.0, "bps", "rate"
    if tail in ("bytes", "byte", "b"):
        return "B", 1.0, "B", "size"
    if tail in ("kib",):
        return "KiB", 1024.0, "B", "size"
    if tail in ("mib",):
        return "MiB", 1024.0 * 1024.0, "B", "size"
    if tail in ("kb",):
        return "KB", 1000.0, "B", "size"
    if tail in ("mb",):
        return "MB", 1_000_000.0, "B", "size"
    return None, None, None, None


def _extract_code_quantity(
    symbol: CodeSymbol,
) -> tuple[str | None, float | None, str | None, float | None, str | None, str | None]:
    """Return ``(expr_str, value, unit, canonical_value, canonical_unit, dimension)``."""
    raw_val = symbol.value
    if raw_val is None and "=" in symbol.signature:
        raw_val = symbol.signature.split("=", 1)[1].strip().rstrip(";")

    if raw_val is None:
        return None, None, symbol.unit, None, None, None

    val: float | None
    if isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
        val = float(raw_val)
        expr_str = str(raw_val)
    else:
        expr_str = str(raw_val).strip().rstrip(";")
        # Check language-specific duration wrappers first
        if m := _RUST_DURATION_RE.search(expr_str):
            inner = _eval_numeric_expr(m.group(2))
            if inner is not None:
                unit_key = m.group(1).lower()
                norm_unit, mult = _DURATION_UNIT_SECONDS[unit_key]
                return expr_str, inner, norm_unit, inner * mult, "s", "duration"
        if m := _PY_TIMEDELTA_RE.search(expr_str):
            inner = _eval_numeric_expr(m.group(2))
            if inner is not None:
                unit_key = m.group(1).lower()
                norm_unit, mult = _DURATION_UNIT_SECONDS[unit_key]
                return expr_str, inner, norm_unit, inner * mult, "s", "duration"
        if m := _SOL_DURATION_RE.match(expr_str):
            inner = _eval_numeric_expr(m.group(1))
            if inner is not None:
                unit_key = m.group(2).lower()
                norm_unit, mult = _DURATION_UNIT_SECONDS[unit_key]
                return expr_str, inner, norm_unit, inner * mult, "s", "duration"
        if m := _GO_DURATION_RE.match(expr_str):
            inner = _eval_numeric_expr(m.group(1))
            if inner is not None:
                go_map = {
                    "Nanosecond": ("ns", 1e-9),
                    "Microsecond": ("us", 1e-6),
                    "Millisecond": ("ms", 1e-3),
                    "Second": ("s", 1.0),
                    "Minute": ("min", 60.0),
                    "Hour": ("h", 3600.0),
                }
                norm_unit, mult = go_map[m.group(2)]
                return expr_str, inner, norm_unit, inner * mult, "s", "duration"
        val = _eval_numeric_expr(expr_str)
        if val is None:
            return expr_str, None, symbol.unit, None, None, None

    # Resolve unit: explicit symbol.unit -> symbol name suffix -> heuristic duration/count
    if symbol.unit:
        u_low = symbol.unit.strip().lower()
        if u_low in _DURATION_UNIT_SECONDS:
            norm_u, mult = _DURATION_UNIT_SECONDS[u_low]
            return expr_str, val, norm_u, val * mult, "s", "duration"
        if u_low in _SIZE_UNIT_BYTES:
            norm_u, mult = _SIZE_UNIT_BYTES[u_low]
            return expr_str, val, norm_u, val * mult, "B", "size"
        if u_low in ("%", "percent"):
            return expr_str, val, "%", val * 100.0, "bps", "rate"
        if u_low == "bps":
            return expr_str, val, "bps", val, "bps", "rate"
        return expr_str, val, symbol.unit, val, symbol.unit, "count"

    inferred_u, inferred_mult, canon_u, dim = _infer_unit_from_name(symbol.name)
    if inferred_u is not None and inferred_mult is not None:
        return expr_str, val, inferred_u, val * inferred_mult, canon_u, dim

    # Heuristic: duration expressions like `86400 * 7` or `3600 * 24` or TTL/EXPIRY symbols default to seconds
    name_tokens = _split_identifier_tokens(symbol.name)
    concepts = _concepts_for_tokens(name_tokens, symbol.name)
    if "expiry_duration" in concepts or any(k in expr_str for k in ("86400", "86_400", "3600", "3_600")):
        return expr_str, val, "s", val, "s", "duration"
    if "rate_bps" in concepts:
        return expr_str, val, "bps", val, "bps", "rate"
    return expr_str, val, "count", val, "count", "count"


def _coerce_symbol(raw: CodeSymbol | Mapping[str, Any], index: int) -> CodeSymbol:
    if isinstance(raw, CodeSymbol):
        return raw
    name = str(raw.get("name") or raw.get("symbol") or raw.get("identifier") or "").strip()
    if not name:
        raise NoesisError("invalid_symbol", f"symbol at index {index} requires name, symbol, or identifier")
    sym_id = str(raw.get("symbol_id") or f"sym_{index:04d}_{name}").strip()
    file_path = str(raw.get("file") or raw.get("path") or "").strip()
    line_raw = raw.get("line")
    line = int(line_raw) if isinstance(line_raw, int) and not isinstance(line_raw, bool) else None
    val = raw["value"] if "value" in raw else raw.get("default_value", raw.get("literal_value"))
    unit = str(raw["unit"]).strip() if raw.get("unit") else None
    sig = str(raw.get("signature") or raw.get("source") or raw.get("expr") or "").strip()
    doc = str(raw.get("doc") or raw.get("docstring") or "").strip()
    kind = str(raw.get("kind") or "const").strip()
    return CodeSymbol(
        symbol_id=sym_id,
        name=name,
        kind=kind,
        file=file_path,
        line=line,
        value=val,
        unit=unit,
        signature=sig,
        doc=doc,
    )


def _resolve_audit_kb(kb: AuditKb | Path | tuple[KbRegistry, str]) -> AuditKb:
    if isinstance(kb, AuditKb):
        return kb
    if isinstance(kb, tuple) and len(kb) == 2 and isinstance(kb[0], KbRegistry):
        return AuditKb.open(kb[0], str(kb[1]))
    if isinstance(kb, Path):
        if kb.is_file() and kb.suffix == ".duckdb":
            kb_dir = kb.parent
            return AuditKb.open(KbRegistry(kb_dir.parent), kb_dir.name)
        if kb.is_dir() and (kb / "kb.toml").is_file():
            return AuditKb.open(KbRegistry(kb.parent), kb.name)
    raise NoesisError("invalid_audit_kb", "kb must be an AuditKb, (KbRegistry, kb_id), or path to an audit KB")


def _evaluate_bound(comparator: str | None, code_val: float, spec_val: float) -> bool:
    """Return True if ``code_val`` satisfies the specification bound ``spec_val``."""
    tol = max(1e-9, abs(spec_val) * 1e-9)
    op = comparator or "=="
    if op == "==":
        return abs(code_val - spec_val) <= tol
    if op == "<=":
        return code_val <= spec_val + tol
    if op == "<":
        return code_val < spec_val - tol
    if op == ">=":
        return code_val >= spec_val - tol
    if op == ">":
        return code_val > spec_val + tol
    return abs(code_val - spec_val) <= tol


def _score_clause_symbol_pair(
    clause: SpecClauseSpan,
    clause_tokens: set[str],
    clause_concepts: set[str],
    symbol: CodeSymbol,
    sym_tokens: set[str],
    sym_concepts: set[str],
    code_dim: str | None,
) -> float:
    # Exact symbol name mention inside the spec clause is highest confidence
    if symbol.name.lower() in clause.quote.lower() and len(symbol.name) >= 3:
        return 1.0

    shared_tokens = clause_tokens & sym_tokens
    shared_concepts = clause_concepts & sym_concepts
    if not shared_tokens and not shared_concepts:
        return 0.0

    # If both have numeric dimensions and they conflict (e.g., duration vs size), reject false cross-match
    if (
        clause.dimension
        and code_dim
        and clause.dimension != code_dim
        and not (clause.dimension == "duration" and code_dim == "count" and "expiry_duration" in shared_concepts)
    ):
        return 0.0

    # Require substantive domain overlap (not just generic upper_bound/lower_bound alone)
    generic_only = shared_concepts <= {"upper_bound", "lower_bound"}
    if not shared_tokens and generic_only:
        return 0.0

    token_recall = len(shared_tokens) / max(1, min(len(sym_tokens), 4))
    concept_bonus = 0.28 * len(shared_concepts)
    dim_bonus = 0.15 if (clause.dimension and code_dim and clause.dimension == code_dim) else 0.0
    score = min(0.99, 0.45 * token_recall + concept_bonus + dim_bonus)
    return round(score, 4)


def spec_claim_crosswalk(
    kb: AuditKb | Path | tuple[KbRegistry, str],
    symbols: Sequence[CodeSymbol | Mapping[str, Any]],
    *,
    min_score: float = 0.25,
) -> dict[str, Any]:
    """Match normative spec clauses in an ``engagement_airgap`` KB against ``p1`` code symbols.

    Returns exact ``INV-01`` verified UTF-8 SHA-256 character spans and quantitative/normative
    mismatch candidates.
    """
    audit_kb = _resolve_audit_kb(kb)
    parsed_symbols = [_coerce_symbol(s, idx) for idx, s in enumerate(symbols)]
    clauses = audit_kb.load_clauses(normative_only=True)
    docs = audit_kb.load_documents()

    matches: list[dict[str, Any]] = []
    matched_clause_ids: set[str] = set()

    prepared_symbols: list[
        tuple[
            CodeSymbol,
            set[str],
            set[str],
            tuple[str | None, float | None, str | None, float | None, str | None, str | None],
        ]
    ] = []
    for sym in parsed_symbols:
        sym_text = f"{sym.name} {sym.file} {sym.doc}"
        s_tokens = set(_split_identifier_tokens(sym_text))
        s_concepts = _concepts_for_tokens(list(s_tokens), sym_text)
        qty = _extract_code_quantity(sym)
        prepared_symbols.append((sym, s_tokens, s_concepts, qty))

    for clause in clauses:
        c_tokens = set(_split_identifier_tokens(clause.quote))
        c_concepts = _concepts_for_tokens(list(c_tokens), clause.quote)
        if not c_tokens and not c_concepts:
            continue

        scored: list[tuple[float, int]] = []
        for idx, (sym, s_tokens, s_concepts, qty) in enumerate(prepared_symbols):
            score = _score_clause_symbol_pair(clause, c_tokens, c_concepts, sym, s_tokens, s_concepts, qty[5])
            if score >= min_score:
                scored.append((score, idx))
        if not scored:
            continue

        # Re-verify INV-01 span against stored document body and capture file before emitting
        doc_body = docs.get(clause.doc_sha256)
        if doc_body is None:
            raise NoesisError("unknown_document", f"document {clause.doc_sha256} missing from {audit_kb.kb_id}")
        verified_quote = check_span(
            doc_body, clause.doc_sha256, clause.start_char, clause.end_char, clause.quote_sha256
        )
        capture_file = audit_kb.capture_root / f"{clause.doc_sha256}.txt"
        if capture_file.is_file():
            check_span(
                capture_file.read_text(encoding="utf-8"),
                clause.doc_sha256,
                clause.start_char,
                clause.end_char,
                clause.quote_sha256,
            )

        scored.sort(key=lambda pair: (-pair[0], prepared_symbols[pair[1]][0].symbol_id))
        matched_clause_ids.add(clause.span_id)

        for score, idx in scored:
            sym, _, _, (code_expr, code_val, code_unit, code_canon, code_canon_unit, code_dim) = prepared_symbols[idx]
            status = "review_required"
            discrepancy: dict[str, Any] | None = None
            canonical_unit = clause.canonical_unit or code_canon_unit

            # Allow duration spec vs bare numeric code value when matched on expiry/duration concept
            effective_code_canon = code_canon
            effective_code_dim = code_dim
            if clause.dimension == "duration" and code_dim == "count" and code_val is not None:
                effective_code_canon = code_val
                effective_code_dim = "duration"
                canonical_unit = "s"

            if (
                clause.canonical_value is not None
                and effective_code_canon is not None
                and clause.dimension == effective_code_dim
            ):
                if _evaluate_bound(clause.comparator, effective_code_canon, clause.canonical_value):
                    status = "aligned"
                else:
                    status = "mismatch"
                    delta = effective_code_canon - clause.canonical_value
                    ratio = (
                        round(effective_code_canon / clause.canonical_value, 6) if clause.canonical_value != 0 else None
                    )
                    discrepancy = {
                        "reason": (
                            f"symbol {sym.name} value {effective_code_canon:g} {canonical_unit or ''} "
                            f"({code_expr}) violates spec {clause.comparator or '=='} "
                            f"{clause.canonical_value:g} {canonical_unit or ''} "
                            f"({clause.spec_value:g} {clause.spec_unit or ''})"
                        ).strip(),
                        "comparator": clause.comparator or "==",
                        "spec_canonical_value": clause.canonical_value,
                        "code_canonical_value": effective_code_canon,
                        "canonical_unit": canonical_unit,
                        "delta": delta,
                        "ratio": ratio,
                    }

            matches.append(
                {
                    "symbol_id": sym.symbol_id,
                    "symbol_name": sym.name,
                    "symbol_kind": sym.kind,
                    "file": sym.file,
                    "line": sym.line,
                    "code_expr": code_expr,
                    "code_value": code_val,
                    "code_unit": code_unit,
                    "code_canonical_value": effective_code_canon,
                    "doc_id": clause.doc_id,
                    "source_path": clause.source_path,
                    "doc_kind": clause.doc_kind,
                    "doc_sha256": clause.doc_sha256,
                    "span_id": clause.span_id,
                    "start_char": clause.start_char,
                    "end_char": clause.end_char,
                    "quote": verified_quote,
                    "quote_sha256": clause.quote_sha256,
                    "inv01_verified": True,
                    "clause_kind": clause.clause_kind,
                    "normative_level": clause.normative_level,
                    "comparator": clause.comparator,
                    "spec_value": clause.spec_value,
                    "spec_unit": clause.spec_unit,
                    "spec_canonical_value": clause.canonical_value,
                    "canonical_unit": canonical_unit,
                    "status": status,
                    "confidence": score,
                    "discrepancy": discrepancy,
                }
            )

    matches.sort(
        key=lambda item: (
            0 if item["status"] == "mismatch" else 1 if item["status"] == "review_required" else 2,
            -float(item["confidence"]),
            str(item["doc_id"]),
            int(item["start_char"]),
            str(item["symbol_id"]),
        )
    )
    mismatches = [item for item in matches if item["status"] == "mismatch"]
    unmatched_clauses = [c.as_dict() for c in clauses if c.span_id not in matched_clause_ids]

    return {
        "schema": SPEC_CROSSWALK_SCHEMA,
        "kb_id": audit_kb.kb_id,
        "engagement_id": audit_kb.engagement_id,
        "custody_class": audit_kb.custody_class,
        "symbol_count": len(parsed_symbols),
        "clause_count": len(clauses),
        "match_count": len(matches),
        "mismatch_count": len(mismatches),
        "matches": matches,
        "mismatches": mismatches,
        "unmatched_clauses": unmatched_clauses,
    }


__all__ = [
    "AUDIT_KB_SCHEMA",
    "SPEC_CROSSWALK_SCHEMA",
    "AuditKb",
    "CodeSymbol",
    "SpecClauseSpan",
    "SpecDocumentRecord",
    "init_audit_kb",
    "spec_claim_crosswalk",
    "triage_reachable_cves",
]

"""Read-only access to the published tables of a Metron lakehouse.

Metron (https://github.com/KrasForge/Metron) publishes tables as Parquet
snapshots that never change:

    <root>/<asset>/current_manifest.json                  which snapshot is current, and the older ones
    <root>/<asset>/snapshots/<snapshot id>/data.parquet   the rows
    <root>/<asset>/snapshots/<snapshot id>/receipt.json   the digests of the audit

``NOESIS_METRON_ROOT`` names the directory. Without it nothing here is active.
Files are read in place through DuckDB in memory. Nothing is copied into the
warehouse and nothing is written below the root; ``catalog.db`` is not opened,
because opening a SQLite database can write beside it.

Before a file is used, its SHA-256 is compared with the receipt, and the
receipt with the manifest, so that a citation names what was really read.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from src.config.env import resolve_env

ENV = "METRON_ROOT"  # NOESIS_METRON_ROOT
MANIFEST_CONTRACT = "metron-manifest-v1"
VINTAGES = "macro_vintages"
#: What a check needs of the table, and with which type.
VINTAGE_COLUMNS = {
    "series": "text", "title": "text", "unit": "text", "period": "text",
    "period_start": "date", "released_at": "timestamp", "value": "number",
}
COMPARISONS = ("exceeds", "below", "equals")
MOVEMENTS = ("rose", "fell", "unchanged")
MAX_SERIES = 100
_ASSET = re.compile(r"[a-z][a-z0-9_]*")
_SNAPSHOT = re.compile(r"[0-9]{8}T[0-9]{6}-[0-9a-f]+")


class MetronError(RuntimeError):
    """The lakehouse or the question cannot be used; the message says why."""


@dataclass(frozen=True)
class Snapshot:
    asset: str
    snapshot_id: str
    data_sha256: str
    recorded_at: str
    rows: int
    columns: dict[str, str]
    file: Path

    def citation(self) -> dict[str, Any]:
        return {
            "publisher": "metron",
            "asset": self.asset,
            "snapshot_id": self.snapshot_id,
            "data_sha256": self.data_sha256,
            "recorded_at": self.recorded_at,
        }


@functools.lru_cache(maxsize=256)
def _file_sha256(path: str, _size: int, _changed_ns: int) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while block := stream.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise MetronError(f"{path.parent.name}/{path.name} cannot be read: {type(error).__name__}") from error
    if not isinstance(value, dict):
        raise MetronError(f"{path.parent.name}/{path.name} is no JSON object")
    return value


class MetronMount:
    """A lakehouse directory, read only."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        if not self.root.is_dir():
            raise MetronError(f"NOESIS_{ENV} is not a directory")

    @classmethod
    def from_environment(cls) -> MetronMount | None:
        root = (resolve_env(ENV) or "").strip()
        return cls(root) if root else None

    def assets(self) -> list[str]:
        return sorted(p.parent.name for p in self.root.glob("*/current_manifest.json")
                      if _ASSET.fullmatch(p.parent.name))

    def snapshot(self, asset: str, snapshot_id: str | None = None) -> Snapshot:
        """The current snapshot of ``asset``, or the one an earlier citation names."""
        if not _ASSET.fullmatch(asset) or not (self.root / asset / "current_manifest.json").is_file():
            raise MetronError(f"Metron has no table {asset!r}")
        manifest = _json(self.root / asset / "current_manifest.json")
        try:
            if manifest["contract"] != MANIFEST_CONTRACT:
                raise MetronError(f"{asset}: unknown manifest contract {manifest['contract']!r}")
            wanted = snapshot_id or manifest["current"]
            entry = next((e for e in reversed(manifest["history"]) if e["snapshot_id"] == wanted), None)
            if entry is None or not _SNAPSHOT.fullmatch(wanted):
                raise MetronError(f"{asset} has no snapshot {wanted!r}")
            if "expired_at" in entry:
                raise MetronError(f"{asset}: Metron deleted snapshot {wanted} at {entry['expired_at']}")
            found = Snapshot(asset, wanted, entry["data_sha256"], entry["recorded_at"], int(entry["rows"]),
                             {c["name"]: c["type"] for c in entry["schema"]["columns"]},
                             self.root / asset / "snapshots" / wanted / "data.parquet")
        except (KeyError, TypeError) as error:
            raise MetronError(f"{asset}: the manifest is incomplete ({type(error).__name__}: {error})") from error
        receipt = _json(found.file.with_name("receipt.json"))
        if (receipt.get("asset"), receipt.get("data_sha256")) != (asset, found.data_sha256):
            raise MetronError(f"{asset} {wanted}: the receipt belongs to other data than the manifest")
        try:
            state = found.file.stat()
            digest = _file_sha256(str(found.file), state.st_size, state.st_mtime_ns)
        except OSError as error:
            raise MetronError(f"{asset} {wanted}: the file cannot be read") from error
        if digest != (receipt.get("files") or {}).get("data.parquet"):
            raise MetronError(f"{asset} {wanted}: the file is not the one Metron audited")
        return found

    def connect(self, snapshots: Iterable[Snapshot]) -> Any:
        """DuckDB in memory with one view for each snapshot. Dates and times are ISO texts, as in JSON."""
        import duckdb

        conn = duckdb.connect()
        try:
            for one in snapshots:
                columns = ", ".join(
                    f'CAST("{name}" AS VARCHAR) AS "{name}"' if kind in ("date", "timestamp") else f'"{name}"'
                    for name, kind in one.columns.items())
                file = str(one.file).replace("'", "''")
                conn.execute(f"CREATE VIEW \"{one.asset}\" AS SELECT {columns} FROM read_parquet('{file}')")
        except BaseException:
            conn.close()
            raise
        return conn


def federation_adapter(mount: MetronMount) -> Any:
    """All published tables as one source of ``noesis-federation``; each answer names the snapshots."""
    from src.kb.federation import SQLKnowledgeAdapter

    snapshots = [mount.snapshot(asset) for asset in mount.assets()]
    return SQLKnowledgeAdapter(
        "metron",
        lambda: mount.connect(snapshots),
        {one.asset: tuple(one.columns) for one in snapshots},
        freshness={"kind": "metron-snapshots", "snapshots": [one.citation() for one in snapshots]},
    )


# Statistics as they were known at a date


def known_until(as_of: str | None) -> datetime:
    """The last moment that counts, in UTC. A plain date means until the end of that day."""
    if as_of is None:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", as_of):
            return datetime.combine(date.fromisoformat(as_of), datetime.min.time()) + timedelta(
                days=1, microseconds=-1)
        when = datetime.fromisoformat(as_of)
    except (TypeError, ValueError) as error:
        raise MetronError("as_of is a date like 2024-06-30, or an ISO time") from error
    return (when.astimezone(timezone.utc) if when.tzinfo else when).replace(tzinfo=None)


def _vintages(mount: MetronMount, snapshot_id: str | None) -> tuple[Snapshot, Any]:
    snapshot = mount.snapshot(VINTAGES, snapshot_id)
    wrong = [name for name, kind in VINTAGE_COLUMNS.items() if snapshot.columns.get(name) != kind]
    if wrong:
        raise MetronError(f"{VINTAGES} {snapshot.snapshot_id}: columns missing or of another type: {', '.join(wrong)}")
    return snapshot, mount.connect([snapshot])


def list_vintage_series(mount: MetronMount, query: str | None = None) -> dict[str, Any]:
    """The series of ``macro_vintages``: name, title, unit, and how far periods and releases reach."""
    snapshot, conn = _vintages(mount, None)
    try:
        needle = f"%{(query or '').lower()}%"
        rows = conn.execute(
            f"""SELECT series, max(title), max(unit), arg_min(period, period_start), arg_max(period, period_start),
                       min(released_at), max(released_at)
                FROM {VINTAGES} WHERE lower(series) LIKE ? OR lower(title) LIKE ?
                GROUP BY series ORDER BY series LIMIT {MAX_SERIES + 1}""", [needle, needle]).fetchall()
    finally:
        conn.close()
    keys = ("series_id", "title", "unit", "first_period", "last_period", "first_release", "last_release")
    return {"series": [dict(zip(keys, row, strict=True)) for row in rows[:MAX_SERIES]],
            "count": min(len(rows), MAX_SERIES), "truncated": len(rows) > MAX_SERIES,
            "citation": snapshot.citation()}


def _stated(value: str | None, tolerance: float | None, direction: str) -> tuple[float | None, float]:
    """The claimed number, and how far the observed one may be from it.

    "10.6" says: between 10.55 and 10.65. Only ``equals`` needs that room; the data are given, not estimated.
    """
    if tolerance is not None and not 0 <= tolerance < float("inf"):
        raise MetronError("a tolerance is zero or more")
    if direction in MOVEMENTS:
        if value is not None:
            raise MetronError(f"'{direction}' compares two periods; a value belongs to {', '.join(COMPARISONS)}")
        return None, tolerance or 0.0
    try:
        number = Decimal(value or "")
    except InvalidOperation as error:
        raise MetronError("value is a number as the claim writes it, for example 10.6") from error
    if not number.is_finite():
        raise MetronError("value is a finite number")
    if tolerance is None:
        tolerance = 0.5 * 10.0 ** int(number.as_tuple().exponent) if direction == "equals" else 0.0
    return float(number), tolerance + abs(float(number)) * 1e-12  # room for binary fractions


def check_claim(
    mount: MetronMount,
    series_id: str,
    period: str,
    direction: str,
    value: str | None = None,
    as_of: str | None = None,
    tolerance: float | None = None,
    snapshot_id: str | None = None,
) -> dict[str, Any]:
    """Check one claim against the values that were known at ``as_of``.

    The verdict comes from :func:`src.analytics.claim_check.check_assertion`,
    which sees one vintage: of each period, the last value released until then.
    """
    from src.analytics.claim_check import check_assertion
    from src.argument_mining.quantities import QuantAssertion

    if direction not in COMPARISONS + MOVEMENTS:
        raise MetronError(f"direction is one of {', '.join(COMPARISONS + MOVEMENTS)}")
    if not period or (".." in period and direction in COMPARISONS):
        raise MetronError("a claim is about one period; only a movement has two, as 'from..to'")
    number, room = _stated(value, tolerance, direction)
    until = known_until(as_of)
    snapshot, conn = _vintages(mount, snapshot_id)
    try:
        header = conn.execute(f"SELECT max(title), max(unit) FROM {VINTAGES} WHERE series = ?", [series_id]).fetchone()
        if header is None or header[0] is None:
            raise MetronError(f"{VINTAGES} has no series {series_id!r}")
        vintage = int(until.replace(tzinfo=timezone.utc).timestamp() * 1000)
        conn.execute("CREATE TEMP TABLE dataset_series AS SELECT ? AS series_id, ? AS title, ? AS unit",
                     [series_id, *header])
        conn.execute(
            f"""CREATE TEMP TABLE dataset_observations AS
                SELECT series AS series_id, period, CAST(? AS BIGINT) AS as_of,
                       arg_max(struct_pack(v := value), CAST(released_at AS TIMESTAMP)).v AS value,
                       max(released_at) AS released_at
                FROM {VINTAGES} WHERE series = ? AND CAST(released_at AS TIMESTAMP) <= ?
                GROUP BY series, period""", [vintage, series_id, until])
        assertion = QuantAssertion(text="", subject=header[0], direction=direction, value=number, unit=header[1],
                                   period=period)
        result = check_assertion(conn, assertion, series_id=series_id, as_of=vintage, tolerance=room)
        used = {p for p in (result.get("period"), result.get("period_from"), result.get("period_to")) if p}
        released = dict(conn.execute("SELECT period, released_at FROM dataset_observations").fetchall())
    finally:
        conn.close()
    return {**result, "unit": header[1], "known_until": until.isoformat(timespec="seconds") + "Z",
            "released_at": {p: released[p] for p in sorted(used)}, "citation": snapshot.citation()}

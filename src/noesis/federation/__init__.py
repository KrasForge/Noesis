"""Tables that others publish, read where they are (NOESIS-203).

    <metron>/<asset>/current_manifest.json                 Metron's published tables ("Gold")
    <metron>/<asset>/snapshots/<id>/data.parquet, receipt.json
    <cold>/<area>/<table>.parquet, cold_manifest.json      frozen tables, see cold.py

Nothing is copied and nothing is written. Each query has a DuckDB of its own in memory that can open the one file it is
about, and the file is used only if its digest is the published one. Callers give columns and values, never SQL.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import json
import math
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import duckdb

from ..errors import NoesisError
from ..packs import Dataset, Pack
from ..settings import Settings
from ..times import AsOf, parse

MANIFEST, COLD_MANIFEST = "current_manifest.json", "cold_manifest.json"
MANIFEST_CONTRACT, COLD_CONTRACT = "metron-manifest-v1", "noesis-cold-v1"
OPERATORS = {"eq": "=", "ne": "<>", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}
MAX_ROWS = 1000
_SNAPSHOT = re.compile(r"[0-9A-Za-z][0-9A-Za-z_.-]{0,120}")
_NAME = re.compile(r"[a-z][a-z0-9_]*")


@dataclass(frozen=True)
class Table:
    """One snapshot of one table."""

    area: str
    dataset: Dataset
    kind: str  # gold or cold
    snapshot_id: str
    file_sha256: str
    recorded_at: str
    rows: int
    file: Path
    units: Mapping[str, str]

    def citation(self) -> dict[str, Any]:
        return {
            "area": self.area,
            "dataset": self.dataset.id,
            "kind": self.kind,
            "asset": self.dataset.asset,
            "snapshot_id": self.snapshot_id,
            "file_sha256": self.file_sha256,
            "recorded_at": self.recorded_at,
            "rows": self.rows,
        }


@functools.lru_cache(maxsize=512)
def _digest(path: str, _size: int, _changed: int, _inode: int) -> str:
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def file_sha256(path: Path) -> str:
    state = path.stat()
    return _digest(str(path), state.st_size, state.st_mtime_ns, state.st_ino)


def quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise NoesisError("not_published", f"{path.parent.name} has no {path.name}") from error
    except (OSError, ValueError) as error:
        raise NoesisError("table_unreadable", f"{path.parent.name}/{path.name} cannot be read") from error
    if not isinstance(value, dict):
        raise NoesisError("table_unreadable", f"{path.parent.name}/{path.name} is no JSON object")
    return value


def plain(value: Any) -> Any:
    """A value of a table as JSON has it. Times are ISO texts; what is no finite number is null."""
    if isinstance(value, Decimal):
        value = float(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, date | datetime):
        return value.isoformat()
    return value if isinstance(value, str | int | bool | None) else str(value)


class Federation:
    def __init__(self, settings: Settings) -> None:
        self.metron, self.cold, self.threads = settings.metron, settings.cold, settings.threads

    # Which file

    def table(self, pack: Pack, dataset: str, as_of: AsOf | None = None, snapshot_id: str | None = None) -> Table:
        """The snapshot that was current at ``as_of``, or the one that is named."""
        one = pack.dataset(dataset)
        found = (self._cold if pack.status == "frozen" else self._gold)(pack, one, as_of, snapshot_id)
        try:
            actual = file_sha256(found.file)
        except OSError as error:
            raise NoesisError("table_unreadable", f"{pack.area}.{dataset}: the file cannot be read") from error
        if actual != found.file_sha256:
            raise NoesisError(
                "table_digest_mismatch", f"{pack.area}.{dataset}: the file is not the one that was published"
            )
        return found

    def manifest(self, asset: str) -> dict[str, Any]:
        if not _NAME.fullmatch(asset):
            raise NoesisError("not_published", f"{asset!r} is no name of a table")
        found = _json(self.metron / asset / MANIFEST)
        if found.get("contract") != MANIFEST_CONTRACT or found.get("asset") != asset:
            raise NoesisError("table_unreadable", f"{asset}: this is not its {MANIFEST_CONTRACT}")
        return found

    def _gold(self, pack: Pack, one: Dataset, as_of: AsOf | None, snapshot_id: str | None) -> Table:
        manifest = self.manifest(one.asset)
        try:
            history = [entry | {"at": parse(entry["recorded_at"])} for entry in manifest["history"]]
            if snapshot_id:
                fitting = [entry for entry in history if entry["snapshot_id"] == snapshot_id]
            elif as_of and one.recorded_column is None:
                fitting = [entry for entry in history if entry["at"] <= as_of.recorded_at]
            else:  # rows that say when they were released are filtered by that, in the newest snapshot
                fitting = [entry for entry in history if entry["snapshot_id"] == manifest["current"]]
            if not fitting:
                what = (
                    f"no snapshot {snapshot_id}"
                    if snapshot_id
                    else f"nothing recorded by {as_of and as_of.recorded_at}"
                )
                raise NoesisError("not_known_as_of", f"{one.asset} has {what}")
            entry = fitting[-1]
            name = str(entry["snapshot_id"])
            if not _SNAPSHOT.fullmatch(name):
                raise NoesisError("table_unreadable", f"{one.asset}: the name of a snapshot is wrong")
            if "expired_at" in entry:
                raise NoesisError("snapshot_expired", f"{one.asset}: Metron deleted {name} at {entry['expired_at']}")
            file = self.metron / one.asset / "snapshots" / name / "data.parquet"
            receipt = _json(file.with_name("receipt.json"))
            if (receipt.get("asset"), receipt.get("data_sha256")) != (one.asset, entry["data_sha256"]):
                raise NoesisError("table_digest_mismatch", f"{one.asset} {name}: the receipt belongs to other data")
            units = {c["name"]: c["unit"] for c in entry["schema"].get("columns", []) if c.get("unit")}
            return Table(
                pack.area,
                one,
                "gold",
                name,
                str(receipt["files"]["data.parquet"]),
                entry["at"],
                int(entry["rows"]),
                file,
                units,
            )
        except (KeyError, TypeError, AttributeError, ValueError) as error:
            raise NoesisError(
                "table_unreadable", f"{one.asset}: the manifest or receipt is incomplete ({error!r})"
            ) from error

    def _cold(self, pack: Pack, one: Dataset, as_of: AsOf | None, snapshot_id: str | None) -> Table:
        manifest = _json(self.cold / pack.area / COLD_MANIFEST)
        try:
            if manifest["contract"] != COLD_CONTRACT or manifest["area"] != pack.area:
                raise NoesisError("table_unreadable", f"{pack.area}: this is not its {COLD_CONTRACT}")
            entry, at = manifest["tables"].get(one.file), parse(manifest["exported_at"])
            if entry is None:
                raise NoesisError("not_published", f"{pack.area} has no frozen file {one.file}")
            found = Table(
                pack.area,
                one,
                "cold",
                f"cold-{entry['sha256'][:16]}",
                entry["sha256"],
                at,
                int(entry["rows"]),
                self.cold / pack.area / one.file,
                {},
            )
        except (KeyError, TypeError, AttributeError, ValueError) as error:
            raise NoesisError("table_unreadable", f"{pack.area}: {COLD_MANIFEST} is incomplete ({error!r})") from error
        if snapshot_id not in (None, found.snapshot_id):
            raise NoesisError("not_known_as_of", f"{pack.area}.{one.id} has no snapshot {snapshot_id}")
        if as_of and snapshot_id is None and one.recorded_column is None and at > as_of.recorded_at:
            raise NoesisError("not_known_as_of", f"{pack.area}.{one.id} was recorded at {at}")
        return found

    # What is in it

    @contextlib.contextmanager
    def open(self, *tables: Table) -> Iterator[duckdb.DuckDBPyConnection]:
        """Views t0, t1, ... over the files. Nothing else can be opened from there."""
        db = duckdb.connect(config={"memory_limit": "512MB", "threads": str(min(self.threads, 2))})
        try:
            files = ", ".join("'" + str(one.file).replace("'", "''") + "'" for one in tables)
            db.execute("SET TimeZone = 'UTC'")
            db.execute(f"SET allowed_paths = [{files}]")
            db.execute("SET enable_external_access = false")
            db.execute("SET lock_configuration = true")
            for number, one in enumerate(tables):
                file = str(one.file).replace("'", "''")
                db.execute(f"CREATE VIEW t{number} AS SELECT * FROM read_parquet('{file}')")
            yield db
        except duckdb.Error as error:
            raise NoesisError("query_failed", str(error).splitlines()[0][:300]) from error
        finally:
            db.close()

    def columns(self, table: Table) -> dict[str, str]:
        with self.open(table) as db:
            return {row[0]: row[1] for row in db.execute("DESCRIBE t0").fetchall()}

    def query(
        self,
        table: Table,
        *,
        columns: Sequence[str] = (),
        filters: Sequence[Mapping[str, Any]] = (),
        order_by: Sequence[str] = (),
        limit: int = 50,
        as_of: AsOf | None = None,
    ) -> dict[str, Any]:
        """Rows that meet every filter. ``total`` counts them all, also those beyond ``limit``."""
        if not 1 <= limit <= MAX_ROWS:
            raise NoesisError("invalid_query", f"limit is 1 to {MAX_ROWS}")
        with self.open(table) as db:
            known = {row[0]: row[1] for row in db.execute("DESCRIBE t0").fetchall()}

            def column(name: str) -> str:
                if name not in known:
                    raise NoesisError(
                        "unknown_column", f"{table.dataset.id} has no column {name!r}; it has: {', '.join(known)}"
                    )
                return quote(name)

            where, values = self._seen(table, known, as_of)
            for one in filters:
                clause, more = _condition(one, column)
                where.append(clause)
                values += more
            wanted = list(columns) or list(known)
            order = [
                f"{column(name.removeprefix('-'))} {'DESC' if name.startswith('-') else 'ASC'} NULLS LAST"
                for name in order_by
            ] + [column(name) for name in table.dataset.key]
            condition = " AND ".join(where) or "true"
            total = (db.execute(f"SELECT count(*) FROM t0 WHERE {condition}", values).fetchone() or (0,))[0]
            rows = db.execute(
                f"SELECT {', '.join(map(column, wanted))} FROM t0 WHERE {condition} ORDER BY {', '.join(order)} "
                f"LIMIT {limit}",
                values,
            ).fetchall()
        return {
            "columns": [
                {"name": name, "type": known[name], **({"unit": table.units[name]} if name in table.units else {})}
                for name in wanted
            ],
            "rows": [[plain(value) for value in row] for row in rows],
            "total": total,
            "truncated": total > len(rows),
            "citation": table.citation(),
        }

    @staticmethod
    def _seen(table: Table, known: Mapping[str, str], as_of: AsOf | None) -> tuple[list[str], list[Any]]:
        """Conditions that leave out what was not known yet. A row without a date is left out too."""
        where: list[str] = []
        values: list[Any] = []
        for name, moment in (
            (table.dataset.valid_column, as_of and as_of.valid_at),
            (table.dataset.recorded_column, as_of and as_of.recorded_at),
        ):
            if name is None:
                continue
            if name not in known:
                raise NoesisError(
                    "unknown_column", f"pack.toml names the column {name}, which {table.dataset.id} does not have"
                )
            if moment:
                where.append(f"TRY_CAST({quote(name)} AS TIMESTAMP) <= CAST(? AS TIMESTAMP)")
                values.append(moment.removesuffix("Z"))
        return where, values

    def diff(
        self,
        table: tuple[Table, Table],
        when: tuple[AsOf, AsOf],
        *,
        filters: Sequence[Mapping[str, Any]] = (),
        limit: int = 50,
    ) -> dict[str, Any]:
        """Rows that were added, removed or changed between two vintages. Of each key the last release counts."""
        one = table[0].dataset
        key = [name for name in one.key if name != one.recorded_column] or list(one.key)
        with self.open(*table) as db:
            known = [{row[0]: row[1] for row in db.execute(f"DESCRIBE t{n}").fetchall()} for n in (0, 1)]
            shared = [name for name in known[0] if name in known[1]]
            if unknown := [name for name in key if name not in shared]:
                raise NoesisError("unknown_column", f"{one.id} has no column {', '.join(unknown)} in both vintages")

            def column(name: str) -> str:
                if name not in shared:
                    raise NoesisError("unknown_column", f"{one.id} has no column {name!r} in both vintages")
                return quote(name)

            keys = ", ".join(map(quote, key))
            for n in (0, 1):
                where, own = self._seen(table[n], known[n], when[n])
                for each in filters:
                    clause, more = _condition(each, column)
                    where.append(clause)
                    own += more
                last = (
                    f"QUALIFY row_number() OVER (PARTITION BY {keys} ORDER BY {quote(one.recorded_column)} DESC) = 1"
                    if one.recorded_column
                    else ""
                )
                db.execute(
                    f"CREATE TEMP TABLE v{n} AS SELECT {', '.join(map(quote, shared))} FROM t{n} "
                    f"WHERE {' AND '.join(where) or 'true'} {last}",
                    own,
                )
                twice = db.execute(f"SELECT 1 FROM v{n} GROUP BY {keys} HAVING count(*) > 1 LIMIT 1").fetchone()
                if twice:
                    raise NoesisError(
                        "key_not_unique", f"{one.id}: the key in pack.toml ({', '.join(key)}) is not unique"
                    )
            compared = [name for name in shared if name not in key and name != one.recorded_column]
            changed = " OR ".join(f"a.{quote(name)} IS DISTINCT FROM b.{quote(name)}" for name in compared) or "false"
            meet = " AND ".join(f"a.{quote(name)} IS NOT DISTINCT FROM b.{quote(name)}" for name in key)
            fields = [f"{side}.{quote(name)}" for side in "ab" for name in shared]
            db.execute(
                f"CREATE TEMP TABLE d AS SELECT CASE WHEN a.__there IS NULL THEN 'added' WHEN b.__there IS NULL THEN 'removed' "
                f"ELSE 'changed' END AS what, {', '.join(f'{f} AS f{n}' for n, f in enumerate(fields))} "
                f"FROM (SELECT *, 1 AS __there FROM v0) a FULL OUTER JOIN (SELECT *, 1 AS __there FROM v1) b ON {meet} "
                f"WHERE a.__there IS NULL OR b.__there IS NULL OR {changed}"
            )
            counts = dict(db.execute("SELECT what, count(*) FROM d GROUP BY what").fetchall())
            rows = db.execute(f"SELECT * FROM d ORDER BY ALL LIMIT {limit}").fetchall()
        width = len(shared)
        changes = []
        for what, *cells in rows:
            before, after = (
                dict(zip(shared, map(plain, part), strict=True)) for part in (cells[:width], cells[width:])
            )
            side = after if what == "added" else before
            entry: dict[str, Any] = {"change": what, "key": {name: side[name] for name in key}}
            if what == "changed":
                entry["fields"] = {
                    name: {"from": before[name], "to": after[name]} for name in compared if before[name] != after[name]
                }
            else:
                entry["row"] = {name: side[name] for name in shared if name not in key}
            changes.append(entry)
        total = sum(counts.values())
        return {
            "counts": {name: counts.get(name, 0) for name in ("added", "removed", "changed")},
            "changes": changes,
            "truncated": total > len(changes),
            "from": table[0].citation(),
            "to": table[1].citation(),
            "columns_added": [n for n in known[1] if n not in known[0]],
            "columns_removed": [n for n in known[0] if n not in known[1]],
        }

    def figure(self, table: Table, where: Mapping[str, Any], as_of: AsOf | None = None) -> dict[str, Any]:
        """One row, and what the pack says about its uncertainty. The names are those of ``verifier.quantity``."""
        spec = table.dataset.statistics
        if spec is None:
            raise NoesisError(
                "no_statistics", f"{table.dataset.id} does not say which column is a figure ([datasets.statistics])"
            )
        if not where:
            raise NoesisError("invalid_query", "say which row the claim is about")
        filters = [{"column": name, "op": "eq", "value": value} for name, value in where.items()]
        latest = [f"-{table.dataset.recorded_column}"] if table.dataset.recorded_column else []
        found = self.query(table, filters=filters, order_by=latest, limit=2, as_of=as_of)
        if not found["rows"]:
            raise NoesisError("no_such_row", f"{table.dataset.id} has no row with {dict(where)} that was known then")
        names = [column["name"] for column in found["columns"]]
        rows = [dict(zip(names, row, strict=True)) for row in found["rows"]]
        same = [name for name in table.dataset.key if name != table.dataset.recorded_column]
        if len(rows) > 1 and (not latest or [rows[0][n] for n in same] != [rows[1][n] for n in same]):
            raise NoesisError("ambiguous_row", f"{found['total']} rows fit; name all of the key: {', '.join(same)}")
        figure: dict[str, Any] = {"snapshot_id": table.snapshot_id}
        for name, source in spec.items():
            if isinstance(source, Mapping):
                figure[name] = source["is"]
            elif source not in rows[0]:
                raise NoesisError(
                    "unknown_column", f"pack.toml names the column {source}, which {table.dataset.id} does not have"
                )
            else:
                figure[name] = rows[0][source]
        if "unit" not in figure and spec["value"] in table.units:
            figure["unit"] = table.units[spec["value"]]
        return {"figure": figure, "row": rows[0], "citation": table.citation()}


def _condition(one: Mapping[str, Any], column: Any) -> tuple[str, list[Any]]:
    """{"column": ..., "op": eq|ne|lt|le|gt|ge|in|contains|is_null, "value": ...} as SQL with parameters."""
    if not isinstance(one, Mapping) or not isinstance(one.get("column"), str) or set(one) - {"column", "op", "value"}:
        raise NoesisError("invalid_query", 'a filter is {"column": name, "op": "eq", "value": value}')
    name, op, value = column(one["column"]), one.get("op", "eq"), one.get("value")
    simple = isinstance(value, str | int | float | bool)
    if op in OPERATORS and simple:
        return f"{name} {OPERATORS[op]} ?", [value]
    if (
        op == "in"
        and isinstance(value, list)
        and 0 < len(value) <= 200
        and all(isinstance(v, str | int | float | bool) for v in value)
    ):
        return f"{name} IN ({', '.join('?' * len(value))})", list(value)
    if op == "contains" and isinstance(value, str):
        return f"contains(lower(CAST({name} AS VARCHAR)), lower(?))", [value]
    if op == "is_null" and value in (None, True, False):
        return f"{name} IS {'NOT ' if value is False else ''}NULL", []
    raise NoesisError(
        "invalid_query", f"op is one of {', '.join([*OPERATORS, 'in', 'contains', 'is_null'])}, with a value that fits"
    )

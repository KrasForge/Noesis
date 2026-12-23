"""Row-by-row work on a few tables, written to DuckDB in one go.

A store that compares each record with what it already has runs a handful of small statements per record. DuckDB is
made for few large statements: 18,000 registrants cost it minutes and gigabytes. ``staged`` gives the store a SQLite
copy of the rows it needs and puts the rows it adds into DuckDB in bulk, in one transaction.

    with staged(conn, DDL, {"entries": ("namespace=?", [ns])}, index={"entries": "namespace, entry_id"}) as fast:
        fast.execute("INSERT OR IGNORE INTO entries VALUES (?,?,?)", [...])

The tables may only be added to: an UPDATE or DELETE is refused. Nothing is written when the block raises.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

BATCH = 2_000


class _Appending:
    """The ``execute`` of a DuckDB connection, over SQLite."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self._db = db

    def execute(self, sql: str, parameters: Sequence[Any] | None = None) -> sqlite3.Cursor:
        if sql.split(None, 1)[0].upper() not in {"SELECT", "INSERT", "WITH"}:
            raise ValueError(f"staged tables can only be read and added to: {sql[:60]}")
        return self._db.execute(sql, parameters or [])


@contextmanager
def staged(
    conn: Any,
    ddl: str,
    tables: Mapping[str, tuple[str, Sequence[Any]] | None],
    *,
    index: Mapping[str, str] | None = None,
) -> Iterator[_Appending]:
    """``tables`` names each table to work on and which of its rows are needed (``None``: none of them)."""
    db = sqlite3.connect(":memory:", isolation_level=None)
    try:
        db.executescript(ddl)
        known = {}
        for table, needed in tables.items():
            if needed is not None:
                where, parameters = needed
                rows = conn.execute(f'SELECT * FROM "{table}" WHERE {where}', list(parameters))
                while batch := rows.fetchmany(BATCH):
                    db.executemany(f'INSERT INTO "{table}" VALUES ({",".join("?" * len(batch[0]))})', batch)
            known[table] = db.execute(f'SELECT coalesce(max(rowid), 0) FROM "{table}"').fetchone()[0]
        for table, columns in (index or {}).items():
            db.execute(f'CREATE INDEX "staged_{table}" ON "{table}" ({columns})')
        db.execute("BEGIN")
        yield _Appending(db)
        conn.execute("BEGIN")
        try:
            for table in tables:
                _append(conn, db, table, known[table])
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        db.close()


def _append(conn: Any, db: sqlite3.Connection, table: str, after: int) -> None:
    types = [row[1] for row in conn.execute(f'SELECT name, type FROM pragma_table_info(\'{table}\')').fetchall()]
    values = ", ".join(f"unnest(CAST(? AS {kind}[]))" for kind in types)
    rows = db.execute(f'SELECT * FROM "{table}" WHERE rowid > ? ORDER BY rowid', [after])
    while batch := rows.fetchmany(BATCH):
        conn.execute(f'INSERT INTO "{table}" SELECT {values}', [list(column) for column in zip(*batch, strict=True)])

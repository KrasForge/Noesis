"""One DuckDB instance for everything a server process does with the warehouse.

DuckDB lets one process write a file, and within that process it refuses a second open with another
access mode. The API keeps a writable handle, the MCP tools open the file per call, read-only for
reads. In one process the second of the two always failed. :func:`share_warehouse` makes every
``duckdb.connect`` to the warehouse file a cursor of one instance: readers and writers then run side
by side under DuckDB's own snapshots, and nobody waits for a file lock.

A caller that asks for ``read_only=True`` gets a cursor inside a read-only transaction, so it still
cannot write, and it reads one consistent state until it closes the cursor.

Only a server calls this (``src/api/cluster.py``). Without it nothing changes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import duckdb

_original: Any = None


def share_warehouse(path: str) -> duckdb.DuckDBPyConnection:
    """Open ``path`` for this process and route later opens of it here. Returns the owning handle."""
    global _original
    if _original is not None:
        raise RuntimeError("this process already shares a warehouse")
    target = Path(path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    original = duckdb.connect
    owner = original(str(target))

    def connect(database: Any = ":memory:", read_only: bool = False, *args: Any, **kwargs: Any) -> Any:
        if str(database).startswith(":") or Path(str(database)).resolve() != target:
            return original(database, read_only, *args, **kwargs)
        cursor = owner.cursor()
        if read_only:
            cursor.execute("BEGIN TRANSACTION READ ONLY")
        return cursor

    _original = original
    duckdb.connect = connect  # type: ignore[assignment]
    return owner


def unshare_warehouse(owner: duckdb.DuckDBPyConnection) -> None:
    """Undo :func:`share_warehouse` and close the instance."""
    global _original
    if _original is not None:
        duckdb.connect = _original
        _original = None
    owner.close()

"""Freezing an area: its tables once to Parquet, and the proof that no row was lost (NOESIS-201B).

``cold_manifest.json`` has, for each file, the rows of the source, the rows read back from the file, and its digest.
An export goes to a directory beside the target and is moved there when it is complete. It never overwrites one.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import duckdb

from ..errors import NoesisError
from ..times import now
from . import COLD_CONTRACT, COLD_MANIFEST, file_sha256, quote


def export(database: Path, area: str, tables: Sequence[str], cold: Path) -> dict[str, Any]:
    if not re.fullmatch(r"[a-z][a-z0-9_]*", area) or not tables:
        raise NoesisError("invalid_export", "an export needs the name of an area, and tables")
    if bad := [name for name in tables if not re.fullmatch(r"[a-z][a-z0-9_]*", name)]:
        raise NoesisError("invalid_export", f"not the name of a table: {', '.join(bad)}")
    target = cold / area
    if target.exists():
        raise NoesisError("already_frozen", f"{target} is there already; a frozen area does not change")
    cold.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f".{area}-", dir=cold))
    try:
        with duckdb.connect(str(database), read_only=True) as db:
            entries = {f"{name}.parquet": _one(db, name, work / f"{name}.parquet") for name in tables}
        manifest = {"contract": COLD_CONTRACT, "area": area, "exported_at": now(), "tables": entries}
        (work / COLD_MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        work.chmod(0o755)
        os.rename(work, target)
    except duckdb.Error as error:
        raise NoesisError("export_failed", str(error).splitlines()[0]) from error
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return manifest


def _one(db: duckdb.DuckDBPyConnection, name: str, file: Path) -> dict[str, Any]:
    path = str(file).replace("'", "''")
    source = (db.execute(f"SELECT count(*) FROM {quote(name)}").fetchone() or (0,))[0]
    db.execute(f"COPY (SELECT * FROM {quote(name)}) TO '{path}' (FORMAT parquet, COMPRESSION zstd)")
    rows = (db.execute(f"SELECT count(*) FROM read_parquet('{path}')").fetchone() or (0,))[0]
    lost = (
        db.execute(
            f"SELECT count(*) FROM (SELECT * FROM {quote(name)} EXCEPT ALL SELECT * FROM read_parquet('{path}'))"
        ).fetchone()
        or (0,)
    )[0]
    if rows != source or lost:
        raise NoesisError("export_failed", f"{name}: {source} rows in the database, {rows} in the file, {lost} differ")
    return {"rows": rows, "source_rows": source, "sha256": file_sha256(file)}

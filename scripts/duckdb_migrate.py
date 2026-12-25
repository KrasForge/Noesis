#!/usr/bin/env python3
"""META-102: Atomic DuckDB ``EXPORT DATABASE`` / ``IMPORT DATABASE`` migration helper.

DuckDB storage formats can change across major versions (e.g., ``1.x`` -> ``2.x``). This script
exports a database to Parquet/CSV + SQL DDL with a row-count/view manifest, imports it into a
fresh temporary database under the target DuckDB version, verifies table counts and views against
the manifest, and atomically replaces the target database file only after verification succeeds.

Examples:
    # Two-stage upgrade across DuckDB major versions (old venv -> new venv):
    old-venv/bin/python scripts/duckdb_migrate.py export local_warehouse.duckdb /tmp/stage
    new-venv/bin/python scripts/duckdb_migrate.py import /tmp/stage local_warehouse.duckdb

    # Single-command atomic in-place rebuild / compaction:
    python scripts/duckdb_migrate.py migrate local_warehouse.duckdb
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import sys
import tempfile
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb

MANIFEST_FILE = "manifest.json"
MANIFEST_SCHEMA = "noesis.duckdb-migration-v1"
SUPPORTED_FORMATS = ("parquet", "csv")


class MigrationError(RuntimeError):
    """Raised when an export, import, or verification step fails closed."""


def _sql_literal(path: Path) -> str:
    return "'" + str(path).replace("'", "''") + "'"


def _sql_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _inspect_database(con: duckdb.DuckDBPyConnection) -> tuple[dict[str, int], list[str]]:
    tables: dict[str, int] = {}
    table_rows = con.execute(
        "SELECT schema_name, table_name FROM duckdb_tables() WHERE NOT internal ORDER BY schema_name, table_name"
    ).fetchall()
    for schema_name, table_name in table_rows:
        qualified = f"{_sql_ident(schema_name)}.{_sql_ident(table_name)}"
        row = con.execute(f"SELECT count(*) FROM {qualified}").fetchone()
        key = table_name if schema_name == "main" else f"{schema_name}.{table_name}"
        tables[key] = int(row[0]) if row else 0

    view_rows = con.execute(
        "SELECT schema_name, view_name FROM duckdb_views() WHERE NOT internal ORDER BY schema_name, view_name"
    ).fetchall()
    views = [
        view_name if schema_name == "main" else f"{schema_name}.{view_name}"
        for schema_name, view_name in view_rows
    ]
    return tables, views


def _wal_path(db_path: Path) -> Path:
    return Path(f"{db_path}.wal")


def export_database(
    source: Path,
    staging_dir: Path,
    *,
    fmt: str = "parquet",
    force: bool = False,
) -> dict[str, Any]:
    """Export ``source`` DuckDB file atomically into ``staging_dir`` with a verification manifest."""
    if fmt not in SUPPORTED_FORMATS:
        raise MigrationError(f"unsupported export format {fmt!r}; expected one of {SUPPORTED_FORMATS}")
    source = source.resolve()
    staging_dir = staging_dir.resolve()
    if not source.is_file():
        raise MigrationError(f"source database does not exist: {source}")
    if staging_dir.exists():
        if not force:
            raise MigrationError(f"staging directory already exists: {staging_dir} (pass --force to replace)")
        if not staging_dir.is_dir():
            raise MigrationError(f"staging path is not a directory: {staging_dir}")

    staging_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=f".{staging_dir.name}.export-", dir=staging_dir.parent))
    try:
        try:
            with duckdb.connect(str(source), read_only=True) as con:
                tables, views = _inspect_database(con)
                con.execute(f"EXPORT DATABASE {_sql_literal(tmp_dir)} (FORMAT {fmt.upper()})")
        except duckdb.Error as error:
            raise MigrationError(f"EXPORT DATABASE failed for {source}: {error}") from error

        manifest: dict[str, Any] = {
            "schema": MANIFEST_SCHEMA,
            "duckdb_version": duckdb.__version__,
            "source": str(source),
            "format": fmt,
            "tables": tables,
            "views": views,
            "exported_at": datetime.now(UTC).isoformat(),
        }
        (tmp_dir / MANIFEST_FILE).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        if staging_dir.exists():
            shutil.rmtree(staging_dir)
        os.rename(tmp_dir, staging_dir)
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise

    return manifest | {"staging_dir": str(staging_dir)}


def import_database(
    staging_dir: Path,
    target: Path,
    *,
    backup: Path | None = None,
    keep_backup: bool = True,
) -> dict[str, Any]:
    """Import ``staging_dir`` into a temp DuckDB file, verify against manifest, and atomically swap into ``target``."""
    staging_dir = staging_dir.resolve()
    target = target.resolve()
    if not staging_dir.is_dir():
        raise MigrationError(f"staging directory does not exist: {staging_dir}")
    for required in ("schema.sql", "load.sql"):
        if not (staging_dir / required).is_file():
            raise MigrationError(f"staging directory is missing {required}: {staging_dir}")

    manifest_path = staging_dir / MANIFEST_FILE
    manifest: dict[str, Any] | None = None
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise MigrationError(f"invalid {MANIFEST_FILE}: {error}") from error

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_db = target.parent / f".{target.name}.import-{os.getpid()}-{uuid.uuid4().hex[:8]}.tmp"
    backup_written: Path | None = None
    try:
        try:
            with duckdb.connect(str(tmp_db)) as con:
                con.execute(f"IMPORT DATABASE {_sql_literal(staging_dir)}")
                tables, views = _inspect_database(con)
                con.execute("CHECKPOINT")
        except duckdb.Error as error:
            raise MigrationError(f"IMPORT DATABASE failed from {staging_dir}: {error}") from error

        if manifest is not None:
            expected_tables = manifest.get("tables")
            expected_views = manifest.get("views")
            if expected_tables != tables:
                raise MigrationError(
                    f"table row-count mismatch after import: expected {expected_tables}, got {tables}"
                )
            if expected_views is not None and sorted(expected_views) != sorted(views):
                raise MigrationError(f"view mismatch after import: expected {expected_views}, got {views}")

        # Remove any stray temp WAL after clean checkpoint/close.
        with contextlib.suppress(FileNotFoundError):
            _wal_path(tmp_db).unlink()

        if target.exists() and keep_backup:
            backup_path = backup.resolve() if backup is not None else Path(f"{target}.bak")
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_backup = backup_path.parent / f".{backup_path.name}.{uuid.uuid4().hex[:8]}.tmp"
            try:
                shutil.copy2(target, tmp_backup)
                os.replace(tmp_backup, backup_path)
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    tmp_backup.unlink()
                raise
            backup_written = backup_path

        os.replace(tmp_db, target)
        with contextlib.suppress(FileNotFoundError):
            _wal_path(target).unlink()
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            tmp_db.unlink()
        with contextlib.suppress(FileNotFoundError):
            _wal_path(tmp_db).unlink()
        raise

    return {
        "schema": MANIFEST_SCHEMA,
        "duckdb_version": duckdb.__version__,
        "target": str(target),
        "backup": str(backup_written) if backup_written is not None else None,
        "tables": tables,
        "views": views,
        "verified": manifest is not None,
    }


def migrate_database(
    source: Path,
    target: Path | None = None,
    *,
    fmt: str = "parquet",
    backup: Path | None = None,
    keep_backup: bool = True,
    keep_staging: Path | None = None,
) -> dict[str, Any]:
    """Run an atomic export -> import -> verify -> swap migration."""
    source = source.resolve()
    destination = source if target is None else target.resolve()
    if keep_staging is not None:
        staging_dir = keep_staging.resolve()
        exported = export_database(source, staging_dir, fmt=fmt, force=True)
        imported = import_database(staging_dir, destination, backup=backup, keep_backup=keep_backup)
        return imported | {"source": str(source), "staging_dir": str(staging_dir), "exported_version": exported["duckdb_version"]}

    staging_parent = destination.parent
    staging_parent.mkdir(parents=True, exist_ok=True)
    scratch_root = Path(tempfile.mkdtemp(prefix=".duckdb-migrate-stage-", dir=staging_parent))
    try:
        staging_dir = scratch_root / "export"
        exported = export_database(source, staging_dir, fmt=fmt)
        imported = import_database(staging_dir, destination, backup=backup, keep_backup=keep_backup)
        return imported | {"source": str(source), "exported_version": exported["duckdb_version"]}
    finally:
        shutil.rmtree(scratch_root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="duckdb_migrate.py", description=__doc__)
    sub = top.add_subparsers(dest="command", required=True)

    exp = sub.add_parser("export", help="export a DuckDB file to a staging directory with manifest.json")
    exp.add_argument("source", type=Path, help="source .duckdb file")
    exp.add_argument("staging_dir", type=Path, help="output staging directory")
    exp.add_argument("--format", choices=SUPPORTED_FORMATS, default="parquet")
    exp.add_argument("--force", action="store_true", help="replace an existing staging directory")

    imp = sub.add_parser("import", help="import a staging directory into a DuckDB file atomically")
    imp.add_argument("staging_dir", type=Path, help="staging directory created by export")
    imp.add_argument("target", type=Path, help="target .duckdb file")
    imp.add_argument("--backup", type=Path, help="backup path if target exists (default: <target>.bak)")
    imp.add_argument("--no-backup", action="store_true", help="skip writing a backup before replacing target")

    mig = sub.add_parser("migrate", help="atomic export + import + verify (+ in-place swap if target omitted)")
    mig.add_argument("source", type=Path, help="source .duckdb file")
    mig.add_argument("target", type=Path, nargs="?", help="target .duckdb file (default: replace source in place)")
    mig.add_argument("--format", choices=SUPPORTED_FORMATS, default="parquet")
    mig.add_argument("--backup", type=Path, help="backup path if target exists (default: <target>.bak)")
    mig.add_argument("--no-backup", action="store_true", help="skip writing a backup before replacing target")
    mig.add_argument("--keep-staging", type=Path, help="retain exported staging files in this directory")
    return top


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "export":
            result = export_database(args.source, args.staging_dir, fmt=args.format, force=args.force)
        elif args.command == "import":
            result = import_database(
                args.staging_dir, args.target, backup=args.backup, keep_backup=not args.no_backup
            )
        else:
            result = migrate_database(
                args.source,
                args.target,
                fmt=args.format,
                backup=args.backup,
                keep_backup=not args.no_backup,
                keep_staging=args.keep_staging,
            )
    except (MigrationError, OSError) as error:
        print(json.dumps({"error": "migration_failed", "message": str(error)}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

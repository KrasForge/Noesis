"""Unit tests for coordinated DuckDB pin and atomic migration helper (META-102)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import duckdb
import pytest
from support import CLAIM, two_reports, world

from noesis.kb.store import Warehouse
from noesis.service import Service
from noesis.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "duckdb_migrate.py"


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("duckdb_migrate", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pyproject_pins_duckdb_coordinated_with_metron() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps: list[str] = pyproject["project"]["dependencies"]
    assert "duckdb>=1.4,<2.0" in deps


def test_export_and_import_preserves_noesis_warehouse_losslessly(tmp_path: Path) -> None:
    mod = _load_script()
    svc = world(tmp_path)
    two_reports(svc)
    before_counts = svc.warehouse.counts()
    before_verdict = svc.verify_claim(CLAIM)["verdict"]
    svc.close()

    source = tmp_path / "home" / "local_warehouse.duckdb"
    staging = tmp_path / "staging"
    target = tmp_path / "migrated" / "local_warehouse.duckdb"

    exported = mod.export_database(source, staging)
    assert exported["schema"] == "noesis.duckdb-migration-v1"
    assert exported["duckdb_version"] == duckdb.__version__
    assert exported["tables"]["documents"] == before_counts["documents"]
    assert exported["tables"]["publications"] == before_counts["publications"]
    assert exported["tables"]["spans"] == before_counts["spans"]
    assert "claims" in exported["views"]
    assert (staging / "manifest.json").is_file()
    assert (staging / "schema.sql").is_file()
    assert (staging / "load.sql").is_file()

    imported = mod.import_database(staging, target)
    assert imported["verified"] is True
    assert imported["backup"] is None
    assert imported["tables"] == exported["tables"]
    assert imported["views"] == exported["views"]
    assert target.is_file()

    # Reopen the migrated file with Noesis Warehouse & Service to confirm FLOAT[256] vectors and views work.
    with Warehouse(target, "256MB", 1) as reopened:
        assert reopened.counts() == before_counts

    migrated_home = tmp_path / "migrated"
    migrated_svc = Service(
        Settings(migrated_home, tmp_path / "packs", tmp_path / "metron", tmp_path / "cold", memory="256MB", threads=1, areas="all")
    )
    try:
        answer = migrated_svc.verify_claim(CLAIM)
        assert answer["verdict"] == before_verdict == "SUPPORTED"
        assert answer["effective_origins"] == 2
    finally:
        migrated_svc.close()


def test_in_place_atomic_migrate_creates_backup_and_leaves_no_temp_files(tmp_path: Path) -> None:
    mod = _load_script()
    svc = world(tmp_path)
    two_reports(svc)
    before_counts = svc.warehouse.counts()
    svc.close()

    db_path = tmp_path / "home" / "local_warehouse.duckdb"
    result = mod.migrate_database(db_path)
    backup = Path(result["backup"])
    assert backup == Path(f"{db_path}.bak") and backup.is_file()
    assert result["verified"] is True

    # Ensure no leftover temp files or staging dirs remain in home/.
    leftovers = [p.name for p in db_path.parent.iterdir() if ".tmp" in p.name or "migrate-stage" in p.name]
    assert leftovers == []

    with Warehouse(db_path, "256MB", 1) as reopened:
        assert reopened.counts() == before_counts


def test_import_fails_closed_on_manifest_mismatch_and_preserves_existing_target(tmp_path: Path) -> None:
    mod = _load_script()
    svc = world(tmp_path)
    two_reports(svc)
    svc.close()

    source = tmp_path / "home" / "local_warehouse.duckdb"
    staging = tmp_path / "staging"
    mod.export_database(source, staging)

    # Create a pre-existing sentinel target database to verify it is NOT overwritten on failure.
    target = tmp_path / "existing.duckdb"
    with duckdb.connect(str(target)) as con:
        con.execute("CREATE TABLE sentinel AS SELECT 42 AS answer")
    original_bytes = target.read_bytes()

    # Tamper with expected row count in manifest.json.
    manifest_path = staging / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["tables"]["documents"] = 999
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(mod.MigrationError, match="row-count mismatch"):
        mod.import_database(staging, target)

    # Original target must remain untouched and no temporary files left behind.
    assert target.read_bytes() == original_bytes
    assert [p.name for p in tmp_path.iterdir() if ".tmp" in p.name] == []


def test_cli_export_import_and_error_exit(tmp_path: Path) -> None:
    svc = world(tmp_path)
    two_reports(svc)
    svc.close()

    source = tmp_path / "home" / "local_warehouse.duckdb"
    staging = tmp_path / "cli_stage"
    target = tmp_path / "cli_target.duckdb"

    exp = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "export", str(source), str(staging)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert exp.returncode == 0, exp.stderr
    assert json.loads(exp.stdout)["tables"]["documents"] == 2

    imp = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "import", str(staging), str(target)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert imp.returncode == 0, imp.stderr
    assert json.loads(imp.stdout)["verified"] is True

    missing = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "export", str(tmp_path / "nope.duckdb"), str(tmp_path / "out")],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert missing.returncode == 1
    assert json.loads(missing.stderr)["error"] == "migration_failed"

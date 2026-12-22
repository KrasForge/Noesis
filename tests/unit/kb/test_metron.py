"""Reading a Metron lakehouse: claims against vintages, citations, and no write anywhere.

``tests/fixtures/metron/lakehouse`` was made by Metron itself from a few rows of
the ECB Real Time Database; ``make.py`` beside it makes it again.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import sys
import types
from pathlib import Path

import duckdb
import pytest

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "tests" / "fixtures" / "metron" / "lakehouse"
UNEMPLOYMENT, GDP = "RTD.M.S0.S.L_UNETO.F", "RTD.Q.S0.S.G_GDPM_TO_C.E"
HISTORY = json.loads((FIXTURE / "macro_vintages" / "current_manifest.json").read_text())["history"]


class _StubMCP:
    def __init__(self, name):
        self.name = name

    def tool(self, **_kwargs):
        return lambda fn: fn


def _server(monkeypatch, name):
    stub = types.ModuleType("fastmcp")
    stub.FastMCP = _StubMCP
    monkeypatch.setitem(sys.modules, "fastmcp", stub)
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", ROOT / "tools" / name / "server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _state(directory: Path) -> dict[str, tuple[str, int]]:
    return {str(p.relative_to(directory)): (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
            for p in sorted(directory.rglob("*")) if p.is_file()}


@pytest.fixture()
def lakehouse(tmp_path, monkeypatch):
    root = tmp_path / "lakehouse"
    shutil.copytree(FIXTURE, root)
    monkeypatch.setenv("NOESIS_METRON_ROOT", str(root))
    return root


@pytest.fixture()
def warehouse(tmp_path, monkeypatch):
    """A warehouse with a table of its own, so that a write would show."""
    home = tmp_path / "warehouse"
    home.mkdir()
    conn = duckdb.connect(str(home / "local_warehouse.duckdb"))
    conn.execute("CREATE TABLE documents AS SELECT 'd1' AS document_id, 'news' AS source_type, "
                 "'en' AS language, 1 AS ingested_at")
    conn.close()
    monkeypatch.setenv("NOESIS_DB_PATH", str(home / "local_warehouse.duckdb"))
    return home


@pytest.fixture()
def statistics(monkeypatch):
    return _server(monkeypatch, "statistics_mcp")


def test_a_revised_value_is_judged_by_what_was_known_and_nothing_is_written(statistics, lakehouse, warehouse):
    before = _state(warehouse), _state(lakehouse)
    # "Unemployment in the euro area was 7.4 % in May 2020": so it was published in July 2020, later it was 7.7.
    then = statistics.check_metron_claim(UNEMPLOYMENT, "2020-05", "equals", "7.4", as_of="2020-08-01")
    now = statistics.check_metron_claim(UNEMPLOYMENT, "2020-05", "equals", "7.4", as_of="2026-12-01")
    revised = statistics.check_metron_claim(UNEMPLOYMENT, "2020-05", "equals", "7.7", as_of="2026-12-01")
    assert statistics.metron_series()["count"] == 3
    assert (_state(warehouse), _state(lakehouse)) == before

    assert (then["verdict"], then["observed"]["value"]) == ("supported", 7.4243)
    assert (now["verdict"], now["observed"]["value"]) == ("contradicted", 7.7)
    assert revised["verdict"] == "supported"
    assert then["released_at"] == {"2020-05": "2020-07-15 13:30:00"} and then["unit"] == "percent"
    assert then["citation"] == {"publisher": "metron", "asset": "macro_vintages", **{
        key: HISTORY[-1][key] for key in ("snapshot_id", "data_sha256", "recorded_at")}}


def test_the_warehouse_is_not_even_opened(statistics, lakehouse, monkeypatch):
    monkeypatch.setenv("NOESIS_DB_PATH", str(lakehouse / "missing" / "warehouse.duckdb"))
    monkeypatch.setattr(statistics, "_warehouse_ro", lambda: pytest.fail("opened"))
    assert statistics.check_metron_claim(UNEMPLOYMENT, "2020-05", "equals", "7.7")["verdict"] == "supported"


def check(statistics, *arguments, **more):
    return statistics.check_metron_claim(*arguments, **more)


@pytest.mark.parametrize(("series", "period", "direction", "value", "as_of", "verdict"), [
    (UNEMPLOYMENT, "2020-05", "equals", "7.4", "2020-07-14", "unverifiable"),  # not published yet
    (UNEMPLOYMENT, "2020-05", "equals", "7.4", "2020-07-15", "supported"),  # a date counts to its end
    (UNEMPLOYMENT, "2020-05", "equals", "7.4", "2020-07-15T13:29:59+00:00", "unverifiable"),
    (UNEMPLOYMENT, "2020-05", "equals", "7.4", "2020-07-15T15:30:00+02:00", "supported"),
    (UNEMPLOYMENT, "1993-01", "equals", "9.18", "2008-05-01", "supported"),
    (UNEMPLOYMENT, "1993-01", "equals", "9.18", "2009-01-01", "unverifiable"),  # withdrawn since
    (UNEMPLOYMENT, "2020-05", "exceeds", "7.6", "2026-12-01", "supported"),
    (UNEMPLOYMENT, "2020-05", "below", "7.6", "2026-12-01", "contradicted"),
    (UNEMPLOYMENT, "2020-04..2020-05", "rose", None, "2026-12-01", "supported"),
    (UNEMPLOYMENT, "2020-05", "fell", None, "2020-08-01", "contradicted"),
    (GDP, "2020-Q2", "fell", None, "2020-10-01", "supported"),
    (GDP, "2020-Q2", "equals", "2.42e6", "2020-10-01", "supported"),
    (GDP, "2020-Q2", "equals", "2.42e6", "2026-12-01", "contradicted"),
    (GDP, "2031-Q1", "equals", "1", None, "unverifiable"),
])
def test_verdicts(statistics, lakehouse, series, period, direction, value, as_of, verdict):
    assert check(statistics, series, period, direction, value, as_of=as_of)["verdict"] == verdict


@pytest.mark.parametrize(("arguments", "reason"), [
    (("nope", "2020-05", "equals", "7.4"), "no series"),
    ((UNEMPLOYMENT, "2020-05", "equals", "many"), "value is a number"),
    ((UNEMPLOYMENT, "2020-05", "equals", None), "value is a number"),
    ((UNEMPLOYMENT, "2020-05", "rose", "2"), "compares two periods"),
    ((UNEMPLOYMENT, "2020-04..2020-05", "equals", "7.4"), "one period"),
    ((UNEMPLOYMENT, "2020-05", "equals", "7.4", "yesterday"), "as_of is a date"),
    ((UNEMPLOYMENT, "2020-05", "equals", "7.4", None, -1.0), "tolerance"),
    ((UNEMPLOYMENT, "2020-05", "equals", "7.4", None, None, "../../x"), "no snapshot"),
])
def test_a_wrong_question_has_a_reason_and_no_verdict(statistics, lakehouse, arguments, reason):
    result = check(statistics, *arguments)
    assert result["verdict"] == "unverifiable" and reason in result["reason"] and result["citation"] is None


def test_an_older_citation_can_be_checked_again(statistics, lakehouse):
    old = check(statistics, UNEMPLOYMENT, "2020-05", "equals", "7.7", snapshot_id=HISTORY[0]["snapshot_id"])
    assert (old["verdict"], old["observed"]["value"]) == ("contradicted", 7.64971)
    assert old["citation"]["data_sha256"] == HISTORY[0]["data_sha256"] != HISTORY[-1]["data_sha256"]


def test_a_changed_file_or_receipt_is_not_cited(statistics, lakehouse):
    home = lakehouse / "macro_vintages" / "snapshots"
    current, other = home / HISTORY[-1]["snapshot_id"], home / HISTORY[0]["snapshot_id"]
    shutil.copy(other / "data.parquet", current / "data.parquet")
    assert "not the one Metron audited" in check(statistics, UNEMPLOYMENT, "2020-05", "equals", "7.7")["reason"]
    shutil.copy(other / "receipt.json", current / "receipt.json")
    assert "other data than the manifest" in check(statistics, UNEMPLOYMENT, "2020-05", "equals", "7.7")["reason"]


def test_a_table_with_other_columns_is_refused(statistics, lakehouse):
    path = lakehouse / "macro_vintages" / "current_manifest.json"
    path.write_text(path.read_text().replace('"released_at"', '"known_from"'))
    assert "released_at" in check(statistics, UNEMPLOYMENT, "2020-05", "equals", "7.7")["reason"]


def test_it_is_off_until_a_lakehouse_is_named(statistics, warehouse, monkeypatch):
    monkeypatch.delenv("NOESIS_METRON_ROOT", raising=False)
    assert "NOESIS_METRON_ROOT" in statistics.metron_series()["note"]
    assert check(statistics, UNEMPLOYMENT, "2020-05", "equals", "7.7")["verdict"] == "unverifiable"
    federation = _server(monkeypatch, "federation_mcp")
    assert [s["source_id"] for s in federation.federation_sources()["sources"]] == ["noesis-local"]


def test_federation_reads_the_tables_and_names_the_snapshots(lakehouse, warehouse, monkeypatch):
    before = _state(warehouse), _state(lakehouse)
    federation = _server(monkeypatch, "federation_mcp")
    result = federation.query_federated_source("metron", {
        "table": "macro_vintages", "columns": ["period_start", "released_at", "value"],
        "filters": [{"column": "period", "value": "2022-10"}]})
    assert [item["value"] for item in result["items"]] == [
        {"period_start": "2022-10-01", "released_at": "2022-12-14 14:30:00", "value": 10.6}]
    assert result["provenance"]["freshness"]["snapshots"][0]["snapshot_id"] == HISTORY[-1]["snapshot_id"]
    json.dumps(result)
    names = {c["name"] for c in federation.federation_schema("metron")["tables"]["macro_vintages"]}
    assert {"series", "released_at"} <= names
    forbidden = federation.query_federated_source("metron", {"table": "documents", "columns": ["document_id"]})
    assert forbidden["error"]["code"] == "table_forbidden"
    assert (_state(warehouse), _state(lakehouse)) == before


def test_a_broken_lakehouse_does_not_take_the_local_source_away(lakehouse, warehouse, monkeypatch):
    (lakehouse / "macro_vintages" / "current_manifest.json").write_text("{")
    sources = _server(monkeypatch, "federation_mcp").federation_sources()["sources"]
    state = {s["source_id"]: s["freshness"]["kind"] for s in sources}
    assert state == {"noesis-local": "unknown", "metron": "unavailable"}

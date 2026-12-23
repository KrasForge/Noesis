"""Switching subject areas on and off, in this repository and from a packs checkout."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from src import areas

TOOL_MODULE = '''
DEMO_WRITES = {"write_demo"}
DEMO_TOOLS = DEMO_WRITES | {"read_demo"}

def required_scopes(tool, mutability):
    return [f"knowledge:demo:{mutability}"]

def register(mcp, safe, context):
    mcp.append("demo")
'''


@pytest.fixture
def packs(tmp_path, monkeypatch):
    """A packs checkout that holds one area with a tool module and a store."""
    (tmp_path / "tools/knowledge_engine_mcp").mkdir(parents=True)
    (tmp_path / "tools/knowledge_engine_mcp/demo_area.py").write_text(TOOL_MODULE)
    (tmp_path / "src/kb").mkdir(parents=True)
    (tmp_path / "src/kb/demo_area_store.py").write_text(
        "class Projector:\n    def __init__(self, conn):\n        self.conn = conn\n"
    )
    area = {
        "id": "demo",
        "title": "Demo",
        "tools": "tools.knowledge_engine_mcp.demo_area",
        "tool_names": "DEMO_TOOLS",
        "writes": "DEMO_WRITES",
        "projectors": {"demo-record-v1": "src.kb.demo_area_store:Projector"},
    }
    (tmp_path / "areas.json").write_text(json.dumps({"contract": areas.CONTRACT, "areas": [area]}))
    monkeypatch.setenv("NOESIS_PACKS_DIR", str(tmp_path))
    monkeypatch.delenv("NOESIS_AREAS", raising=False)
    areas._known.cache_clear()
    yield tmp_path
    areas._known.cache_clear()


def _run(code: str, **env: str) -> str:
    done = subprocess.run(
        [sys.executable, "-c", code],
        cwd=areas.ROOT,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


def test_an_area_of_a_packs_checkout_is_available_and_off(packs) -> None:
    assert "demo" in areas.available()
    assert not areas.has("demo")
    assert areas.required_scopes("read_demo", "read") is None
    assert areas.disabled_owner("demo-record-v1") == "demo"
    assert {"id": "demo", "title": "Demo", "state": "available"} in areas.listing()


def test_switching_an_area_on_brings_its_tools_and_store(packs) -> None:
    out = _run(
        "from src import areas\n"
        "seen = []\n"
        "areas.register_tools(seen, None, None)\n"
        "print(seen, areas.writes('write_demo'), areas.writes('read_demo'),"
        " areas.required_scopes('read_demo', 'read'),"
        " areas.projectors()['demo-record-v1']('conn').conn)",
        NOESIS_PACKS_DIR=str(packs),
        NOESIS_AREAS="demo",
    )
    assert out == "['demo'] True False ['knowledge:demo:read'] conn"


def test_none_and_unknown_selections(packs, monkeypatch) -> None:
    monkeypatch.setenv("NOESIS_AREAS", "none")
    assert areas.enabled() == {}
    monkeypatch.setenv("NOESIS_AREAS", "demo,nonsense")
    with pytest.raises(areas.AreaError, match="nonsense"):
        areas.enabled()


def test_a_plus_adds_to_the_areas_that_are_on_anyway(packs, monkeypatch) -> None:
    default = set(areas.enabled())
    monkeypatch.setenv("NOESIS_AREAS", "+demo")
    assert set(areas.enabled()) == default | {"demo"}


def test_code_of_an_area_that_is_not_installed_names_the_remedy() -> None:
    with pytest.raises(areas.AreaMissing, match="NOESIS_PACKS_DIR"):
        from src.kb import no_such_area  # noqa: F401
    with pytest.raises(areas.AreaMissing, match="NOESIS_PACKS_DIR"):
        import src.ingestion.no_such_sources  # noqa: F401


def test_a_connector_of_an_area_that_is_not_installed_is_refused(monkeypatch) -> None:
    from src.ingestion import source_packs

    monkeypatch.setitem(source_packs.NATIVE_CONNECTOR_MODULES, "demo", "src.ingestion.no_such_sources")
    with pytest.raises(source_packs.SourcePackError, match="'demo'") as refused:
        source_packs.native_connector_module("demo")
    assert refused.value.code == "area_not_installed"


def test_a_packs_directory_without_a_list_is_refused(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("NOESIS_PACKS_DIR", str(tmp_path))
    with pytest.raises(areas.AreaError, match="no area list"):
        areas.available()


def test_a_source_of_an_area_that_is_off_is_refused_by_name(packs) -> None:
    from src.ingestion.source_pack_runtime import SourcePackRuntime
    from src.ingestion.source_packs import SourcePackError

    runtime = SourcePackRuntime.__new__(SourcePackRuntime)
    runtime.projectors, runtime.conn = {}, None
    with pytest.raises(SourcePackError, match="'demo' is not switched on"):
        runtime._projector({"mapping": {"target_schema": "demo-record-v1"}})


def test_the_server_of_an_area_is_offered_only_while_it_is_on(packs, monkeypatch) -> None:
    listed = json.loads((packs / "areas.json").read_text())
    listed["areas"][0]["server"] = {"name": "noesis-demo", "path": "tools/demo_mcp/server.py"}
    (packs / "areas.json").write_text(json.dumps(listed))
    areas._known.cache_clear()
    assert areas.servers() == {}
    monkeypatch.setenv("NOESIS_AREAS", "+demo")
    entry = areas.servers()["noesis-demo"]
    assert entry["args"] == [str(packs / "tools/demo_mcp/server.py")]
    assert entry["env"]["PYTHONPATH"] == str(areas.ROOT)

    from src.mcp_host.config import load_server_specs

    assert "noesis-demo" in {spec.name for spec in load_server_specs()}


@pytest.mark.skipif(areas.has("market"), reason="the market area answers this itself")
def test_a_report_is_not_exported_when_its_market_rights_cannot_be_checked() -> None:
    duckdb = pytest.importorskip("duckdb")
    from src.kb.authored_reports import AuthoredReportStore, ReportError

    conn = duckdb.connect()
    store = AuthoredReportStore(conn)
    state = {"content": {"sections": []}}
    assert store._market_rights(state, "alice", set(), external=True)["state"] == "not_market_backed"
    conn.execute("CREATE TABLE market_bars (id TEXT)")
    with pytest.raises(ReportError, match="market area is not installed"):
        store._market_rights(state, "alice", set(), external=True)

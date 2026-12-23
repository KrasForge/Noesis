"""Source packs can be managed with their own scope, without the full operator scope."""

import ast
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")

from tools.knowledge_engine_mcp import server

TOOLS = {
    "install_source_pack",
    "set_source_pack_enabled",
    "accept_source_pack_license",
    "run_source_pack_execution",
    "retry_source_pack_quarantine",
    "set_source_pack_schedule",
}


def _enable(monkeypatch, tmp_path, scopes):
    monkeypatch.setenv("NOESIS_MCP_PRINCIPAL", "local")
    monkeypatch.setenv("NOESIS_MCP_SCOPES", scopes)
    monkeypatch.setenv("NOESIS_WAREHOUSE_PATH", str(tmp_path / "w.duckdb"))
    monkeypatch.setenv("NOESIS_DB_PATH", str(tmp_path / "w.duckdb"))
    import duckdb

    monkeypatch.setattr(
        server,
        "_connection",
        lambda *, read_only: duckdb.connect(str(tmp_path / "w.duckdb")),
    )
    tool = server.set_source_pack_enabled
    return getattr(tool, "fn", tool)("no-such-pack", False)


def test_reading_alone_does_not_manage_packs(monkeypatch, tmp_path):
    result = _enable(monkeypatch, tmp_path, "knowledge:read")
    assert result["ok"] is False
    assert server.SOURCE_PACK_SCOPE in result["error"]["message"]


@pytest.mark.parametrize(
    "scopes", [f"knowledge:read,{server.SOURCE_PACK_SCOPE}", "operator"]
)
def test_the_pack_scope_and_the_operator_reach_the_pack_runtime(
    monkeypatch, tmp_path, scopes
):
    result = _enable(monkeypatch, tmp_path, scopes)
    assert "scope is required" not in str(result)


def test_only_the_pack_tools_accept_the_pack_scope():
    tree = ast.parse(Path(server.__file__).read_text(encoding="utf-8"))
    users = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(
            isinstance(n, ast.Name) and n.id == "SOURCE_PACK_SCOPE"
            for n in ast.walk(node)
        )
    }
    assert users == TOOLS | {"cancel_source_pack_run"}

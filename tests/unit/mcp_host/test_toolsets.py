"""A toolset hides tools; it never names one that does not exist."""

from __future__ import annotations

import asyncio
import json

import pytest
from fastmcp import FastMCP

from src.mcp_host import toolsets

KNOWN = json.loads(toolsets.CONFIG.read_text())["toolsets"]


def names(mcp) -> set[str]:
    return {tool.name for tool in asyncio.run(mcp.list_tools())}


@pytest.fixture
def server():
    mcp = FastMCP("noesis-knowledge-engine")
    for name in ("list_intake_feed_inbox", "something_rare"):
        mcp.tool(lambda: "ok", name=name)
    return mcp


def test_all_tools_without_a_choice(server, monkeypatch) -> None:
    monkeypatch.delenv(toolsets.ENV, raising=False)
    assert toolsets.apply(server) == 0
    assert len(names(server)) == 2


def test_the_everyday_set_hides_the_rest_and_refuses_calls(server, monkeypatch) -> None:
    monkeypatch.setenv(toolsets.ENV, "everyday")
    assert toolsets.apply(server) == 1
    assert names(server) == {"list_intake_feed_inbox"}
    with pytest.raises(Exception, match="something_rare"):
        asyncio.run(server.call_tool("something_rare", {}))


def test_another_server_is_left_alone(monkeypatch) -> None:
    monkeypatch.setenv(toolsets.ENV, "everyday")
    mcp = FastMCP("noesis-kb")
    mcp.tool(lambda: "ok", name="search")
    assert toolsets.apply(mcp) == 0


def test_an_unknown_set_stops_the_server(server, monkeypatch) -> None:
    monkeypatch.setenv(toolsets.ENV, "evryday")
    with pytest.raises(toolsets.ToolsetError, match="everyday"):
        toolsets.apply(server)


def test_every_named_tool_exists() -> None:
    from tools.knowledge_engine_mcp.server import mcp

    wanted = KNOWN["everyday"]["noesis-knowledge-engine"]
    assert wanted == sorted(set(wanted))
    assert set(wanted) <= names(mcp)

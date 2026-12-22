import asyncio

import pytest

pytest.importorskip("fastmcp")
from src.api import cluster


def test_paths_and_lifespan_go_to_the_right_application():
    seen = []

    def app(name):
        async def call(scope, receive, send):
            seen.append(name)
        return call
    combined = cluster.by_path(app("api"), app("mcp"))
    for scope in ({"type": "lifespan"}, {"type": "http", "path": "/mcp"}, {"type": "http", "path": "/mcp/x"},
                  {"type": "http", "path": "/mcpx"}, {"type": "http", "path": "/health"}):
        asyncio.run(combined(scope, None, None))
    assert seen == ["mcp", "mcp", "mcp", "api", "api"]


def test_it_refuses_to_start_without_certificates_or_mcp_tokens(monkeypatch):
    from src.mcp_host.transport import TransportConfigError
    for name in ("NOESIS_TLS_CERT_FILE", "NOESIS_MCP_AUTH_TOKEN", "NOESIS_MCP_AUTH_TOKENS_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NOESIS_MCP_ALLOW_UNAUTHENTICATED", "1")
    monkeypatch.setenv("NOESIS_MCP_TRANSPORT", "http")
    monkeypatch.setenv("NOESIS_SERVE_MCP", "gateway")
    with pytest.raises(SystemExit, match="NOESIS_TLS_CERT_FILE"):
        cluster.tls_files()
    with pytest.raises(TransportConfigError):
        cluster.mcp_app()

"""W3C trace context at the API and MCP edge."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.monitoring import spans

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

TRACE, CALLER = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
PARENT = f"00-{TRACE}-{CALLER}-01"


@pytest.fixture
def collected(monkeypatch):
    found = []
    monkeypatch.setattr(spans, "_exporter", type("Collected", (), {"add": staticmethod(found.append)}))
    return found


@pytest.mark.parametrize("values", [
    [], [b""], [b"garbage"], [PARENT.encode() + b"-extra"], [b"x" * 100_000], [PARENT.encode()] * 2, [b"\xff" * 55],
    [b"ff" + PARENT.encode()[2:]], [f"00-{'0' * 32}-{CALLER}-01".encode()], [f"00-{TRACE}-{'0' * 16}-01".encode()],
])
def test_only_one_valid_header_is_continued(values):
    assert spans.parse_traceparent(values) is None
    assert spans.parse_traceparent([PARENT.encode()]) == spans.SpanContext(TRACE, CALLER)


def test_a_request_through_the_apis_own_middleware_types(collected):
    from starlette.middleware.base import BaseHTTPMiddleware

    class Inner(BaseHTTPMiddleware):            # what the API's security middlewares are
        async def dispatch(self, request, call_next):
            return await call_next(request)
    app = fastapi.FastAPI()
    app.add_api_route("/api/v1/kb/{domain}/search", lambda domain, q: {"q": q})
    app.add_api_route("/health", lambda: {})
    app.add_middleware(Inner)
    app.add_middleware(spans.ServerSpans, route=spans.api_route, quiet=frozenset({"/health"}))
    client = TestClient(app)
    assert client.get("/api/v1/kb/private-domain/search?q=private-question", headers={"traceparent": PARENT}).status_code == 200
    assert client.get("/private-path", headers={"traceparent": "bad"}).status_code == 404
    client.get("/health")
    first, second = collected
    assert (first.name, first.context.trace_id, first.parent_id) == ("GET /api/v1/kb/{domain}/search", TRACE, CALLER)
    assert first.attributes["http.response.status_code"] == 200
    assert second.name == "GET {unmatched}" and second.parent_id is None and second.context.trace_id != TRACE
    assert "private" not in json.dumps([span.to_otlp() for span in collected])


def test_the_mcp_endpoint_continues_the_trace(collected, monkeypatch):
    pytest.importorskip("fastmcp")
    from src.api import cluster
    from tools.noesis_mcp import server
    monkeypatch.setattr(server.mcp, "auth", None)     # restored afterwards; other tests share the server
    monkeypatch.setenv("NOESIS_MCP_TRANSPORT", "http")
    monkeypatch.setenv("NOESIS_SERVE_MCP", "gateway")
    monkeypatch.setenv("NOESIS_MCP_AUTH_TOKEN", "t" * 40)
    with TestClient(cluster.mcp_app()) as client:
        answer = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={
            "traceparent": PARENT, "authorization": "Bearer " + "t" * 40, "accept": "application/json, text/event-stream"})
    assert answer.status_code == 200
    span, = collected
    assert (span.name, span.context.trace_id, span.parent_id) == ("POST /mcp", TRACE, CALLER)


def test_export_is_otlp_json_and_a_missing_collector_is_harmless(monkeypatch):
    received = []

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append((self.path, json.loads(self.rfile.read(int(self.headers["content-length"])))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Collector)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    span = spans.Span("GET /x", spans.SERVER, spans.SpanContext(TRACE, CALLER), None, {"http.response.status_code": 200})
    for address in (f"http://127.0.0.1:{server.server_port}", "http://127.0.0.1:1"):
        exporter = spans.Exporter(address, "noesis")
        exporter.add(span)
        exporter.close()
    server.shutdown()
    (path, body), = received
    assert path == "/v1/traces" and body["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"] == TRACE
    monkeypatch.setattr(spans, "_exporter", None)
    spans.configure("noesis", {})
    assert spans._exporter is None

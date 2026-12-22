"""Noesis for a cluster: the API, the MCP server and the outbox in the one process that owns the warehouse.

DuckDB allows one writing process per file, so the MCP server cannot run beside the API as a second
process (or pod). Here they share one instance (``src/database/shared_warehouse.py``):

* ``NOESIS_HTTP_PORT`` (8000): the API without TLS, for health probes and clients without a certificate.
* ``NOESIS_TLS_PORT`` (8443), with ``NOESIS_TLS_CERT_FILE``, ``NOESIS_TLS_KEY_FILE`` and
  ``NOESIS_TLS_CLIENT_CA_FILE``: the API and MCP (``/mcp``) with mutual TLS. Renewed certificate files are
  taken over for new connections without a restart; a new client CA needs one.
* MCP callers also need a bearer token: ``NOESIS_MCP_AUTH_TOKENS_FILE`` (see ``src/mcp_host/transport.py``).
  ``NOESIS_SERVE_MCP`` is ``knowledge-engine`` (default) or ``gateway``.
* ``NOESIS_API_KEYS_FILE``: optional JSON, ``{"nn_...": {"name": "praxis", "permissions": ["documents:ingest"]}}``.
  These keys are active after the start; a key that was replaced under its name is revoked.
* ``OTEL_EXPORTER_OTLP_ENDPOINT``: where spans go (OTLP/HTTP). A caller's ``traceparent`` is continued.
* ``NOESIS_DELIVERY_CONFIG``: a JSON file with the ``subscription_delivery`` block of
  docs/guides/subscription-delivery.md. Its events are sent every ``NOESIS_DELIVERY_SECONDS`` (5).

Run it with ``python -m src.api.cluster``.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import json
import logging
import os
import signal
import socket
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import uvicorn

logger = logging.getLogger("noesis.cluster")
MCP_SERVERS = {
    "knowledge-engine": "tools.knowledge_engine_mcp.server",
    "gateway": "tools.noesis_mcp.server",
}


class Server(uvicorn.Server):
    """Two servers share the process, so neither may install signal handlers of its own."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


def mcp_app() -> Any:
    from src.mcp_host import toolsets
    from src.mcp_host.transport import attach_auth, resolve_transport

    chosen = os.environ.get("NOESIS_SERVE_MCP", "knowledge-engine")
    if chosen not in MCP_SERVERS:
        raise SystemExit(f"NOESIS_SERVE_MCP must be one of {', '.join(MCP_SERVERS)}")
    mcp = importlib.import_module(MCP_SERVERS[chosen]).mcp
    toolsets.apply(mcp)
    # The listener is not on loopback, so this refuses to go on without tokens.
    attach_auth(mcp, {**resolve_transport(), "host": "0.0.0.0"})  # noqa: S104 - only judges the need for tokens
    # Stateless: a client keeps working when the pod is replaced.
    from src.monitoring.spans import ServerSpans

    return ServerSpans(mcp.http_app(path="/mcp", stateless_http=True), lambda scope: "/mcp")


def by_path(api: Any, mcp: Any) -> Any:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        # The API's own lifespan belongs to the plain listener; it must run once.
        path = scope.get("path", "")
        chosen = mcp if scope["type"] == "lifespan" or path == "/mcp" or path.startswith("/mcp/") else api
        await chosen(scope, receive, send)

    return app


def tls_files() -> tuple[str, str, str]:
    names = ("NOESIS_TLS_CERT_FILE", "NOESIS_TLS_KEY_FILE", "NOESIS_TLS_CLIENT_CA_FILE")
    missing = [name for name in names if not Path(os.environ.get(name, "")).is_file()]
    if missing:
        raise SystemExit("these must name existing files: " + ", ".join(missing))
    return tuple(os.environ[name] for name in names)  # type: ignore[return-value]


async def follow_certificate(context: ssl.SSLContext, cert: str, key: str, seconds: float = 30) -> None:
    def stamp() -> list[tuple[int, int]]:
        return [(s.st_mtime_ns, s.st_ino) for s in map(os.stat, (cert, key))]

    seen = stamp()
    while True:
        await asyncio.sleep(seconds)
        try:
            now = stamp()
            if now == seen:
                continue
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)  # only a matching pair goes live
            context.load_cert_chain(cert, key)
            seen = now
            logger.info("took over the renewed server certificate")
        except OSError as exc:
            logger.warning("the renewed server certificate is not usable yet: %s", exc)


def deliver(path: str, stop: threading.Event) -> None:
    """The outbox loop. It opens its own cursor and survives anything but a wrong configuration."""
    import duckdb

    from src.config.env import warehouse_path
    from src.kb.subscription_delivery_worker import SubscriptionDeliveryWorker

    config = json.loads(Path(path).read_text(encoding="utf-8"))
    worker = SubscriptionDeliveryWorker(duckdb.connect(warehouse_path()), config.get("subscription_delivery", config))
    owner = f"{socket.gethostname()}-{os.getpid()}"
    while not stop.wait(float(os.environ.get("NOESIS_DELIVERY_SECONDS", "5"))):
        try:
            result = worker.tick(owner)
            if result["attempted"]:
                logger.info("outbox: %s", {k: result[k] for k in ("attempted", "delivered", "retrying", "failed")})
        except Exception:
            logger.exception("outbox delivery failed; the events stay queued")


async def serve() -> None:
    cert, key, client_ca = tls_files()
    from src.api.app import app as api

    if declared := os.environ.get("NOESIS_API_KEYS_FILE"):
        from src.api.auth.local_api_keys import declare_api_keys

        declare_api_keys(json.loads(Path(declared).read_text(encoding="utf-8")))

    common: dict[str, Any] = {"host": "0.0.0.0", "server_header": False, "timeout_keep_alive": 30}  # noqa: S104
    plain = Server(uvicorn.Config(api, port=int(os.environ.get("NOESIS_HTTP_PORT", "8000")), **common))
    config = uvicorn.Config(
        by_path(api, mcp_app()), port=int(os.environ.get("NOESIS_TLS_PORT", "8443")), lifespan="on",
        ssl_certfile=cert, ssl_keyfile=key, ssl_ca_certs=client_ca, ssl_cert_reqs=ssl.CERT_REQUIRED, **common)
    config.load()
    secure = Server(config)
    stop = threading.Event()

    def leave() -> None:
        stop.set()
        plain.should_exit = secure.should_exit = True

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, leave)
    if delivery := os.environ.get("NOESIS_DELIVERY_CONFIG"):
        # A wrong configuration ends the process instead of dropping events silently.
        json.loads(Path(delivery).read_text(encoding="utf-8"))
        threading.Thread(target=deliver, args=(delivery, stop), name="noesis-outbox", daemon=True).start()
    assert config.ssl is not None
    follower = asyncio.create_task(follow_certificate(config.ssl, cert, key))
    # The secure listener first: probes use the plain one, so "ready" then means both are up.
    servers = [asyncio.create_task(secure.serve())]
    while not secure.started and not servers[0].done():
        await asyncio.sleep(0.05)
    servers.append(asyncio.create_task(plain.serve()))
    # One listener without the other is not a working pod.
    await asyncio.wait(servers, return_when=asyncio.FIRST_COMPLETED)
    leave()
    await asyncio.gather(*servers)
    follower.cancel()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    from src.config.env import warehouse_path
    from src.database.shared_warehouse import share_warehouse, unshare_warehouse

    path = warehouse_path()
    assert path is not None
    # The tools ask for this too: over HTTP they refuse a caller without a token of its own.
    os.environ["NOESIS_MCP_TRANSPORT"] = "http"
    # Before anything imports or opens the warehouse.
    owner = share_warehouse(path)
    try:
        asyncio.run(serve())
    finally:
        unshare_warehouse(owner)


if __name__ == "__main__":
    main()

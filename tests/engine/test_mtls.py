"""Mutual-TLS, separate --health-port, fail-closed validation, and hot-reload tests (NOESIS-3007)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from support import Authority, free_port, trusting, world

from noesis import __version__
from noesis.errors import NoesisError
from noesis.mcp import auth, server
from noesis.settings import Settings


def _wait_health(port: int, proc: subprocess.Popen[bytes] | None = None, timeout: float = 15.0) -> dict[str, object]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as resp:
                if resp.status == 200:
                    return dict(json.loads(resp.read().decode("utf-8")))
        except OSError:
            if proc is not None and proc.poll() is not None:
                stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise AssertionError(f"server exited early ({proc.returncode}): {stderr}") from None
            time.sleep(0.05)
    raise AssertionError(f"health port {port} did not become ready within {timeout}s")


def _peer_cert_der(host: str, port: int, context: ssl.SSLContext) -> bytes:
    with (
        socket.create_connection((host, port), timeout=5) as plain,
        context.wrap_socket(plain, server_hostname="localhost") as tls,
    ):
        der = tls.getpeercert(binary_form=True)
        assert der is not None
        return der


def test_partial_and_invalid_tls_fails_closed(tmp_path):
    ca = Authority(tmp_path, "ca")
    cert, key = ca.issue("server")
    base = Settings(tmp_path / "home", tmp_path / "packs", tmp_path / "metron", tmp_path / "cold")

    # Unconfigured TLS is allowed (None).
    assert server.resolve_tls(base) is None

    # Every partial combination of cert/key/client_ca fails closed.
    for partial in (
        {"tls_cert": cert},
        {"tls_key": key},
        {"tls_client_ca": ca.cert},
        {"tls_cert": cert, "tls_key": key},
        {"tls_cert": cert, "tls_client_ca": ca.cert},
        {"tls_key": key, "tls_client_ca": ca.cert},
    ):
        with pytest.raises(NoesisError) as err:
            server.resolve_tls(replace(base, **partial))
        assert err.value.code == "invalid_tls"

    # Missing file fails closed.
    with pytest.raises(NoesisError) as err:
        server.resolve_tls(replace(base, tls_cert=tmp_path / "missing.crt", tls_key=key, tls_client_ca=ca.cert))
    assert err.value.code == "invalid_tls"

    # Mismatched cert/key fails closed.
    _, other_key = ca.issue("other")
    with pytest.raises(NoesisError) as err:
        server.resolve_tls(replace(base, tls_cert=cert, tls_key=other_key, tls_client_ca=ca.cert))
    assert err.value.code == "invalid_tls"

    # Valid TLS sets TLS 1.2+ and CERT_REQUIRED.
    tls = server.resolve_tls(replace(base, tls_cert=cert, tls_key=key, tls_client_ca=ca.cert))
    assert tls is not None
    ctx = server._build_ssl_context(tls)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_settings_env_and_cli_fail_closed_for_partial_tls(tmp_path):
    ca = Authority(tmp_path, "ca")
    cert, key = ca.issue("server")
    loaded = Settings.load(
        {
            "NOESIS_TLS_CERT": str(cert),
            "NOESIS_TLS_KEY": str(key),
            "NOESIS_TLS_CLIENT_CA": str(ca.cert),
            "NOESIS_HEALTH_PORT": "8101",
        }
    )
    assert (loaded.tls_cert, loaded.tls_key, loaded.tls_client_ca, loaded.health_port) == (cert, key, ca.cert, 8101)

    with pytest.raises(NoesisError) as err:
        Settings.load({"NOESIS_HEALTH_PORT": "70000"})
    assert err.value.code == "invalid_setting"

    # Subprocess CLI with partial TLS flags exits non-zero with JSON invalid_tls error.
    world(tmp_path).close()
    env = {
        **os.environ,
        "PYTHONPATH": str(Path(auth.__file__).parents[2]),
        "NOESIS_HOME": str(tmp_path / "home"),
        "NOESIS_PACKS_ROOT": str(tmp_path / "packs"),
        "NOESIS_METRON_ROOT": str(tmp_path / "metron"),
        "NOESIS_COLD_ROOT": str(tmp_path / "cold"),
        "NOESIS_AREAS": "all",
        auth.OPEN: "1",
    }
    proc = subprocess.run(
        [sys.executable, "-m", "noesis", "serve", "--transport", "http", "--tls-cert", str(cert), "--tls-key", str(key)],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 1
    assert json.loads(proc.stderr)["error"] == "invalid_tls"


def test_mtls_sabotage_happy_path_and_health_port(tmp_path):
    world(tmp_path).close()
    ca = Authority(tmp_path, "ca")
    stranger = Authority(tmp_path, "stranger")
    srv_cert, srv_key = ca.issue("server")
    cli_cert, cli_key = ca.issue("client")
    bad_cert, bad_key = stranger.issue("thief")

    tokens = tmp_path / "tokens.json"
    token = "techne-0123456789abcdef"
    tokens.write_text(json.dumps({token: {"client_id": "techne", "scopes": [auth.READ]}}), encoding="utf-8")
    tokens.chmod(0o600)

    port, health_port = free_port(), free_port()
    env = {
        **os.environ,
        "PYTHONPATH": str(Path(auth.__file__).parents[2]),
        "NOESIS_HOME": str(tmp_path / "home"),
        "NOESIS_PACKS_ROOT": str(tmp_path / "packs"),
        "NOESIS_METRON_ROOT": str(tmp_path / "metron"),
        "NOESIS_COLD_ROOT": str(tmp_path / "cold"),
        "NOESIS_AREAS": "all",
        "NOESIS_DUCKDB_MEM": "512MB",
        "NOESIS_MCP_HOST": "127.0.0.1",
        "NOESIS_MCP_PORT": str(port),
        auth.FILE: str(tokens),
    }
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "noesis",
            "serve",
            "--transport",
            "http",
            "--tls-cert",
            str(srv_cert),
            "--tls-key",
            str(srv_key),
            "--tls-client-ca",
            str(ca.cert),
            "--health-port",
            str(health_port),
        ],
        env=env,
        stderr=subprocess.PIPE,
    )
    try:
        # 1. Plain HTTP /health on --health-port returns 200 without client certs; /mcp is 404 there.
        health_body = _wait_health(health_port, proc)
        assert health_body == {"status": "ok", "version": __version__}
        assert httpx.post(f"http://127.0.0.1:{health_port}/mcp", json={}, trust_env=False).status_code == 404
        assert (
            httpx.post(f"http://127.0.0.1:{health_port}/api/v1/embeddings", json={}, trust_env=False).status_code == 404
        )

        mcp_url = f"https://localhost:{port}/mcp"
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        headers = {"Accept": "application/json, text/event-stream", "Authorization": f"Bearer {token}"}

        # 2. Plain HTTP to the mTLS port fails at transport layer.
        with pytest.raises(httpx.TransportError):
            httpx.post(f"http://127.0.0.1:{port}/mcp", json=body, headers=headers, trust_env=False)

        # 3. Cert-less TLS client is rejected at TLS handshake.
        no_client_cert = trusting(ca)
        with pytest.raises(httpx.TransportError):
            httpx.post(mcp_url, json=body, headers=headers, verify=no_client_cert, trust_env=False)

        # 4. Wrong-CA client certificate is rejected at TLS handshake.
        wrong_ca_client = trusting(ca, (bad_cert, bad_key))
        with pytest.raises(httpx.TransportError):
            httpx.post(mcp_url, json=body, headers=headers, verify=wrong_ca_client, trust_env=False)

        # 5. Valid client cert without Bearer token is rejected with 401.
        valid_ctx = trusting(ca, (cli_cert, cli_key))
        unauth = httpx.post(mcp_url, json=body, verify=valid_ctx, trust_env=False)
        assert unauth.status_code == 401

        # 6. Valid client cert + valid Bearer token succeeds end-to-end over MCP.
        async def call_mcp() -> dict[str, object]:
            transport = StreamableHttpTransport(mcp_url, auth=token, verify=valid_ctx)
            async with Client(transport) as client:
                tools = await client.list_tools()
                assert len(tools) >= 13 and any(one.name == "list_areas" for one in tools)
                areas = (await client.call_tool("list_areas", {})).data
                return dict(areas)

        areas = asyncio.run(call_mcp())
        assert areas["count"] == 2
    finally:
        proc.terminate()
        assert proc.wait(20) in (0, -15, 143)


def test_mtls_hot_reloads_server_cert_key_and_client_ca(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "FOLLOW_SECONDS", 0.05)
    ca1 = Authority(tmp_path, "ca1")
    ca2 = Authority(tmp_path, "ca2")
    srv1_cert, srv1_key = ca1.issue("server1")
    srv2_cert, srv2_key = ca1.issue("server2")
    cli1_cert, cli1_key = ca1.issue("client1")
    cli2_cert, cli2_key = ca2.issue("client2")

    live_cert = tmp_path / "live.crt"
    live_key = tmp_path / "live.key"
    live_ca = tmp_path / "live-ca.pem"
    live_cert.write_bytes(srv1_cert.read_bytes())
    live_key.write_bytes(srv1_key.read_bytes())
    live_ca.write_bytes(ca1.cert.read_bytes())

    port, health_port = free_port(), free_port()
    token = "reload-0123456789abcdef"
    service = world(tmp_path, port=port, host="127.0.0.1")
    provider = auth.Tokens({token: ("techne", [auth.READ])})
    tls = server.Tls(cert=live_cert, key=live_key, client_ca=live_ca)

    async def scenario() -> None:
        stop = asyncio.Event()
        running = asyncio.create_task(
            server.serve_http(service, provider, tls=tls, health_port=health_port, stop=stop, background=False)
        )
        try:
            await asyncio.to_thread(_wait_health, health_port)
            ctx1 = trusting(ca1, (cli1_cert, cli1_key))
            ctx2 = trusting(ca1, (cli2_cert, cli2_key))

            # Initial server cert & ca1 client cert work.
            first_der = await asyncio.to_thread(_peer_cert_der, "127.0.0.1", port, ctx1)
            resp = await asyncio.to_thread(
                httpx.get, f"https://localhost:{port}/health", verify=ctx1, trust_env=False
            )
            assert resp.status_code == 200

            # Partial rotation (cert without matching key) must keep serving the old valid pair.
            tmp_new_cert = tmp_path / "next.crt"
            tmp_new_cert.write_bytes(srv2_cert.read_bytes())
            os.replace(tmp_new_cert, live_cert)
            await asyncio.sleep(0.2)
            assert await asyncio.to_thread(_peer_cert_der, "127.0.0.1", port, ctx1) == first_der

            # Now install matching key -> server cert hot-reloads without restart.
            tmp_new_key = tmp_path / "next.key"
            tmp_new_key.write_bytes(srv2_key.read_bytes())
            os.replace(tmp_new_key, live_key)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if await asyncio.to_thread(_peer_cert_der, "127.0.0.1", port, ctx1) != first_der:
                    break
                await asyncio.sleep(0.05)
            assert await asyncio.to_thread(_peer_cert_der, "127.0.0.1", port, ctx1) != first_der

            # Rotate client CA from ca1 to ca2 -> cli2 accepted and old cli1 rejected!
            tmp_new_ca = tmp_path / "next-ca.pem"
            tmp_new_ca.write_bytes(ca2.cert.read_bytes())
            os.replace(tmp_new_ca, live_ca)
            deadline = time.monotonic() + 5.0
            rotated = False
            while time.monotonic() < deadline:
                try:
                    ok = await asyncio.to_thread(
                        httpx.get, f"https://localhost:{port}/health", verify=ctx2, trust_env=False
                    )
                    if ok.status_code == 200:
                        rotated = True
                        break
                except httpx.TransportError:
                    await asyncio.sleep(0.05)
            assert rotated, "client CA hot reload did not accept cli2"

            with pytest.raises(httpx.TransportError):
                await asyncio.to_thread(
                    httpx.get, f"https://localhost:{port}/health", verify=ctx1, trust_env=False
                )
        finally:
            stop.set()
            await asyncio.wait_for(running, timeout=10)
            service.close()

    asyncio.run(scenario())

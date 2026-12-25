"""Live end-to-end contract qualification suite for Techne, Modulo, and Metron (NOESIS-3008).

Spins up the real ``noesis serve --transport http`` process with mTLS, Bearer tokens, mounted
``tests/fixtures/demo_pack``, live Metron Gold Parquet manifests (``current_manifest.json``),
and ``cold/`` frozen Parquet tables, then exercises every cross-repository contract end-to-end.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import os
import struct
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from support import CLAIM, SURVEY, Authority, free_port, publish, trusting, two_reports, world

from noesis import __version__, embeddings
from noesis.mcp import auth
from noesis.mcp.spill import LIMIT
from noesis.verifier import bundle

TECHNE_TOKEN = "techne-live-0123456789abcdef"
MODULO_TOKEN = "modulo-live-0123456789abcdef"
METRON_TOKEN = "metron-live-0123456789abcdef"


@dataclass(frozen=True)
class LiveServer:
    root: Path
    metron: Path
    port: int
    health_port: int
    ca: Authority
    techne_cert: tuple[Path, Path]
    modulo_cert: tuple[Path, Path]
    metron_cert: tuple[Path, Path]
    pub_ids: tuple[str, ...]

    @property
    def base_url(self) -> str:
        return f"https://localhost:{self.port}"

    @property
    def mcp_url(self) -> str:
        return f"{self.base_url}/mcp"


def _wait_health(port: int, proc: subprocess.Popen[bytes], timeout: float = 15.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as resp:
                if resp.status == 200:
                    return dict(json.loads(resp.read().decode("utf-8")))
        except OSError:
            if proc.poll() is not None:
                stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise AssertionError(f"noesis server exited early ({proc.returncode}): {stderr}") from None
            time.sleep(0.05)
    raise AssertionError(f"health endpoint on port {port} did not become ready within {timeout}s")


@pytest.fixture(scope="module")
def live_server(tmp_path_factory: pytest.TempPathFactory) -> Any:
    root = tmp_path_factory.mktemp("noesis_contract_qual")
    seeded = world(root)
    pubs = two_reports(seeded)
    pub_ids = tuple(pub.pub_id for pub in pubs)
    seeded.close()

    ca = Authority(root, "krasforge-ca")
    srv_cert, srv_key = ca.issue("noesis-engine")
    techne_cert = ca.issue("techne-client")
    modulo_cert = ca.issue("modulo-client")
    metron_cert = ca.issue("metron-client")

    tokens = root / "tokens.json"
    tokens.write_text(
        json.dumps(
            {
                TECHNE_TOKEN: {"client_id": "techne", "scopes": [auth.READ]},
                MODULO_TOKEN: {
                    "client_id": "modulo",
                    "scopes": [auth.READ, auth.REVIEW, auth.MONITOR, auth.EMBEDDINGS],
                },
                METRON_TOKEN: {"client_id": "metron", "scopes": [auth.READ, auth.REVIEW]},
            }
        ),
        encoding="utf-8",
    )
    tokens.chmod(0o600)

    port, health_port = free_port(), free_port()
    env = {
        **os.environ,
        "PYTHONPATH": str(Path(auth.__file__).parents[2]),
        "NOESIS_HOME": str(root / "home"),
        "NOESIS_PACKS_ROOT": str(root / "packs"),
        "NOESIS_METRON_ROOT": str(root / "metron"),
        "NOESIS_COLD_ROOT": str(root / "cold"),
        "NOESIS_AREAS": "all",
        "NOESIS_DUCKDB_MEM": "512MB",
        "NOESIS_MCP_HOST": "127.0.0.1",
        "NOESIS_MCP_PORT": str(port),
        "NOESIS_EMBEDDINGS_API_PROVIDER": "hashing",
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
        health = _wait_health(health_port, proc)
        assert health == {"status": "ok", "version": __version__}
        yield LiveServer(
            root=root,
            metron=root / "metron",
            port=port,
            health_port=health_port,
            ca=ca,
            techne_cert=techne_cert,
            modulo_cert=modulo_cert,
            metron_cert=metron_cert,
            pub_ids=pub_ids,
        )
    finally:
        proc.terminate()
        assert proc.wait(20) in (0, -15, 143)


def _decode_f32(encoded: str) -> list[float]:
    raw = base64.b64decode(encoded)
    return list(struct.unpack(f"<{len(raw) // 4}f", raw))


def test_techne_contract_qualification(live_server: LiveServer) -> None:
    """Techne: search_evidence, verify_claim, get_citation_span, export_evidence_bundle, and > 2 KiB spill."""
    ctx = trusting(live_server.ca, live_server.techne_cert)

    async def exercise() -> None:
        transport = StreamableHttpTransport(live_server.mcp_url, auth=TECHNE_TOKEN, verify=ctx)
        async with Client(transport) as client:
            tools = {tool.name for tool in await client.list_tools()}
            assert {
                "search_evidence",
                "verify_claim",
                "get_citation_span",
                "export_evidence_bundle",
            }.issubset(tools)

            # 1. search_evidence finds sentences with verifiable offsets and digests.
            searched = (await client.call_tool("search_evidence", {"query": "Acme acquired Beta"})).data
            assert len(searched["hits"]) >= 2
            first_hit = searched["hits"][0]
            assert first_hit["pub_id"] in live_server.pub_ids
            assert first_hit["start_char"] < first_hit["end_char"]
            assert len(first_hit["quote_sha256"]) == 64

            # 2. verify_claim confirms SUPPORTED across 2 independent origins.
            verified = (await client.call_tool("verify_claim", {"claim": CLAIM})).data
            assert verified["verdict"] == "SUPPORTED"
            assert verified["effective_origins"] == 2
            assert len(verified["citations"]) == 2

            # 3. get_citation_span proves exact character offsets and quote_sha256.
            citation = verified["citations"][0]
            span = (
                await client.call_tool(
                    "get_citation_span",
                    {
                        "pub_id": citation["pub_id"],
                        "start_char": citation["start_char"],
                        "end_char": citation["end_char"],
                        "quote_sha256": citation["quote_sha256"],
                    },
                )
            ).data
            assert span["verified"] is True
            assert span["quote_sha256"] == citation["quote_sha256"]
            assert span["quote"] == citation["quote"]

            # 4. export_evidence_bundle spills payloads > 2 KiB to artifact://<sha256>.
            handle = (await client.call_tool("export_evidence_bundle", {"claim": CLAIM})).data
            assert handle["schema"] == "noesis.artifact-v1"
            assert handle["byte_size"] > LIMIT
            assert len(json.dumps(handle, ensure_ascii=False).encode("utf-8")) <= LIMIT
            assert handle["uri"] == f"artifact://{handle['sha256']}"
            assert handle["summary"]["verdict"] == "SUPPORTED"
            assert handle["summary"]["effective_origins"] == 2

            raw_artifact = (await client.read_resource(handle["uri"]))[0].text
            assert hashlib.sha256(raw_artifact.encode("utf-8")).hexdigest() == handle["sha256"]
            full_bundle = json.loads(raw_artifact)
            assert full_bundle["schema"] == "noesis.evidence-bundle-v1"
            assert full_bundle["bundle_sha256"] == handle["summary"]["bundle_sha256"]

            sliced = (await client.read_resource(f"{handle['uri']}/1/5"))[0].text.split("\n")
            assert len(sliced) == 5 and sliced[0] == "{"

            # 5. Read-only Techne token is refused on write tools.
            with pytest.raises(ToolError, match="missing_scope"):
                await client.call_tool("run_entity_match", {"area": "demo"})

    asyncio.run(exercise())


def test_modulo_contract_qualification(live_server: LiveServer, tmp_path: Path) -> None:
    """Modulo: noesis-evidence bundle verification, list_monitor_alerts, and POST /api/v1/embeddings."""
    modulo_ctx = trusting(live_server.ca, live_server.modulo_cert)
    techne_ctx = trusting(live_server.ca, live_server.techne_cert)

    # 1. Export bundle over live mTLS MCP, verify offline via Python API & CLI, and verify tamper rejection.
    async def export_and_monitor() -> tuple[dict[str, Any], dict[str, Any]]:
        transport = StreamableHttpTransport(live_server.mcp_url, auth=MODULO_TOKEN, verify=modulo_ctx)
        async with Client(transport) as client:
            handle = (await client.call_tool("export_evidence_bundle", {"claim": CLAIM})).data
            exported = json.loads((await client.read_resource(handle["uri"]))[0].text)

            # Create a dataset monitor on demo.survey (baseline check).
            created = (
                await client.call_tool(
                    "manage_monitor",
                    {
                        "action": "create",
                        "kind": "dataset",
                        "area": "demo",
                        "spec": {"dataset": "survey"},
                    },
                )
            ).data
            monitor_id = created["id"]

            # Publish a fresh Gold Parquet snapshot in Metron's current_manifest.json and trigger monitor run.
            updated_survey = (
                f"{SURVEY} UNION ALL SELECT 'west', 2025, DATE '2025-12-31', 51.0, 48.5, 53.5, 1400"
            )
            publish(live_server.metron, "survey", updated_survey, at="2025-02-03T04:05:06")
            run_result = (
                await client.call_tool("manage_monitor", {"action": "run", "monitor_id": monitor_id})
            ).data
            assert run_result["new_alerts"] >= 1

            alerts_page = (await client.call_tool("list_monitor_alerts", {"after": 0, "area": "demo"})).data
            assert alerts_page["alerts"], "expected new_vintage alert from dataset monitor"
            assert any(item["kind"] == "new_vintage" for item in alerts_page["alerts"])
            cursor = alerts_page["cursor"]
            assert cursor > 0
            empty_tail = (await client.call_tool("list_monitor_alerts", {"after": cursor, "area": "demo"})).data
            assert empty_tail["alerts"] == []
            return exported, alerts_page

    exported_bundle, _ = asyncio.run(export_and_monitor())

    verified = bundle.verify(exported_bundle)
    assert verified["valid"] is True
    assert verified["verdict"] == "SUPPORTED"
    assert verified["effective_origins"] == 2

    bundle_file = tmp_path / "claim-bundle.json"
    bundle_file.write_text(json.dumps(exported_bundle, ensure_ascii=False, indent=1), encoding="utf-8")
    cli_env = {**os.environ, "PYTHONPATH": str(Path(auth.__file__).parents[2])}
    cli_ok = subprocess.run(
        [
            sys.executable,
            "-m",
            "noesis",
            "verify-bundle",
            str(bundle_file),
            "--expect",
            exported_bundle["bundle_sha256"],
        ],
        env=cli_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert cli_ok.returncode == 0, cli_ok.stderr
    assert json.loads(cli_ok.stdout)["valid"] is True

    tampered = dict(exported_bundle)
    tampered["answer"] = {**exported_bundle["answer"], "verdict": "REFUTED"}
    tampered_file = tmp_path / "tampered-bundle.json"
    tampered_file.write_text(json.dumps(tampered, ensure_ascii=False), encoding="utf-8")
    cli_bad = subprocess.run(
        [sys.executable, "-m", "noesis", "verify-bundle", str(tampered_file)],
        env=cli_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert cli_bad.returncode == 1
    assert json.loads(cli_bad.stderr)["error"] == "bundle_digest_mismatch"

    # 2. POST /api/v1/embeddings (noesis-embeddings-v1) over mTLS + strict scope enforcement.
    embeddings_url = f"{live_server.base_url}/api/v1/embeddings"

    # Valid Modulo token (has embeddings:create) -> 200 with unit-length float32 vectors.
    ok_resp = httpx.post(
        embeddings_url,
        json={"texts": ["Acme acquired Beta in 2024.", "Unrelated sentence.", "Acme acquired Beta in 2024."]},
        headers={"Authorization": f"Bearer {MODULO_TOKEN}"},
        verify=modulo_ctx,
        trust_env=False,
    )
    assert ok_resp.status_code == 200
    payload = ok_resp.json()
    assert payload["contract"] == embeddings.CONTRACT == "noesis-embeddings-v1"
    assert payload["kind"] == "lexical"
    assert payload["dimensions"] == embeddings.HASHING_DIMENSIONS
    v0, v1, v2 = (_decode_f32(raw) for raw in payload["vectors"])
    assert len(v0) == embeddings.HASHING_DIMENSIONS
    assert math.sqrt(sum(x * x for x in v0)) == pytest.approx(1.0, abs=1e-6)
    assert v0 == v2 and v0 != v1

    # X-API-Key header works over mTLS too.
    key_resp = httpx.post(
        embeddings_url,
        json={"texts": ["note embedding check"]},
        headers={"X-API-Key": MODULO_TOKEN},
        verify=modulo_ctx,
        trust_env=False,
    )
    assert key_resp.status_code == 200

    # Techne token (missing embeddings:create) and missing token both fail closed with 403.
    denied_scope = httpx.post(
        embeddings_url,
        json={"texts": ["denied"]},
        headers={"Authorization": f"Bearer {TECHNE_TOKEN}"},
        verify=techne_ctx,
        trust_env=False,
    )
    assert denied_scope.status_code == 403
    assert denied_scope.json()["detail"]["code"] == "embeddings_denied"

    denied_missing = httpx.post(
        embeddings_url,
        json={"texts": ["denied"]},
        verify=modulo_ctx,
        trust_env=False,
    )
    assert denied_missing.status_code == 403

    # Cert-less caller is rejected before HTTP even with valid Modulo token.
    with pytest.raises(httpx.TransportError):
        httpx.post(
            embeddings_url,
            json={"texts": ["blocked"]},
            headers={"Authorization": f"Bearer {MODULO_TOKEN}"},
            verify=trusting(live_server.ca),
            trust_env=False,
        )


def test_metron_federation_contract_qualification(live_server: LiveServer) -> None:
    """Metron federation: zero-copy Gold Parquet current_manifest.json, cold/ Parquet, and frozen_area refusal."""
    metron_ctx = trusting(live_server.ca, live_server.metron_cert)
    manifest = json.loads((live_server.metron / "survey" / "current_manifest.json").read_text(encoding="utf-8"))
    expected_snapshot = manifest["current"]

    async def exercise() -> None:
        transport = StreamableHttpTransport(live_server.mcp_url, auth=METRON_TOKEN, verify=metron_ctx)
        async with Client(transport) as client:
            # 1. Zero-copy query over live Metron Gold Parquet manifest.
            gold = (
                await client.call_tool(
                    "query_area_tables",
                    {
                        "area": "demo",
                        "dataset": "survey",
                        "columns": ["region", "year", "share"],
                        "filters": [{"column": "region", "op": "eq", "value": "north"}],
                        "order_by": ["year"],
                    },
                )
            ).data
            assert gold["status"] == "active"
            assert gold["citation"]["snapshot_id"] == expected_snapshot
            assert [col["name"] for col in gold["columns"]] == ["region", "year", "share"]
            assert [(row[0], row[1], float(row[2])) for row in gold["rows"]] == [
                ("north", 2023, 41.5),
                ("north", 2024, 43.2),
            ]

            # 2. Zero-copy query over cold/ frozen Parquet table.
            frozen = (
                await client.call_tool(
                    "query_area_tables",
                    {
                        "area": "fisheries",
                        "dataset": "vessels",
                        "columns": ["vessel_id", "name", "tonnes"],
                        "order_by": ["vessel_id"],
                        "limit": 10,
                    },
                )
            ).data
            assert frozen["status"] == "frozen"
            assert [col["name"] for col in frozen["columns"]] == ["vessel_id", "name", "tonnes"]
            assert len(frozen["rows"]) == 7
            assert (frozen["rows"][0][0], frozen["rows"][0][1], float(frozen["rows"][0][2])) == ("V0", "Boat 0", 0.0)
            assert (frozen["rows"][-1][0], frozen["rows"][-1][1], float(frozen["rows"][-1][2])) == (
                "V6",
                "Boat 6",
                9.0,
            )

            # 3. run_entity_match on active Tier B area succeeds and queues doubtful pairs for review.
            matched = (
                await client.call_tool("run_entity_match", {"area": "demo", "record_key": "F1"})
            ).data
            assert matched["area"] == "demo"
            assert len(matched["matchers"]) == 1
            assert matched["matchers"][0]["cluster_of"] == {"F1": ["F1", "F2"]}

            queue = (await client.call_tool("list_review_queue", {"area": "demo", "kind": "entity_match"})).data
            assert len(queue["items"]) >= 1
            resolved = (
                await client.call_tool(
                    "resolve_review_item",
                    {"item_id": queue["items"][0]["id"], "decision": "accepted", "note": "qualified"},
                )
            ).data
            assert resolved["status"] == "accepted"
            assert resolved["decided_by"] == "metron"

            # 4. run_entity_match on frozen area fails closed with frozen_area.
            with pytest.raises(ToolError, match="frozen_area"):
                await client.call_tool("run_entity_match", {"area": "fisheries"})

    asyncio.run(exercise())

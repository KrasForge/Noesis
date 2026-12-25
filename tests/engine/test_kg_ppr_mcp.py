"""Unit and sabotage tests for ADR-009 PPR Bridge, Logos Deduction, Per-KB Scopes & MCP Tools (#3024 / NOESIS-3302)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from support import world

from noesis.kg import (
    CHORAVP1_MAGIC,
    DATALOG_SCHEMA,
    OPT_PROBLEM_SCHEMA,
    AssertionInput,
    EntityInput,
    EvidenceSpanInput,
    decode_choravp1,
    solve_minimal_cutset_locally,
)
from noesis.mcp import auth
from noesis.mcp.server import build
from noesis.mcp.spill import LIMIT


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _seed_multihop_kb(service, kb_id: str = "intel_graph") -> None:
    rec = service.kb_registry.kb_create(
        {
            "kb_id": kb_id,
            "title": "Cross-Border Ownership & Supply Chain KB",
            "custody_class": "topical_corpus",
            "policy": {"min_independent_origins": 2},
        }
    )
    doc_text = "Viktor Holding owns equity in Cyprus SPV which controls Baltic Logistics."
    doc_sha = _sha256(doc_text)
    (rec.capture_root / f"{doc_sha}.txt").write_text(doc_text, encoding="utf-8")

    with service.kb_registry.open_store(kb_id) as store:
        for ent in (
            EntityInput("ent_ubo", "organization", "Viktor Holding", "380", summary_cited="Holding vehicle."),
            EntityInput("ent_bridge", "organization", "Cyprus SPV 42", "380", summary_cited="Intermediary entity."),
            EntityInput("ent_sub", "organization", "Baltic Logistics", "380", summary_cited="Operating carrier."),
            EntityInput("ent_sanction", "statute", "EU Sanctions Watchlist", "355", summary_cited="Sanctions list."),
            EntityInput("ent_pkg", "software_pkg", "CoreRouter Firmware", "005"),
            EntityInput("ent_lib", "software_pkg", "OpenCrypto Lib", "005"),
            EntityInput("ent_cve", "event", "CVE-2026-9999", "005"),
            EntityInput("ent_berlin", "location", "Berlin", "910"),
            EntityInput("ent_zurich", "location", "Zurich", "910"),
        ):
            store.add_entity(ent)

        store.add_alias(source_pack="d380", raw_identifier="VIKTOR-HOLDING-REG", entity_id="ent_ubo")

        span = EvidenceSpanInput(
            span_id="sp_1",
            artifact_sha256=doc_sha,
            locator_kind="utf8_char_range",
            start_offset=0,
            end_offset=len(doc_text),
            quote_sha256=_sha256(doc_text),
        )

        # Two independent origin chains from ent_ubo -> ent_bridge -> ent_sub -> ent_sanction
        store.add_assertion(
            AssertionInput(
                subject_id="ent_ubo",
                predicate="owns_equity",
                object_entity_id="ent_bridge",
                origin_cluster_id="orig_registry_cy",
                recorded_at="2025-01-01T00:00:00Z",
            ),
            evidence_spans=[span],
        )
        store.add_assertion(
            AssertionInput(
                subject_id="ent_bridge",
                predicate="controls",
                object_entity_id="ent_sub",
                origin_cluster_id="orig_registry_cy",
                recorded_at="2025-01-01T00:00:00Z",
            )
        )
        # Parallel independent origin path via ent_ubo -> ent_sub directly (beneficial_owner_of)
        store.add_assertion(
            AssertionInput(
                subject_id="ent_ubo",
                predicate="beneficial_owner_of",
                object_entity_id="ent_sub",
                origin_cluster_id="orig_gazette_eu",
                recorded_at="2025-01-02T00:00:00Z",
            )
        )
        # Cycle edge ent_sub -> ent_ubo to prove Datalog fixed point terminates cleanly on cycles
        store.add_assertion(
            AssertionInput(
                subject_id="ent_sub",
                predicate="owns_equity",
                object_entity_id="ent_ubo",
                origin_cluster_id="orig_registry_cy",
                recorded_at="2025-01-03T00:00:00Z",
            )
        )
        store.add_assertion(
            AssertionInput(
                subject_id="ent_sub",
                predicate="sanctioned_by",
                object_entity_id="ent_sanction",
                origin_cluster_id="orig_gazette_eu",
                recorded_at="2025-01-04T00:00:00Z",
            )
        )

        # Supply chain exposure: ent_pkg depends_on ent_lib, ent_lib affected_by_advisory ent_cve
        store.add_assertion(
            AssertionInput(
                subject_id="ent_pkg",
                predicate="depends_on",
                object_entity_id="ent_lib",
                origin_cluster_id="orig_sbom_1",
                recorded_at="2025-01-05T00:00:00Z",
            )
        )
        store.add_assertion(
            AssertionInput(
                subject_id="ent_lib",
                predicate="affected_by_advisory",
                object_entity_id="ent_cve",
                origin_cluster_id="orig_nvd_1",
                recorded_at="2025-01-05T00:00:00Z",
            )
        )

        # Bitemporal functional conflict: ent_sub headquartered_in Berlin AND Zurich in overlapping window
        store.add_assertion(
            AssertionInput(
                subject_id="ent_sub",
                predicate="headquartered_in",
                object_entity_id="ent_berlin",
                origin_cluster_id="orig_filing_de",
                valid_from="2024-01-01T00:00:00Z",
                valid_to="2026-12-31T00:00:00Z",
                recorded_at="2025-01-06T00:00:00Z",
            )
        )
        store.add_assertion(
            AssertionInput(
                subject_id="ent_sub",
                predicate="headquartered_in",
                object_entity_id="ent_zurich",
                origin_cluster_id="orig_filing_ch",
                valid_from="2025-01-01T00:00:00Z",
                valid_to="2026-06-30T00:00:00Z",
                recorded_at="2025-01-06T00:00:00Z",
            )
        )

        # Passage mentions connecting entities
        store.add_passage_mention(passage_id=f"{doc_sha}#p1", entity_id="ent_ubo", mention_weight=1.0)
        store.add_passage_mention(passage_id=f"{doc_sha}#p1", entity_id="ent_bridge", mention_weight=1.0)
        store.add_passage_mention(passage_id=f"{doc_sha}#p2", entity_id="ent_bridge", mention_weight=1.0)
        store.add_passage_mention(passage_id=f"{doc_sha}#p2", entity_id="ent_sub", mention_weight=1.0)


def test_multihop_ppr_recovers_bridge_entity_and_choravp1(service) -> None:
    _seed_multihop_kb(service)

    # Flat lexical query mentions Viktor Holding and Sanctions — zero tokens overlap "Cyprus SPV 42"
    first = service.kg_query_subgraph(kb_id="intel_graph", query="Viktor Holding EU Sanctions", mode="ppr", top_k=20)
    second = service.kg_query_subgraph(kb_id="intel_graph", query="Viktor Holding EU Sanctions", mode="ppr", top_k=20)

    # Bit-identical determinism across runs
    assert first["viewport_sha256"] == second["viewport_sha256"]
    assert first["entities"] == second["entities"]

    # Flat seed extraction did NOT match the bridge entity directly
    assert "ent_bridge" not in first["seed_entities"]
    # Multi-hop HippoRAG-2 PPR recovered the bridge entity!
    bridge_ids = {item["entity_id"] for item in first["bridge_entities"]}
    assert "ent_bridge" in bridge_ids
    assert "ent_sub" in bridge_ids

    # CHORAVP1 binary payload round-trip & integrity check
    raw_vp = base64.b64decode(first["viewport_b64"])
    assert raw_vp.startswith(CHORAVP1_MAGIC)
    decoded = decode_choravp1(raw_vp)
    assert decoded["schema"] == "chora.viewport-v1"
    assert len(decoded["nodes"]) == first["entity_count"]
    assert first["viewport_uri"] == f"artifact://{first['viewport_sha256']}"


def test_span_tampering_and_contradiction_abstain(service) -> None:
    rec = service.kb_registry.kb_create(
        {"kb_id": "epistemic_kb", "title": "Epistemic Test", "custody_class": "topical_corpus"}
    )
    good_text = "Alpha supplies Beta."
    doc_sha = _sha256(good_text)
    blob = rec.capture_root / f"{doc_sha}.txt"
    blob.write_text(good_text, encoding="utf-8")

    with service.kb_registry.open_store("epistemic_kb") as store:
        store.add_entity(EntityInput("ent_a", "organization", "Alpha Corp", "380"))
        store.add_entity(EntityInput("ent_b", "organization", "Beta Corp", "380"))
        span = EvidenceSpanInput(
            span_id="s1",
            artifact_sha256=doc_sha,
            locator_kind="utf8_char_range",
            start_offset=0,
            end_offset=len(good_text),
            quote_sha256=_sha256(good_text),
        )
        store.add_assertion(
            AssertionInput("ent_a", "supplies_to", "orig_1", object_entity_id="ent_b", stance="SUPPORTS"),
            evidence_spans=[span],
        )
        store.add_assertion(
            AssertionInput("ent_a", "supplies_to", "orig_2", object_entity_id="ent_b", stance="SUPPORTS"),
        )

    ok_res = service.kg_query_subgraph(kb_id="epistemic_kb", seed_entities=["ent_a"], mode="k_hop")
    assert ok_res["verdict"] == "SUPPORTED"
    assert ok_res["effective_origins"] == 2

    # Inject a REFUTES assertion -> INV-02 forces ABSTAIN (contradiction)
    with service.kb_registry.open_store("epistemic_kb") as store:
        store.add_assertion(
            AssertionInput("ent_a", "supplies_to", "orig_3", object_entity_id="ent_b", stance="REFUTES"),
        )
    contra = service.kg_query_subgraph(kb_id="epistemic_kb", seed_entities=["ent_a"], mode="k_hop")
    assert contra["verdict"] == "ABSTAIN"
    assert contra["reason"] == "contradiction"
    assert len(contra["contradictions"]) == 1

    # Tamper with captured file -> INV-01 quote_sha256 mismatch forces ABSTAIN (span_integrity_failed)
    blob.write_text("Tampered text content!", encoding="utf-8")
    tampered = service.kg_query_subgraph(kb_id="epistemic_kb", seed_entities=["ent_a"], mode="k_hop")
    assert tampered["verdict"] == "ABSTAIN"
    assert tampered["reason"] == "span_integrity_failed"
    assert tampered["span_failures"][0]["reason"] == "quote_sha256_mismatch"


def test_logos_deduction_closure_conflicts_and_cutsets(service) -> None:
    _seed_multihop_kb(service)

    audit = service.kg_audit_path(
        "ent_ubo", "ent_sub", kb_id="intel_graph", max_hops=4, valid_at="2025-06-01T00:00:00Z"
    )
    assert audit["logos_datalog_payload"]["schema"] == DATALOG_SCHEMA
    assert audit["logos_cutset_payload"]["schema"] == OPT_PROBLEM_SCHEMA
    assert audit["logos_cutset_payload"]["kind"] == "cutset"

    # Two independent origin paths (orig_registry_cy via bridge AND orig_gazette_eu directly) => cutset size 2 => SUPPORTED
    assert audit["verdict"] == "SUPPORTED"
    assert audit["cutset_size"] == 2
    assert set(audit["minimal_epistemic_cutset"]) == {"orig_gazette_eu", "orig_registry_cy"}

    # Cyclic effective_control terminated cleanly and contains (ent_ubo -> ent_sub)
    control_pairs = {(row["controller_id"], row["controlled_id"]) for row in audit["effective_control"]}
    assert ("ent_ubo", "ent_sub") in control_pairs
    assert ("ent_ubo", "ent_bridge") in control_pairs

    # Bitemporal functional conflict detected on headquartered_in (Berlin vs Zurich) during overlapping window
    assert len(audit["bitemporal_functional_conflicts"]) == 1
    conflict = audit["bitemporal_functional_conflicts"][0]
    assert conflict["subject_id"] == "ent_sub"
    assert conflict["predicate"] == "headquartered_in"

    # After Zurich's valid_to (2026-06-30), the bitemporal conflict resolves cleanly
    after_expiry = service.kg_audit_path(
        "ent_ubo", "ent_sub", kb_id="intel_graph", max_hops=4, valid_at="2026-12-01T00:00:00Z"
    )
    assert after_expiry["bitemporal_functional_conflicts"] == []

    # Supply-chain exposure propagated from ent_pkg -> ent_lib -> ent_cve
    exposures = [e for e in audit["supply_chain_exposure"] if e["entity_id"] == "ent_pkg"]
    assert len(exposures) == 1
    assert exposures[0]["risk_target"] == "ent_cve"
    assert exposures[0]["hops"] == 1

    # Direct cutset minimality check: shared bottleneck origin collapses cutset to size 1
    assert solve_minimal_cutset_locally([["o1", "o2"], ["o1", "o3"]]) == ["o1"]


def test_per_kb_scope_authorization_and_cross_kb_sabotage(service) -> None:
    service.kb_registry.kb_create({"kb_id": "proj_a", "title": "Project A", "custody_class": "engagement_airgap"})
    service.kb_registry.kb_create({"kb_id": "proj_b", "title": "Project B", "custody_class": "engagement_airgap"})
    service.kb_registry.kb_create({"kb_id": "public_ref", "title": "Public Ref", "custody_class": "public_reference"})

    with service.kb_registry.open_store("proj_a") as sa:
        sa.add_entity(EntityInput("ent_a1", "organization", "Alpha Client", "380"))
    with service.kb_registry.open_store("proj_b") as sb:
        sb.add_entity(EntityInput("ent_b1", "organization", "Beta Client", "380"))
        sb.add_entity(EntityInput("ent_b2", "organization", "Beta Vendor", "380"))
    with service.kb_registry.open_store("public_ref") as sp:
        sp.add_entity(EntityInput("ent_p1", "organization", "Open Standards Org", "005"))

    proj_a_scopes = [auth.kb_read_scope("proj_a")]
    public_scopes = [auth.KB_PUBLIC_WILDCARD]
    admin_scopes = [auth.KB_ADMIN]

    # proj_a reader CAN read proj_a
    res_a = service.kg_resolve_entity("Alpha", kb_id="proj_a", token_scopes=proj_a_scopes)
    assert res_a["count"] == 1

    # SABOTAGE GATE: proj_a reader MUST get 403 / PermissionError on proj_b across ALL KG tools
    for call in (
        lambda: service.kg_resolve_entity("Beta", kb_id="proj_b", token_scopes=proj_a_scopes),
        lambda: service.kg_query_subgraph(kb_id="proj_b", query="Beta", token_scopes=proj_a_scopes),
        lambda: service.kg_audit_path("ent_b1", "ent_b2", kb_id="proj_b", token_scopes=proj_a_scopes),
        lambda: service.kb_manage_corpora("status", "proj_b", token_scopes=proj_a_scopes),
    ):
        with pytest.raises(PermissionError) as exc:
            call()
        assert isinstance(exc.value, auth.KbAuthorizationError)
        assert exc.value.status_code == 403

    # proj_a reader's kb_list ONLY returns proj_a (never leaks proj_b)
    listed = service.kb_manage_corpora("list", token_scopes=proj_a_scopes)
    assert [kb["kb_id"] for kb in listed["kbs"]] == ["proj_a"]

    # public_* wildcard CAN read public_ref, CANNOT read engagement_airgap KBs
    assert service.kg_resolve_entity("Open Standards", kb_id="public_ref", token_scopes=public_scopes)["count"] == 1
    with pytest.raises(auth.KbAuthorizationError):
        service.kg_resolve_entity("Alpha", kb_id="proj_a", token_scopes=public_scopes)

    # Legacy knowledge:read CANNOT read engagement_airgap KBs, CAN read public_ref (backward compatible)
    assert service.kg_resolve_entity("Open Standards", kb_id="public_ref", token_scopes=[auth.READ])["count"] == 1
    with pytest.raises(auth.KbAuthorizationError):
        service.kg_resolve_entity("Alpha", kb_id="proj_a", token_scopes=[auth.READ])

    # noesis:kb:admin CAN access all KBs
    assert service.kg_resolve_entity("Beta", kb_id="proj_b", token_scopes=admin_scopes)["count"] == 2


def test_mcp_kg_tools_spill_and_http_cross_kb_sabotage(tmp_path: Path) -> None:
    made = world(tmp_path)
    made.kb_registry.kb_create({"kb_id": "proj_a", "title": "Project A", "custody_class": "engagement_airgap"})
    made.kb_registry.kb_create({"kb_id": "proj_b", "title": "Project B", "custody_class": "engagement_airgap"})
    with made.kb_registry.open_store("proj_a") as sa:
        for i in range(25):
            sa.add_entity(EntityInput(f"ent_a_{i:02d}", "organization", f"Alpha Subsidiary {i:02d}", "380"))
        for i in range(24):
            sa.add_assertion(
                AssertionInput(f"ent_a_{i:02d}", "owns_equity", f"orig_{i % 3}", object_entity_id=f"ent_a_{i + 1:02d}")
            )
    with made.kb_registry.open_store("proj_b") as sb:
        sb.add_entity(EntityInput("ent_b_01", "organization", "Secret Beta Corp", "380"))

    # First verify < 2 KiB spill contract in-process over FastMCP
    async def check_spill() -> None:
        async with Client(build(made, background=False)) as client:
            res = (
                await client.call_tool(
                    "kg_query_subgraph", {"kb_id": "proj_a", "seed_entities": ["ent_a_00"], "top_k": 25}
                )
            ).data
            assert res["schema"] == "noesis.artifact-v1"
            assert res["summary"]["kb_id"] == "proj_a"
            assert len(json.dumps(res, ensure_ascii=False).encode()) <= LIMIT
            full = json.loads((await client.read_resource(res["uri"]))[0].text)
            assert full["entity_count"] == 25

    asyncio.run(check_spill())
    made.close()

    # Now verify cross-KB sabotage over real HTTP MCP with per-KB tokens
    tokens = tmp_path / "tokens.json"
    tokens.write_text(
        json.dumps(
            {
                "proj-a-token-0123456789": {"client_id": "agent_a", "scopes": ["noesis:kb:proj_a:read"]},
                "admin-token-01234567890": {"client_id": "operator", "scopes": ["noesis:kb:admin", auth.READ]},
            }
        ),
        encoding="utf-8",
    )
    tokens.chmod(0o600)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    env = {
        **os.environ,
        "PYTHONPATH": str(Path(auth.__file__).parents[2]),
        "NOESIS_HOME": str(tmp_path / "home"),
        "NOESIS_PACKS_ROOT": str(tmp_path / "packs"),
        "NOESIS_METRON_ROOT": str(tmp_path / "metron"),
        "NOESIS_COLD_ROOT": str(tmp_path / "cold"),
        "NOESIS_AREAS": "all",
        "NOESIS_DUCKDB_MEM": "512MB",
        "NOESIS_MCP_PORT": str(port),
        auth.FILE: str(tokens),
    }
    server = subprocess.Popen(
        [sys.executable, "-m", "noesis", "serve", "--transport", "http"],
        env=env,
        stderr=subprocess.PIPE,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(150):
            try:
                urllib.request.urlopen(f"{url}/health", timeout=1).close()
                break
            except OSError:
                assert server.poll() is None, server.stderr.read().decode()
                time.sleep(0.1)

        async def work() -> None:
            async with Client(f"{url}/mcp", auth="proj-a-token-0123456789") as agent_a:
                ok = (
                    await agent_a.call_tool("kg_resolve_entity", {"query": "Alpha", "kb_id": "proj_a", "limit": 2})
                ).data
                assert ok["kb_id"] == "proj_a"
                assert ok["count"] == 2
                with pytest.raises(ToolError, match="403 forbidden"):
                    await agent_a.call_tool("kg_resolve_entity", {"query": "Secret", "kb_id": "proj_b"})
                with pytest.raises(ToolError, match="403 forbidden"):
                    await agent_a.call_tool("kg_query_subgraph", {"kb_id": "proj_b", "query": "Secret"})
            async with Client(f"{url}/mcp", auth="admin-token-01234567890") as admin:
                ok_b = (await admin.call_tool("kg_resolve_entity", {"query": "Secret", "kb_id": "proj_b"})).data
                assert ok_b["count"] == 1

        asyncio.run(work())
    finally:
        server.terminate()
        assert server.wait(20) in (0, -15, 143)

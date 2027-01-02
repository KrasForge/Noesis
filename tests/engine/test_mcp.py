"""The server as a client sees it (NOESIS-209)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from support import CLAIM, two_reports, world

from noesis.errors import NoesisError
from noesis.mcp import auth
from noesis.mcp.server import build
from noesis.mcp.spill import LIMIT

TOOLS = {
    "import_career_dossier",
    "read_career_dossier",
    "check_employer_conflict",
    "verify_career_bundle",
    "rank_vacancies",
    "list_areas",
    "describe_area_schema",
    "query_area_tables",
    "search_evidence",
    "verify_claim",
    "get_citation_span",
    "diff_vintage",
    "export_evidence_bundle",
    "run_entity_match",
    "list_review_queue",
    "resolve_review_item",
    "manage_monitor",
    "list_monitor_alerts",
    "route_intake_mode",
    "preflight_intake_mode",
    "start_intake_mode",
    "command_intake_mode",
    "export_modulo_intake_handoff",
    "verify_quantitative_claim",
    "kb_manage_corpora",
    "kg_resolve_entity",
    "kg_query_subgraph",
    "kg_audit_path",
    "kg_compile_wiki",
    "init_audit_kb",
    "spec_claim_crosswalk",
    "triage_reachable_cves",
    "register_airgap_audit_scope",
    "export_engagement_airgap_bloom",
    "check_airgap_exclusion",
    "init_d008_datasheet_kb",
    "datasheet_pin_errata_crosswalk",
    "distill_session_artifacts",
    "purge_enclave",
    "export_bitemporal_csr",
    "analyze_bitemporal_kg_via_chora",
    "audit_quantitative_claim",
    "run_bitemporal_kg_deduction",
    "compute_epistemic_fragility_cutset",
    "check_spdx_license_compliance",
    "check_regulatory_crosswalk",
    "ingest_laplace_postmortem",
    "correlate_laplace_crash_signatures",
    "index_lockfile_apis",
    "lookup_pinned_api",
    "verify_epistemic_publish_gate",
    "accept_intake_playbook_revision",
    "annotate_exploration_source",
    "annotate_intake_feed_item",
    "assess_maintenance_health",
    "calculate_decision_sensitivity",
    "capture_exploration_page",
    "command_guided_playbook_run",
    "command_intake_creation",
    "command_practice_review",
    "create_practice_pack",
    "create_research_decision",
    "decide_exploration_suggestion",
    "decide_intake_feed_item",
    "discover_intake_modes",
    "export_intake_creation",
    "export_intake_mode",
    "export_practice_pack",
    "inspect_exploration_source",
    "inspect_guided_playbook_run",
    "inspect_intake_creation",
    "inspect_intake_feed_item",
    "inspect_intake_mode",
    "inspect_intake_playbook",
    "inspect_practice_pack",
    "inspect_practice_review",
    "inspect_research_decision",
    "inspect_research_project",
    "list_due_practice",
    "list_intake_feed_inbox",
    "list_intake_feed_signal_rules",
    "list_intake_feed_subscriptions",
    "list_intake_modes",
    "mark_intake_feed_read",
    "preview_intake_feed_signal_rule",
    "preview_intake_feed_signals",
    "promote_awareness_item",
    "promote_problem_playbook",
    "propose_intake_playbook_revision",
    "record_intake_iteration_outcome",
    "record_maintenance_finding",
    "record_problem_step",
    "refresh_intake_feed_inbox",
    "review_intake_iteration_stability",
    "revise_intake_playbook",
    "revise_practice_pack",
    "revise_research_decision",
    "save_intake_feed_signal_rule",
    "scan_intake_maintenance",
    "start_awareness_from_inbox",
    "start_guided_playbook_run",
    "start_intake_creation",
    "start_intake_iteration",
    "start_intake_maintenance",
    "start_intake_research_topic",
    "start_practice_review",
    "start_problem_session",
    "subscribe_intake_feed",
    "suggest_exploration_sources",
    "triage_awareness_batch",
    "triage_awareness_item",
    "verify_intake_mode_export",
    "verify_practice_export",
    "visit_exploration_feed_item",
}


def talk(service, work):
    async def go():
        async with Client(build(service, background=False)) as client:
            return await work(client)

    return asyncio.run(go())


def test_thirteen_tools(service):
    tools = talk(service, lambda client: client.list_tools())
    assert {one.name for one in tools} == TOOLS
    assert all(one.description and len(one.description) < 200 for one in tools)
    assert {one.name for one in tools if not one.annotations.readOnlyHint} == {
        "run_entity_match",
        "resolve_review_item",
        "manage_monitor",
        "start_intake_mode",
        "command_intake_mode",
        "kb_manage_corpora",
        "init_audit_kb",
        "register_airgap_audit_scope",
        "export_engagement_airgap_bloom",
        "init_d008_datasheet_kb",
        "purge_enclave",
        "ingest_laplace_postmortem",
        "index_lockfile_apis",
        "import_career_dossier",
        "accept_intake_playbook_revision",
        "annotate_exploration_source",
        "annotate_intake_feed_item",
        "capture_exploration_page",
        "command_guided_playbook_run",
        "command_intake_creation",
        "command_practice_review",
        "create_practice_pack",
        "create_research_decision",
        "decide_exploration_suggestion",
        "decide_intake_feed_item",
        "mark_intake_feed_read",
        "promote_awareness_item",
        "promote_problem_playbook",
        "propose_intake_playbook_revision",
        "record_intake_iteration_outcome",
        "record_maintenance_finding",
        "record_problem_step",
        "refresh_intake_feed_inbox",
        "review_intake_iteration_stability",
        "revise_intake_playbook",
        "revise_practice_pack",
        "revise_research_decision",
        "save_intake_feed_signal_rule",
        "start_awareness_from_inbox",
        "start_guided_playbook_run",
        "start_intake_creation",
        "start_intake_iteration",
        "start_intake_maintenance",
        "start_intake_research_topic",
        "start_practice_review",
        "start_problem_session",
        "subscribe_intake_feed",
        "triage_awareness_batch",
        "triage_awareness_item",
        "visit_exploration_feed_item",
    }


def test_every_tool_answers(service):
    first, _ = two_reports(service)

    async def work(client):
        async def ask(name, **arguments):
            return (await client.call_tool(name, arguments)).data

        areas = await ask("list_areas")
        assert areas["count"] == 2
        assert (await ask("query_area_tables", area="fisheries", dataset="vessels", limit=1))["status"] == "frozen"
        await ask("describe_area_schema", area="demo")
        await ask("search_evidence", query="Acme")
        assert (await ask("verify_claim", claim=CLAIM))["verdict"] == "SUPPORTED"  # small enough to be there as it is
        answer = await ask("export_evidence_bundle", claim=CLAIM)
        assert answer["schema"] == "noesis.artifact-v1" and answer["summary"]["verdict"] == "SUPPORTED"
        assert len(json.dumps(answer, ensure_ascii=False).encode()) <= LIMIT
        whole = json.loads((await client.read_resource(answer["uri"]))[0].text)
        assert whole["answer"]["effective_origins"] == 2
        lines = (await client.read_resource(answer["uri"] + "/1/3"))[0].text.split("\n")
        assert len(lines) == 3 and lines[0] == "{"
        assert (await ask("get_citation_span", pub_id=first.pub_id, start_char=0, end_char=12))["verified"] is False
        await ask("diff_vintage", from_recorded_at="2024-06-30", area="demo", dataset="vintages")
        await ask("run_entity_match", area="demo")
        item = service.list_review_queue()["items"][0]["id"]
        assert (await ask("resolve_review_item", item_id=item, decision="deferred"))["status"] == "deferred"
        await ask("list_review_queue")
        await ask("manage_monitor", action="create", kind="claim", spec={"claim": CLAIM})
        assert (await ask("list_monitor_alerts"))["alerts"] == []
        with pytest.raises(ToolError, match="frozen_area"):
            await ask("run_entity_match", area="fisheries")
        with pytest.raises(Exception, match="unknown_artifact"):
            await client.read_resource("artifact://" + "0" * 64)

    talk(service, work)


def test_who_may_serve(tmp_path, monkeypatch):
    monkeypatch.delenv(auth.FILE, raising=False)
    monkeypatch.delenv(auth.OPEN, raising=False)
    with pytest.raises(NoesisError):
        auth.for_http("127.0.0.1")
    monkeypatch.setenv(auth.OPEN, "1")
    assert auth.for_http("127.0.0.1") is None
    with pytest.raises(NoesisError):
        auth.for_http("0.0.0.0")
    file = tmp_path / "tokens.json"
    file.write_text("{}")
    file.chmod(0o644)
    monkeypatch.setenv(auth.FILE, str(file))
    with pytest.raises(NoesisError, match="insecure"):
        auth.for_http("0.0.0.0")


def test_over_http_with_tokens(tmp_path):
    made = world(tmp_path)
    made.run_entity_match("demo")
    item = made.list_review_queue()["items"][0]["id"]
    made.close()
    tokens = tmp_path / "tokens.json"
    tokens.write_text(
        json.dumps(
            {
                "reader-0123456789abcdef": {"client_id": "techne", "scopes": [auth.READ]},
                "writer-0123456789abcdef": {"client_id": "modulo", "scopes": [auth.READ, auth.REVIEW]},
            }
        )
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
        [sys.executable, "-m", "noesis", "serve", "--transport", "http"], env=env, stderr=subprocess.PIPE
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
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(
                urllib.request.Request(f"{url}/mcp", b"{}", {"Content-Type": "application/json"}), timeout=5
            )
        assert error.value.code == 401

        async def work():
            async with Client(f"{url}/mcp", auth="reader-0123456789abcdef") as reader:
                assert len(await reader.list_tools()) == len(TOOLS)
                with pytest.raises(ToolError, match="missing_scope"):
                    await reader.call_tool("resolve_review_item", {"item_id": item, "decision": "accepted"})
                with pytest.raises(ToolError, match="missing_scope"):
                    await reader.call_tool("start_intake_mode", {"mode": "awareness"})
            async with Client(f"{url}/mcp", auth="writer-0123456789abcdef") as writer:
                done = (await writer.call_tool("resolve_review_item", {"item_id": item, "decision": "accepted"})).data
                assert done["decided_by"] == "modulo"

        asyncio.run(work())
    finally:
        server.terminate()
        assert server.wait(20) in (0, -15, 143)

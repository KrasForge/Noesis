from __future__ import annotations

import json

from src.mcp_host.introspection import tool_map
from src.noesis_cli.config import initialize
from tools.noesis_mcp import server

EXPECTED_TOOLS = {
    "domains",
    "add",
    "search",
    "ask",
    "brief",
    "documents",
    "claims",
    "inspect_source",
    "coverage",
    "watch",
    "inbox",
    "explore",
    "research",
    "projects",
    "reviews",
    "citations",
    "export",
}


def _tools():
    return tool_map(server.mcp)


def test_gateway_exposes_only_curated_daily_driver_tools():
    tools = _tools()
    assert set(tools) == EXPECTED_TOOLS
    for name, tool in tools.items():
        assert tool.description and tool.description.strip(), name
        assert tool.parameters.get("type") == "object"
        assert tool.output_schema is not None


def test_gateway_workflow_tools_use_local_config(tmp_path, monkeypatch):
    config_path = tmp_path / ".noesis" / "config.json"
    initialize(config_path=config_path)
    monkeypatch.setenv("NOESIS_CONFIG", str(config_path))

    tools = _tools()

    inbox = tools["inbox"].fn(action="list", domain="local")
    assert inbox["contract"] == "noesis-intake-feed-page-v1"
    assert inbox["items"] == []

    exploration = tools["explore"].fn(
        action="start",
        domain="local",
        request_key="gateway-explore-1",
        intent="Explore the mission result",
    )
    assert exploration["mode"] == "Exploration"
    assert exploration["status"] == "active"

    research = tools["research"].fn(
        action="start",
        domain="local",
        request_key="gateway-research-1",
        question="What evidence supports the mission result?",
    )
    assert research["mode"] == "Deep Research"
    assert research["status"] == "active"

    listing = tools["research"].fn(action="list", domain="local")
    assert any(
        item["session_id"] == research["session_id"]
        for item in listing["sessions"]
    )


def test_gateway_catalog_marks_mixed_action_tools_as_writes():
    from src.mcp_host.catalog import _mutability, _required_scopes

    for name in ("add", "watch", "inbox", "explore", "research", "projects", "reviews", "citations"):
        assert _mutability(name) == "write"
        assert _required_scopes("noesis_mcp", "write", name) == ["operator"]


def test_gateway_add_reports_stable_error_for_missing_source(tmp_path, monkeypatch):
    config_path = tmp_path / ".noesis" / "config.json"
    initialize(config_path=config_path)
    monkeypatch.setenv("NOESIS_CONFIG", str(config_path))

    result = _tools()["add"].fn(
        source=str(tmp_path / "missing.md"),
        domain="local",
    )

    assert result["contract"] == "noesis-gateway-v1"
    assert result["error"]["code"] == "source_not_found"
    assert "missing.md" in result["error"]["message"]
    assert "api_key" not in json.dumps(result).lower()


BUDGET = {"tokens": 1000, "requests": 10, "usd_micros": 0}
POLICY = {
    "namespace": "local", "policy_id": "policy:archive", "version": "1", "allowed_licenses": ["CC-BY-4.0"],
    "approved_archives": ["https://archive.test"], "max_bytes": 1000, "generation": 1, "observed_at_ms": 10,
    "producer": {"id": "curator"}, "policy_context": {"legal": "local"}, "provenance": {"decision": "policy-doc"},
    "principal_id": "curator", "scopes": {"operator"},
}


def _configured(tmp_path, monkeypatch):
    config_path = tmp_path / ".noesis" / "config.json"
    initialize(config_path=config_path)
    monkeypatch.setenv("NOESIS_CONFIG", str(config_path))
    return {name: tool.fn for name, tool in _tools().items()}


def test_projects_from_creation_to_archive(tmp_path, monkeypatch):
    projects = _configured(tmp_path, monkeypatch)["projects"]
    assert projects(action="create", domain="local", questions=["Why?"])["error"]["code"] == "bad_request"
    made = projects(action="create", domain="local", request_key="p1", questions=["Why?"], success_criteria=["Two sources"],
                    budget=BUDGET)
    assert made["revision"] == 1, made
    key = made["project_id"]
    assert key in json.dumps(projects(domain="local"))
    done = projects(action="revise", domain="local", project_id=key, expected_revision=1, status="archived")
    assert (done["status"], done["revision"]) == ("archived", 2)
    late = projects(action="revise", domain="local", project_id=key, expected_revision=2, questions=["What?"])
    assert late["error"]["code"] == "project_archived"
    assert projects(action="inspect", domain="local", project_id=key, revision=1)["status"] == "active"


def test_reviews_from_protocol_to_export(tmp_path, monkeypatch):
    reviews = _configured(tmp_path, monkeypatch)["reviews"]
    protocol = {"question": "Does it help?", "inclusion": ["Controlled studies"], "exclusion": ["Editorials"], "databases": ["PubMed"],
                "search_expressions": ["help AND controlled"], "date_from": "2020-01-01", "date_to": "2026-09-05",
                "reviewers": ["alice", "bob"], "fields": ["outcome"]}
    made = reviews(action="create", domain="local", request_key="r1", protocol=protocol)
    key = made["protocol_id"]
    assert reviews(domain="local")["protocols"] == [{"protocol_id": key, "revision": 1, "question": "Does it help?"}]
    study = {"publication_id": "paper1", "source_revision": "v1", "source_namespace": "local", "search_run_id": "s1", "study_id": "t1",
             "title": "Controlled study", "abstract": "Participants", "full_text_available": True}
    one = reviews(action="add", domain="local", protocol_id=key, expected_revision=1, candidate=study)
    assert reviews(action="candidate", domain="local", candidate_id=one["candidate_id"])["title"] == "Controlled study"
    wrong = reviews(action="add", domain="local", protocol_id=key, expected_revision=1, candidate=study | {"principal_id": "bob"})
    assert wrong["error"]["code"] == "bad_request"
    # The operator runs the server but is no reviewer, and cannot decide for one.
    denied = reviews(action="screen", domain="local", candidate_id=one["candidate_id"], stage="title_abstract", expected_revision=0,
                     decision="include", reason="It fits")
    assert "error" in denied, denied
    assert "error" not in reviews(action="export", domain="local", protocol_id=key)


def test_citations_from_capture_to_verification(tmp_path, monkeypatch):
    citations = _configured(tmp_path, monkeypatch)["citations"]
    from src.kb.citation_preservation import CitationPreservationStore

    _, conn = server._runtime()
    try:
        policy = CitationPreservationStore(conn).register_policy(**POLICY)
    finally:
        conn.close()
    taken = citations(action="capture", domain="local", policy_id=policy["policy_id"], citation_id="cite:1",
                      source_url="https://source.test/page", content="Evidence supports the assertion.", license_id="CC-BY-4.0",
                      excerpts=[{"text": "Evidence"}])
    assert "error" not in taken, taken
    assert citations(domain="local")["citations"][0]["citation_id"] == "cite:1"
    assert len(citations(action="status", domain="local", citation_id="cite:1")["snapshots"]) == 1
    found = citations(action="verify", domain="local", citation_id="cite:1", snapshot_id=taken["snapshot_id"],
                      assertion="Evidence supports the assertion.")
    assert "error" not in found, found
    assert "error" not in citations(action="export", domain="local", citation_id="cite:1")
    assert citations(action="delete", domain="local")["error"]["code"] == "bad_request"

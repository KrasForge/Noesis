"""End-to-end tests for ADR-0014 MCP tracing, outcome classification, OBS-INV-01, and OBS-INV-02 (NOESIS-3401)."""

from __future__ import annotations

import asyncio
import hashlib
import http.server
import json
import os
import stat
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import NotFoundError, ToolError
from pydantic import BaseModel, ValidationError
from support import CLAIM, two_reports

from noesis.kg import AssertionInput, EntityInput, EvidenceSpanInput
from noesis.mcp import auth
from noesis.mcp.server import build
from noesis.mcp.spill import LIMIT
from noesis.mcp.tracing import (
    CANONICAL_ATTRIBUTE_SCHEMA,
    FORBIDDEN_CONTENT_KEYS,
    RESTRICTED_CUSTODY_CLASSES,
    VALID_OUTCOMES,
    AuthorizationToolError,
    CompositeSpanExporter,
    HttpProtocolErrorTracingMiddleware,
    InMemorySpanRecorder,
    LocalFileSpanExporter,
    OtlpHttpSpanExporter,
    SpanRecord,
    TraceContext,
    classify_outcome,
    extract_trace_context,
    format_span_name,
    is_remote_export_allowed,
    parse_traceparent,
    sanitize_attributes,
    sha256_canonical,
    validate_span_conformance,
    validate_trace_conformance,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
WEAVER_REGISTRY_PATH = REPO_ROOT / "registry" / "aristoteles_otel.yaml"


def _load_weaver_registry() -> tuple[dict[str, tuple[str, frozenset[str], bool]], set[str]]:
    """Parse ``registry/aristoteles_otel.yaml`` into (allowed_specs, forbidden_keys)."""
    doc = yaml.safe_load(WEAVER_REGISTRY_PATH.read_text(encoding="utf-8"))
    allowed: dict[str, tuple[str, frozenset[str], bool]] = {}
    forbidden: set[str] = set()
    for group in doc["groups"]:
        group_id = str(group.get("id", ""))
        for entry in group.get("attributes", []):
            key = str(entry["id"])
            deprecated = str(entry.get("deprecated", ""))
            if group_id == "registry.aristoteles.forbidden" or "forbidden" in deprecated.lower():
                forbidden.add(key)
                continue
            raw_type = entry.get("type", "string")
            if isinstance(raw_type, str):
                norm_type = "bool" if raw_type == "boolean" else raw_type
                allowed[key] = (norm_type, frozenset(), True)
            else:
                members = frozenset(str(m["value"]) for m in raw_type.get("members", []))
                allowed[key] = ("string", members, bool(raw_type.get("allow_custom_values", True)))
    return allowed, forbidden


def _assert_weaver_live_check(spans: list[SpanRecord], *, require_complete_tree: bool = False) -> None:
    """Assert spans pass strict OpenTelemetry Weaver ``registry/aristoteles_otel.yaml`` live-check."""
    allowed, forbidden = _load_weaver_registry()
    assert validate_trace_conformance(spans, require_complete_tree=require_complete_tree) == []
    for span in spans:
        # Check both Python SpanRecord attributes and serialized OTLP JSON attributes
        otlp = span.to_otlp_span()
        otlp_keys = {entry["key"] for entry in otlp["attributes"]}
        assert otlp_keys == set(span.attributes.keys())
        for key, value in span.attributes.items():
            assert key not in forbidden, f"OBS-INV-01 forbidden attribute {key!r} on {span.name}"
            assert key in allowed, f"Unregistered attribute {key!r} not in registry/aristoteles_otel.yaml"
            expected_type, enum_values, allow_custom = allowed[key]
            if expected_type == "string":
                assert isinstance(value, str)
                if enum_values and not allow_custom:
                    assert value in enum_values, f"{key}={value!r} not in {sorted(enum_values)}"
            elif expected_type == "int":
                assert type(value) is int
            elif expected_type == "double":
                assert isinstance(value, float)
            elif expected_type == "bool":
                assert type(value) is bool
            elif expected_type == "string[]":
                assert isinstance(value, tuple) and all(isinstance(v, str) for v in value)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_w3c_traceparent_parsing_and_extraction() -> None:
    valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    parsed = parse_traceparent(valid_tp, tracestate="praxis=node1,techne=turn2")
    assert parsed is not None
    assert parsed.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert parsed.span_id == "00f067aa0ba902b7"
    assert parsed.trace_flags == "01"
    assert parsed.sampled is True
    assert parsed.tracestate == "praxis=node1,techne=turn2"
    assert parsed.to_traceparent() == valid_tp

    child = parsed.child()
    assert child.trace_id == parsed.trace_id
    assert child.parent_span_id == parsed.span_id
    assert child.span_id != parsed.span_id
    assert child.tracestate == parsed.tracestate

    # Reject invalid / malformed W3C traceparent values fail-closed
    for bad in (
        None,
        "",
        "00-" + "0" * 32 + "-00f067aa0ba902b7-01",  # all-zero trace_id
        "00-4bf92f3577b34da6a3ce929d0e0e4736-" + "0" * 16 + "-01",  # all-zero parent_id
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",  # forbidden version ff
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",  # uppercase hex
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",  # extra fields on v00
        "not-a-traceparent",
    ):
        assert parse_traceparent(bad) is None

    # JSON-RPC params._meta takes precedence over HTTP header fallback
    meta_tp = "00-11111111111111111111111111111111-2222222222222222-01"
    hdr_tp = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
    from_envelope = extract_trace_context(
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"_meta": {"traceparent": meta_tp, "tracestate": "k=v"}}},
        {"Traceparent": hdr_tp},
    )
    assert from_envelope is not None
    assert from_envelope.trace_id == "11111111111111111111111111111111"
    assert from_envelope.span_id == "2222222222222222"
    assert from_envelope.tracestate == "k=v"

    # HTTP header fallback works case-insensitively when params._meta lacks traceparent
    from_header = extract_trace_context({}, {"Traceparent": hdr_tp, "TraceState": "oikos=1"})
    assert from_header is not None
    assert from_header.trace_id == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    assert from_header.span_id == "bbbbbbbbbbbbbbbb"
    assert from_header.tracestate == "oikos=1"

    # Canonical span naming: <mcp.method> <tool_name>
    assert format_span_name("tools/call", "noesis/verify") == "tools/call noesis/verify"
    assert format_span_name("tools/call", "verify_claim", server_name="noesis") == "tools/call noesis/verify_claim"
    assert format_span_name("tools/call", "chora/personalized_pagerank") == "tools/call chora/personalized_pagerank"


def test_disjoint_four_state_outcomes_via_fastmcp_and_http(service) -> None:
    two_reports(service)
    recorder = InMemorySpanRecorder()
    root = TraceContext.new_root(tracestate="praxis=outcome_test")

    # 1. ok, abstain, tool_error, and schema protocol_error through real FastMCP middleware
    async def exercise_fastmcp() -> None:
        async with Client(build(service, background=False, span_exporter=recorder)) as client:
            # (a) ok: corroborated SUPPORTED claim
            ok_res = (await client.call_tool("verify_claim", {"claim": CLAIM}, meta=root.to_meta())).data
            assert ok_res["verdict"] == "SUPPORTED"

            # (b) ok + spilled artifact (> 2048 bytes) records exact spill_bytes & artifact sha256
            bundle = (await client.call_tool("export_evidence_bundle", {"claim": CLAIM}, meta=root.to_meta())).data
            assert bundle["schema"] == "noesis.artifact-v1"
            assert bundle["byte_size"] > LIMIT

            # (c) abstain: claim with no supporting evidence -> ABSTAIN maps to "abstain", NOT "tool_error"
            abstain_res = (
                await client.call_tool(
                    "verify_claim",
                    {"claim": "Synthetic unsupported proposition for abstention test."},
                    meta=root.to_meta(),
                )
            ).data
            assert abstain_res["verdict"] == "ABSTAIN"

            # (d) tool_error: domain NoesisError wrapped as ToolError (JSON-RPC 200 with isError: true)
            with pytest.raises(ToolError, match="frozen_area"):
                await client.call_tool("run_entity_match", {"area": "fisheries"}, meta=root.to_meta())

            # (e) protocol_error: Pydantic schema validation failure & unknown tool
            bad_schema = await client.call_tool(
                "query_area_tables",
                {"area": "demo", "dataset": "vintages", "limit": "not-an-int"},
                meta=root.to_meta(),
                raise_on_error=False,
            )
            assert bad_schema.is_error is True

            unknown = await client.call_tool(
                "nonexistent_tool",
                {},
                meta=root.to_meta(),
                raise_on_error=False,
            )
            assert unknown.is_error is True

    asyncio.run(exercise_fastmcp())

    spans = recorder.spans
    assert len(spans) == 6
    assert all(span.trace_id == root.trace_id for span in spans)
    assert all(span.parent_span_id == root.span_id for span in spans)

    by_idx = {i: span for i, span in enumerate(spans)}
    # (a) SUPPORTED -> ok
    assert by_idx[0].name == "tools/call noesis/verify_claim"
    assert by_idx[0].outcome == "ok"
    assert by_idx[0].status == "OK"
    assert by_idx[0].attributes["aristoteles.techne.spill_bytes"] == 0

    # (b) spilled export_evidence_bundle -> ok + spill_bytes > 2048
    assert by_idx[1].name == "tools/call noesis/export_evidence_bundle"
    assert by_idx[1].outcome == "ok"
    assert int(by_idx[1].attributes["aristoteles.techne.spill_bytes"]) > LIMIT

    # (c) ABSTAIN -> abstain (NOT tool_error!) with OK span status
    assert by_idx[2].name == "tools/call noesis/verify_claim"
    assert by_idx[2].outcome == "abstain"
    assert by_idx[2].outcome != "tool_error"
    assert by_idx[2].status == "OK"

    # (d) frozen_area ToolError -> tool_error
    assert by_idx[3].name == "tools/call noesis/run_entity_match"
    assert by_idx[3].outcome == "tool_error"
    assert by_idx[3].status == "ERROR"
    assert by_idx[3].status_message == "frozen_area"
    assert by_idx[3].attributes["mcp.tool.args_sha256"] == sha256_canonical({"area": "fisheries"})

    # (e) schema ValidationError & NotFoundError -> protocol_error
    assert by_idx[4].outcome == "protocol_error"
    assert by_idx[4].status == "ERROR"
    assert by_idx[5].outcome == "protocol_error"
    assert by_idx[5].status == "ERROR"

    # Verify direct outcome classifier covers all edge cases cleanly
    assert classify_outcome(payload={"isError": True, "verdict": "ABSTAIN"}) == "tool_error"
    assert classify_outcome(payload={"status": "error"}) == "tool_error"
    assert classify_outcome(payload={"verdict": "abstain"}) == "abstain"
    assert classify_outcome(payload={"status": "UNKNOWN_OR_TIMEOUT"}) == "abstain"
    assert (
        classify_outcome(exception=AuthorizationToolError("missing_scope: knowledge:read", status_code=403))
        == "protocol_error"
    )
    assert (
        classify_outcome(exception=auth.KbAuthorizationError("proj_b", "read", "noesis:kb:proj_b:read"))
        == "protocol_error"
    )
    assert classify_outcome(exception=TimeoutError("upstream timed out")) == "protocol_error"
    assert classify_outcome(exception=NotFoundError("Unknown tool")) == "protocol_error"
    assert classify_outcome(http_status=401) == "protocol_error"
    assert classify_outcome(http_status=403) == "protocol_error"

    class _Schema(BaseModel):
        n: int

    with pytest.raises(ValidationError) as vexc:
        _Schema.model_validate({"n": "bad"})
    assert classify_outcome(exception=vexc.value) == "protocol_error"

    # Verify HTTP 401/403 transport rejection emits protocol_error span with HTTP traceparent propagation
    http_recorder = InMemorySpanRecorder()
    tokens = auth.Tokens({"reader-0123456789abcdef": ("techne", [auth.READ])})
    mcp_server = build(service, provider=tokens, background=False, span_exporter=http_recorder)
    app = HttpProtocolErrorTracingMiddleware(mcp_server.http_app(transport="http"), http_recorder, server_name="noesis")
    http_root = TraceContext.new_root()

    async def exercise_http_rejections() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http_client:
            resp_401 = await http_client.post("/mcp", json={}, headers=http_root.to_headers())
            assert resp_401.status_code == 401
            resp_403 = await http_client.post(
                "/api/v1/embeddings",
                json={"texts": ["hello"]},
                headers={"Authorization": "Bearer reader-0123456789abcdef", **http_root.to_headers()},
            )
            assert resp_403.status_code == 403

    asyncio.run(exercise_http_rejections())

    http_spans = http_recorder.by_trace_id(http_root.trace_id)
    assert len(http_spans) == 2
    assert {s.status_message for s in http_spans} == {"HTTP_401", "HTTP_403"}
    assert all(s.outcome == "protocol_error" for s in http_spans)
    assert all(validate_span_conformance(s) == [] for s in (*spans, *http_spans))
    _assert_weaver_live_check(spans)
    _assert_weaver_live_check(http_spans)


def _start_mock_downstream_server(
    handler_fn: Any,
) -> tuple[http.server.ThreadingHTTPServer, str, threading.Thread]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            headers = {k.lower(): v for k, v in self.headers.items()}
            payload = json.loads(raw_body.decode("utf-8"))
            status, response_body = handler_fn(self.path, headers, payload)
            encoded = json.dumps(response_body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, f"http://127.0.0.1:{port}", thread


def test_end_to_end_research_chain_propagation_obs_inv_01_and_schema_conformance(service, monkeypatch) -> None:
    """Simulate Praxis -> Techne -> Noesis (verify + kg_query_subgraph + kg_audit_path) -> Chora -> Logos."""
    # Seed verifiable report and multi-hop KB with sentinel plaintext strings to prove OBS-INV-01
    secret_claim = "Acme Corp paid 42 million EUR to Cyprus SPV 42 in 2025."
    secret_doc_sentinel = "SENSITIVE_SOURCE_DOC_CANARY_9911"
    two_reports(service)

    rec = service.kb_registry.kb_create(
        {
            "kb_id": "research_kb",
            "title": "Research Corpus",
            "custody_class": "topical_corpus",
            "policy": {"min_independent_origins": 2},
        }
    )
    doc_text = f"{secret_doc_sentinel}: Viktor Holding owns Cyprus SPV 42 which controls Baltic Logistics."
    doc_sha = _sha256(doc_text)
    (rec.capture_root / f"{doc_sha}.txt").write_text(doc_text, encoding="utf-8")

    with service.kb_registry.open_store("research_kb") as store:
        store.add_entity(
            EntityInput("ent_ubo", "organization", "Viktor Holding", "380", summary_cited=secret_doc_sentinel)
        )
        store.add_entity(EntityInput("ent_bridge", "organization", "Cyprus SPV 42", "380"))
        store.add_entity(EntityInput("ent_sub", "organization", "Baltic Logistics", "380"))
        span = EvidenceSpanInput(
            span_id="sp_e2e",
            artifact_sha256=doc_sha,
            locator_kind="utf8_char_range",
            start_offset=0,
            end_offset=len(doc_text),
            quote_sha256=_sha256(doc_text),
        )
        store.add_assertion(
            AssertionInput("ent_ubo", "owns_equity", "orig_cy", object_entity_id="ent_bridge"),
            evidence_spans=[span],
        )
        store.add_assertion(
            AssertionInput("ent_bridge", "controls", "orig_cy", object_entity_id="ent_sub"),
        )
        store.add_assertion(
            AssertionInput("ent_ubo", "beneficial_owner_of", "orig_eu", object_entity_id="ent_sub"),
        )

    recorder = InMemorySpanRecorder()
    chora_received_meta: list[dict[str, Any]] = []
    logos_received_meta: list[dict[str, Any]] = []

    def chora_handler(_path: str, headers: Mapping[str, str], payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        parent = extract_trace_context(payload, headers)
        assert parent is not None, "Chora did not receive W3C traceparent from Noesis"
        assert payload.get("_meta", {}).get("traceparent") == headers.get("traceparent")
        chora_received_meta.append({"_meta": payload.get("_meta"), "header_tp": headers.get("traceparent")})
        child = parent.child()
        response = {"scores": {"ent:ent_ubo": 0.5, "ent:ent_bridge": 0.3, "ent:ent_sub": 0.2}}
        recorder.emit(
            SpanRecord(
                name="tools/call chora/personalized_pagerank",
                trace_id=child.trace_id,
                span_id=child.span_id,
                parent_span_id=child.parent_span_id,
                trace_flags=child.trace_flags,
                tracestate=child.tracestate,
                kind="SERVER",
                start_time_ns=100,
                end_time_ns=200,
                status="OK",
                attributes={
                    "mcp.method": "tools/call",
                    "mcp.tool.name": "chora/personalized_pagerank",
                    "mcp.tool.outcome": "ok",
                    "mcp.tool.args_sha256": sha256_canonical(payload),
                    "aristoteles.praxis.process_id": "proc_research_e2e",
                    "aristoteles.artifact.sha256": sha256_canonical(response),
                    "aristoteles.techne.spill_bytes": 0,
                    "aristoteles.custody.class": "topical_corpus",
                },
            )
        )
        return 200, response

    def logos_handler(path: str, headers: Mapping[str, str], payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        parent = extract_trace_context(payload, headers)
        assert parent is not None, "Logos did not receive W3C traceparent from Noesis"
        assert payload.get("_meta", {}).get("traceparent") == headers.get("traceparent")
        logos_received_meta.append(
            {"path": path, "_meta": payload.get("_meta"), "header_tp": headers.get("traceparent")}
        )
        child = parent.child()
        if "datalog" in path:
            tool = "logos/datalog_check"
            response: dict[str, Any] = {
                "effective_control": [
                    {
                        "controller_id": "ent_ubo",
                        "controlled_id": "ent_sub",
                        "inferred": True,
                        "supporting_assertion_ids": ["a1"],
                    }
                ],
                "bitemporal_functional_conflicts": [],
                "supply_chain_exposure": [],
            }
        else:
            tool = "logos/solve_opt"
            response = {"cutset": ["orig_cy", "orig_eu"]}
        recorder.emit(
            SpanRecord(
                name=f"tools/call {tool}",
                trace_id=child.trace_id,
                span_id=child.span_id,
                parent_span_id=child.parent_span_id,
                trace_flags=child.trace_flags,
                tracestate=child.tracestate,
                kind="SERVER",
                start_time_ns=200,
                end_time_ns=300,
                status="OK",
                attributes={
                    "mcp.method": "tools/call",
                    "mcp.tool.name": tool,
                    "mcp.tool.outcome": "ok",
                    "mcp.tool.args_sha256": sha256_canonical(payload),
                    "aristoteles.praxis.process_id": "proc_research_e2e",
                    "aristoteles.artifact.sha256": sha256_canonical(response),
                    "aristoteles.techne.spill_bytes": 0,
                    "aristoteles.custody.class": "topical_corpus",
                },
            )
        )
        return 200, response

    chora_srv, chora_url, chora_thread = _start_mock_downstream_server(chora_handler)
    logos_srv, logos_url, logos_thread = _start_mock_downstream_server(logos_handler)
    monkeypatch.setenv("NOESIS_CHORA_URL", chora_url)
    monkeypatch.setenv("NOESIS_LOGOS_URL", logos_url)

    try:
        # Step 1: Praxis root span
        praxis_root = TraceContext.new_root(tracestate="praxis=r2b")
        recorder.emit(
            SpanRecord(
                name="praxis/node r2b_adversarial_counter_hunt",
                trace_id=praxis_root.trace_id,
                span_id=praxis_root.span_id,
                parent_span_id=None,
                trace_flags=praxis_root.trace_flags,
                tracestate=praxis_root.tracestate,
                kind="INTERNAL",
                start_time_ns=10,
                end_time_ns=1000,
                status="OK",
                attributes={
                    "aristoteles.praxis.process_id": "proc_research_e2e",
                    "aristoteles.praxis.node_id": "r2b_adversarial_counter_hunt",
                    "aristoteles.praxis.attempt_id": 1,
                    "aristoteles.custody.class": "topical_corpus",
                },
            )
        )

        # Step 2: Techne LLM turn child span
        techne_turn = praxis_root.child()
        recorder.emit(
            SpanRecord(
                name="techne/llm_turn",
                trace_id=techne_turn.trace_id,
                span_id=techne_turn.span_id,
                parent_span_id=techne_turn.parent_span_id,
                trace_flags=techne_turn.trace_flags,
                tracestate=techne_turn.tracestate,
                kind="INTERNAL",
                start_time_ns=20,
                end_time_ns=950,
                status="OK",
                attributes={
                    "gen_ai.system": "techne.model",
                    "gen_ai.request.model": "qwen3-32b",
                    "gen_ai.usage.input_tokens": 1200,
                    "gen_ai.usage.output_tokens": 180,
                    "gen_ai.usage.cache_read_input_tokens": 1100,
                    "gen_ai.response.finish_reasons": ("tool_calls",),
                    "aristoteles.praxis.process_id": "proc_research_e2e",
                    "aristoteles.praxis.node_id": "r2b_adversarial_counter_hunt",
                    "aristoteles.praxis.attempt_id": 1,
                    "aristoteles.techne.profile": "epistemic-researcher",
                    "aristoteles.techne.phase": "acquire_and_falsify",
                    "aristoteles.techne.prefix_cache_hit": True,
                    "aristoteles.techne.scrubber_redactions": 0,
                    "aristoteles.custody.class": "topical_corpus",
                },
            )
        )

        # Step 3: Techne invokes Noesis MCP tools with W3C _meta.traceparent + forbidden prompt bait (must be dropped!)
        call_meta = techne_turn.to_meta() | {
            "aristoteles.praxis.process_id": "proc_research_e2e",
            "aristoteles.praxis.node_id": "r2b_adversarial_counter_hunt",
            "aristoteles.praxis.attempt_id": 1,
            "aristoteles.techne.profile": "epistemic-researcher",
            "aristoteles.techne.phase": "acquire_and_falsify",
            "gen_ai.prompt": "RAW_PROMPT_MUST_NEVER_APPEAR_IN_SPAN",
            "claim": secret_claim,
        }

        async def run_research_calls() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
            async with Client(build(service, background=False, span_exporter=recorder)) as client:
                v_supported = (await client.call_tool("verify_claim", {"claim": CLAIM}, meta=call_meta)).data
                v_abstain = (await client.call_tool("verify_claim", {"claim": secret_claim}, meta=call_meta)).data
                sg_raw = (
                    await client.call_tool(
                        "kg_query_subgraph",
                        {"kb_id": "research_kb", "query": "Viktor Holding", "mode": "ppr"},
                        meta=call_meta,
                    )
                ).data
                audit_raw = (
                    await client.call_tool(
                        "kg_audit_path",
                        {"kb_id": "research_kb", "source_entity": "ent_ubo", "target_entity": "ent_sub"},
                        meta=call_meta,
                    )
                ).data
                sg = (
                    json.loads((await client.read_resource(sg_raw["uri"]))[0].text)
                    if sg_raw.get("schema") == "noesis.artifact-v1"
                    else sg_raw
                )
                audit = (
                    json.loads((await client.read_resource(audit_raw["uri"]))[0].text)
                    if audit_raw.get("schema") == "noesis.artifact-v1"
                    else audit_raw
                )
                assert v_supported["verdict"] == "SUPPORTED"
                assert v_abstain["verdict"] == "ABSTAIN"
                return v_supported, sg, audit

        _, sg_res, audit_res = asyncio.run(run_research_calls())
        assert sg_res["backend"] == "chora"
        assert audit_res["backend"] == "logos"
    finally:
        chora_srv.shutdown()
        logos_srv.shutdown()
        chora_srv.server_close()
        logos_srv.server_close()
        chora_thread.join(timeout=5)
        logos_thread.join(timeout=5)

    # Verify downstream Chora & Logos actually received propagated _meta.traceparent with same trace_id
    assert len(chora_received_meta) == 1
    assert len(logos_received_meta) == 2

    spans = recorder.spans
    # Expected span set:
    # 1. praxis/node ...
    # 2. techne/llm_turn
    # 3. tools/call noesis/verify_claim (SUPPORTED -> ok)
    # 4. tools/call noesis/verify_claim (ABSTAIN -> abstain)
    # 5. tools/call noesis/kg_query_subgraph (SERVER)
    # 6. tools/call chora/personalized_pagerank (CLIENT from Noesis)
    # 7. tools/call chora/personalized_pagerank (SERVER in Chora)
    # 8. tools/call noesis/kg_audit_path (SERVER)
    # 9. tools/call logos/datalog_check (CLIENT from Noesis)
    # 10. tools/call logos/datalog_check (SERVER in Logos)
    # 11. tools/call logos/solve_opt (CLIENT from Noesis)
    # 12. tools/call logos/solve_opt (SERVER in Logos)
    assert len(spans) == 12

    # 1. Single unbroken trace_id across the entire chain
    assert {s.trace_id for s in spans} == {praxis_root.trace_id}

    # 2. Every non-root span links cleanly to an existing ancestor span_id in the tree
    span_ids = {s.span_id for s in spans}
    for s in spans:
        if s.parent_span_id is None:
            assert s.span_id == praxis_root.span_id
        else:
            assert s.parent_span_id in span_ids, f"Broken parent link on span {s.name}"

    # Verify multi-hop ancestry: Chora server -> Chora client -> Noesis kg_query_subgraph -> Techne -> Praxis
    by_id = {s.span_id: s for s in spans}
    chora_server = next(s for s in spans if s.name == "tools/call chora/personalized_pagerank" and s.kind == "SERVER")
    chora_client = by_id[chora_server.parent_span_id or ""]
    assert chora_client.name == "tools/call chora/personalized_pagerank" and chora_client.kind == "CLIENT"
    noesis_sg = by_id[chora_client.parent_span_id or ""]
    assert noesis_sg.name == "tools/call noesis/kg_query_subgraph" and noesis_sg.kind == "SERVER"
    assert noesis_sg.parent_span_id == techne_turn.span_id

    logos_server = next(s for s in spans if s.name == "tools/call logos/datalog_check" and s.kind == "SERVER")
    logos_client = by_id[logos_server.parent_span_id or ""]
    assert logos_client.name == "tools/call logos/datalog_check" and logos_client.kind == "CLIENT"
    noesis_audit = by_id[logos_client.parent_span_id or ""]
    assert noesis_audit.name == "tools/call noesis/kg_audit_path" and noesis_audit.kind == "SERVER"
    assert noesis_audit.parent_span_id == techne_turn.span_id

    # 3. OBS-INV-01 Zero-Content check: ZERO plaintext claim, prompt, or document text anywhere in spans
    forbidden_plaintexts = (
        CLAIM,
        secret_claim,
        secret_doc_sentinel,
        "RAW_PROMPT_MUST_NEVER_APPEAR_IN_SPAN",
        "Viktor Holding",
        "Cyprus SPV 42",
        "Baltic Logistics",
    )
    for s in spans:
        serialized = json.dumps(s.to_dict()) + "\n" + json.dumps(s.to_otlp_span())
        for needle in forbidden_plaintexts:
            assert needle not in serialized, f"OBS-INV-01 plaintext leak ({needle!r}) in span {s.name}"
        for bad_key in FORBIDDEN_CONTENT_KEYS:
            assert bad_key not in s.attributes

    # 4. Registry schema conformance check (ADR-0014 §2.2 / §5.2 gate #4 / Weaver registry/aristoteles_otel.yaml)
    _assert_weaver_live_check(spans, require_complete_tree=True)
    for s in spans:
        for key in s.attributes:
            assert key in CANONICAL_ATTRIBUTE_SCHEMA

    # Also verify sanitize_attributes strips forbidden & unregistered keys, and scrubber/canary escalate to ERROR
    cleaned = sanitize_attributes(
        {
            "gen_ai.prompt": "secret prompt",
            "gen_ai.completion": "secret reply",
            "gen_ai.system_instructions": "raw system prompt",
            "mcp.tool.arguments": "raw args",
            "mcp.tool.output": "raw output",
            "mcp.server.name": "unregistered",
            "aristoteles.custody.class": "public_reference",
            "aristoteles.techne.scrubber_redactions": 1,
            "unknown.unregistered.attr": "nope",
        }
    )
    assert set(cleaned.keys()) == {"aristoteles.custody.class", "aristoteles.techne.scrubber_redactions"}
    redacted_span = SpanRecord(
        name="techne/llm_turn",
        trace_id=praxis_root.trace_id,
        span_id=praxis_root.child().span_id,
        parent_span_id=praxis_root.span_id,
        kind="INTERNAL",
        start_time_ns=1,
        end_time_ns=2,
        status="OK",
        attributes=cleaned,
    )
    assert redacted_span.status == "ERROR"
    assert validate_span_conformance(redacted_span) == []

    canary_span = SpanRecord(
        name="techne/llm_turn",
        trace_id=praxis_root.trace_id,
        span_id=praxis_root.child().span_id,
        parent_span_id=praxis_root.span_id,
        kind="INTERNAL",
        start_time_ns=1,
        end_time_ns=2,
        status="OK",
        attributes={
            "aristoteles.custody.class": "public_reference",
            "aristoteles.phylax.canary_triggered": True,
        },
    )
    assert canary_span.status == "ERROR"
    assert validate_span_conformance(canary_span) == []


def test_obs_inv_02_custody_routing_blocks_restricted_remote_otlp_export(service, tmp_path: Path) -> None:
    """OBS-INV-02 sabotage gate: engagement_airgap, owner_private, and tlp_restricted NEVER leave host."""
    service.kb_registry.kb_create({"kb_id": "pub_kb", "title": "Public", "custody_class": "public_reference"})
    service.kb_registry.kb_create({"kb_id": "topic_kb", "title": "Topical", "custody_class": "topical_corpus"})
    service.kb_registry.kb_create({"kb_id": "airgap_kb", "title": "Airgap", "custody_class": "engagement_airgap"})
    service.kb_registry.kb_create({"kb_id": "priv_kb", "title": "Private", "custody_class": "owner_private"})
    for kb_id in ("pub_kb", "topic_kb", "airgap_kb", "priv_kb"):
        with service.kb_registry.open_store(kb_id) as store:
            store.add_entity(EntityInput(f"ent_{kb_id}", "organization", f"Org {kb_id}", "380"))

    remote_received: list[tuple[str, dict[str, Any]]] = []

    def fake_otlp_transport(url: str, body: bytes, headers: Mapping[str, str]) -> int:
        assert headers["Content-Type"] == "application/json"
        remote_received.append((url, json.loads(body.decode("utf-8"))))
        return 200

    local_recorder = InMemorySpanRecorder()
    local_file = tmp_path / "traces.ndjson"
    file_exporter = LocalFileSpanExporter(local_file)
    otlp_exporter = OtlpHttpSpanExporter(
        "http://victoriatraces.oikos.internal:4318",
        transport=fake_otlp_transport,
    )
    composite = CompositeSpanExporter((local_recorder, file_exporter, otlp_exporter))
    root = TraceContext.new_root()

    async def exercise_custody() -> None:
        async with Client(build(service, background=False, span_exporter=composite)) as client:
            # 1. public_reference -> MUST export remotely
            await client.call_tool("kg_resolve_entity", {"query": "Org", "kb_id": "pub_kb"}, meta=root.to_meta())
            # 2. topical_corpus -> MUST export remotely
            await client.call_tool("kg_resolve_entity", {"query": "Org", "kb_id": "topic_kb"}, meta=root.to_meta())
            # 3. engagement_airgap -> MUST NOT export remotely
            await client.call_tool("kg_resolve_entity", {"query": "Org", "kb_id": "airgap_kb"}, meta=root.to_meta())
            # 4. owner_private -> MUST NOT export remotely
            await client.call_tool("kg_resolve_entity", {"query": "Org", "kb_id": "priv_kb"}, meta=root.to_meta())
            # 5. tlp_restricted via _meta -> MUST NOT export remotely even on a public KB!
            await client.call_tool(
                "kg_resolve_entity",
                {"query": "Org", "kb_id": "pub_kb"},
                meta=root.to_meta() | {"aristoteles.custody.class": "tlp_restricted"},
            )
            # 6. Creating a new engagement_airgap KB via manifest -> MUST NOT export remotely!
            await client.call_tool(
                "kb_manage_corpora",
                {
                    "action": "create",
                    "manifest": {
                        "kb_id": "new_airgap_kb",
                        "title": "New Airgap",
                        "custody_class": "engagement_airgap",
                    },
                },
                meta=root.to_meta(),
            )

    asyncio.run(exercise_custody())

    # Local sinks received ALL 6 spans with 0600 file permissions
    assert len(local_recorder.spans) == 6
    lines = local_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 6
    assert stat.S_IMODE(os.stat(local_file).st_mode) == 0o600

    # Remote OTLP exporter forwarded ONLY public_reference and topical_corpus (2 spans), dropped 4 restricted spans!
    assert otlp_exporter.exported_count == 2
    assert otlp_exporter.dropped_restricted_count == 4
    assert len(remote_received) == 2

    exported_custodies: list[str] = []
    for url, payload in remote_received:
        assert url == "http://victoriatraces.oikos.internal:4318/v1/traces"
        otlp_span = payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        attr_map = {item["key"]: item["value"] for item in otlp_span["attributes"]}
        custody = attr_map["aristoteles.custody.class"]["stringValue"]
        exported_custodies.append(custody)
        assert custody not in RESTRICTED_CUSTODY_CLASSES

    assert exported_custodies == ["public_reference", "topical_corpus"]

    # Fail-closed check: span with missing custody class is also blocked from remote export
    unset_span = SpanRecord(
        name="tools/call noesis/list_areas",
        trace_id=root.trace_id,
        span_id=root.child().span_id,
        parent_span_id=root.span_id,
        kind="SERVER",
        start_time_ns=1,
        end_time_ns=2,
        status="OK",
        attributes={"mcp.method": "tools/call", "mcp.tool.name": "noesis/list_areas", "mcp.tool.outcome": "ok"},
    )
    assert is_remote_export_allowed(unset_span) is False
    otlp_exporter.emit(unset_span)
    assert otlp_exporter.dropped_restricted_count == 5
    assert len(remote_received) == 2
    assert set(VALID_OUTCOMES) == {"ok", "tool_error", "abstain", "protocol_error"}
    _assert_weaver_live_check(local_recorder.spans)


def test_http_header_traceparent_fallback_and_airgap_403_protocol_error(service) -> None:
    """Verify HTTP traceparent header fallback and 403 cross-KB auth errors map to protocol_error + OBS-INV-02."""
    service.kb_registry.kb_create({"kb_id": "airgap_only", "title": "Airgap", "custody_class": "engagement_airgap"})
    with service.kb_registry.open_store("airgap_only") as store:
        store.add_entity(EntityInput("ent_secret", "organization", "Airgap Secret Org", "380"))

    remote_sent: list[bytes] = []
    recorder = InMemorySpanRecorder()
    otlp = OtlpHttpSpanExporter(
        "http://victoriatraces.oikos.internal:4318",
        transport=lambda _u, body, _h: (remote_sent.append(body), 200)[1],
    )
    composite = CompositeSpanExporter((recorder, otlp))
    tokens = auth.Tokens({"reader-0123456789abcdef": ("agent_x", [auth.READ])})
    server = build(service, provider=tokens, background=False, span_exporter=composite)
    app = server.http_app(transport="http")

    http_root = TraceContext.new_root(tracestate="techne=http_fallback")

    async def exercise_over_http() -> None:
        from fastmcp.client.transports import StreamableHttpTransport

        async with app.router.lifespan_context(app):
            transport = StreamableHttpTransport(
                url="http://testserver/mcp",
                headers={
                    "Authorization": "Bearer reader-0123456789abcdef",
                    **http_root.to_headers(),
                },
                httpx_client_factory=lambda **kw: httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    **{k: v for k, v in kw.items() if k != "transport"},
                ),
            )
            async with Client(transport) as client:
                # 1. Public list_areas with NO _meta.traceparent -> must fall back to HTTP traceparent header!
                areas = (await client.call_tool("list_areas", {})).data
                assert areas["count"] == 2

                # 2. Cross-KB 403 rejection on engagement_airgap KB -> protocol_error + OBS-INV-02 remote drop!
                with pytest.raises(ToolError, match="403 forbidden"):
                    await client.call_tool("kg_resolve_entity", {"query": "Secret", "kb_id": "airgap_only"})

    asyncio.run(exercise_over_http())

    traced = recorder.by_trace_id(http_root.trace_id)
    assert len(traced) == 2

    list_span = traced[0]
    assert list_span.name == "tools/call noesis/list_areas"
    assert list_span.parent_span_id == http_root.span_id
    assert list_span.tracestate == "techne=http_fallback"
    assert list_span.outcome == "ok"
    assert list_span.custody_class == "public_reference"

    auth_err_span = traced[1]
    assert auth_err_span.name == "tools/call noesis/kg_resolve_entity"
    assert auth_err_span.parent_span_id == http_root.span_id
    assert auth_err_span.outcome == "protocol_error"
    assert auth_err_span.status == "ERROR"
    assert auth_err_span.status_message == "HTTP_403"
    assert auth_err_span.custody_class == "engagement_airgap"
    assert "Secret" not in json.dumps(auth_err_span.to_dict())
    _assert_weaver_live_check(traced)

    # Only the public_reference span went to remote OTLP; the engagement_airgap 403 span was dropped!
    assert otlp.exported_count == 1
    assert otlp.dropped_restricted_count == 1
    assert len(remote_sent) == 1


def test_weaver_registry_parity_with_canonical_schema() -> None:
    """Verify CANONICAL_ATTRIBUTE_SCHEMA and FORBIDDEN_CONTENT_KEYS mirror registry/aristoteles_otel.yaml 1:1."""
    assert WEAVER_REGISTRY_PATH.is_file()
    allowed, forbidden = _load_weaver_registry()
    expected_types = {key: spec[0] for key, spec in allowed.items()}
    assert dict(CANONICAL_ATTRIBUTE_SCHEMA) == expected_types
    assert forbidden.issubset(FORBIDDEN_CONTENT_KEYS)
    assert forbidden.isdisjoint(CANONICAL_ATTRIBUTE_SCHEMA.keys())

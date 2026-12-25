"""Tests & Sabotage Gates for ADR-0017 Chora CSR Graph Kernel & Quantitative Claim Auditing (NOESIS-3510 / #3037)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from typing import Any

import duckdb
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastmcp import Client
from support import world

from noesis.errors import NoesisError
from noesis.kg import (
    CHORA_CSR_ANALYSIS_SCHEMA,
    CHORA_CSR_SCHEMA,
    CHORA_MODEL_SCHEMA,
    CHORA_RECEIPT_SCHEMA,
    CHORA_WITNESS_SCHEMA,
    CHORAVP1_MAGIC,
    QUANTITATIVE_AUDIT_RECEIPT_SCHEMA,
    AssertionInput,
    EntityInput,
    EvidenceSpanInput,
    analyze_bitemporal_kg_via_chora,
    audit_quantitative_claim,
    decode_choravp1,
    export_bitemporal_csr,
    lower_quantitative_claim_to_chora,
    verify_quantitative_audit_receipt,
)
from noesis.mcp.server import build
from noesis.mcp.tracing import (
    InMemorySpanRecorder,
    OtlpHttpSpanExporter,
    validate_span_conformance,
)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _seed_bitemporal_supply_kb(service, kb_id: str = "supply_airgap", custody_class: str = "engagement_airgap") -> str:
    secret_doc = "CONFIDENTIAL SUPPLY MEMO: Secret raw document content that must NEVER reach Chora :8200."
    doc_sha = _sha256(secret_doc)
    rec = service.kb_registry.kb_create(
        {
            "kb_id": kb_id,
            "title": "Bitemporal Supply Chain Graph",
            "custody_class": custody_class,
        }
    )
    (rec.capture_root / f"{doc_sha}.txt").write_text(secret_doc, encoding="utf-8")

    with service.kb_registry.open_store(kb_id) as store:
        for ent in (
            EntityInput("ent_a", "organization", "Alpha Foundry", "380", summary_cited=secret_doc),
            EntityInput("ent_b", "organization", "Beta Bridge Hub", "380", summary_cited=secret_doc),
            EntityInput("ent_c", "organization", "Gamma Assembly", "380", summary_cited=secret_doc),
            EntityInput("ent_d", "organization", "Delta Island 1", "380"),
            EntityInput("ent_e", "organization", "Epsilon Island 2", "380"),
        ):
            store.add_entity(ent)

        span = EvidenceSpanInput(
            span_id="sp_secret",
            artifact_sha256=doc_sha,
            locator_kind="utf8_char_range",
            start_offset=0,
            end_offset=len(secret_doc),
            quote_sha256=doc_sha,
        )

        # Edge 1: active at valid_at=2025-06-01, known_at=2025-06-15 (valid_to IS NULL)
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_a_b_active",
                subject_id="ent_a",
                predicate="depends_on",
                object_entity_id="ent_b",
                origin_cluster_id="orig_1",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-02-01T00:00:00Z",
            ),
            evidence_spans=[span],
        )
        # Edge 2: active at valid_at=2025-06-01 (valid_from == valid_at boundary, valid_to > valid_at)
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_b_c_active",
                subject_id="ent_b",
                predicate="depends_on",
                object_entity_id="ent_c",
                origin_cluster_id="orig_1",
                valid_from="2025-06-01T00:00:00Z",
                valid_to="2025-12-31T00:00:00Z",
                recorded_at="2025-06-15T00:00:00Z",
            )
        )
        # Edge 3: disconnected island component (predicate=controls, active)
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_d_e_island",
                subject_id="ent_d",
                predicate="controls",
                object_entity_id="ent_e",
                origin_cluster_id="orig_2",
                valid_from="2025-01-01T00:00:00Z",
                valid_to="2026-01-01T00:00:00Z",
                recorded_at="2025-03-01T00:00:00Z",
            )
        )
        # Edge 4: EXCLUDED at valid_at=2025-06-01 because valid_to == valid_at (strictly valid_to > valid_at!)
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_expired_boundary",
                subject_id="ent_c",
                predicate="depends_on",
                object_entity_id="ent_a",
                origin_cluster_id="orig_1",
                valid_from="2024-01-01T00:00:00Z",
                valid_to="2025-06-01T00:00:00Z",
                recorded_at="2025-01-01T00:00:00Z",
            )
        )
        # Edge 5: EXCLUDED at valid_at=2025-06-01 because valid_from > valid_at (future validity)
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_future_valid",
                subject_id="ent_c",
                predicate="depends_on",
                object_entity_id="ent_d",
                origin_cluster_id="orig_1",
                valid_from="2025-06-02T00:00:00Z",
                valid_to=None,
                recorded_at="2025-01-01T00:00:00Z",
            )
        )
        # Edge 6: EXCLUDED at known_at=2025-06-15 because recorded_at > known_at (retroactively recorded later)
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_late_recorded",
                subject_id="ent_c",
                predicate="depends_on",
                object_entity_id="ent_e",
                origin_cluster_id="orig_1",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-07-01T00:00:00Z",
            )
        )
        # Edge 7: Superseded on 2025-06-20 -> visible at known_at=2025-06-15, hidden at known_at=2025-06-25
        prior_id = store.add_assertion(
            AssertionInput(
                assertion_id="asrt_superseded_edge",
                subject_id="ent_a",
                predicate="owns_equity",
                object_entity_id="ent_c",
                origin_cluster_id="orig_3",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-02-01T00:00:00Z",
            )
        )
        store.supersede_assertion(
            prior_id,
            AssertionInput(
                assertion_id="asrt_replacement_edge",
                subject_id="ent_a",
                predicate="owns_equity",
                object_entity_id="ent_d",
                origin_cluster_id="orig_3",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-06-20T00:00:00Z",
            ),
            superseded_at="2025-06-20T00:00:00Z",
        )
    return secret_doc


def test_bitemporal_csr_export_point_in_time_filtering_and_zero_content(tmp_path) -> None:
    svc = world(tmp_path)
    try:
        secret_doc = _seed_bitemporal_supply_kb(svc)

        with svc.kb_registry.open_store("supply_airgap", read_only=True) as store:
            csr = export_bitemporal_csr(
                store,
                valid_at="2025-06-01T00:00:00Z",
                known_at="2025-06-15T00:00:00Z",
                custody_class="engagement_airgap",
            )

        assert csr["schema"] == CHORA_CSR_SCHEMA
        assert csr["read_only"] is True
        assert csr["custody_class"] == "engagement_airgap"
        assert csr["bitemporal_slice"] == {
            "valid_at": "2025-06-01T00:00:00.000000Z",
            "known_at": "2025-06-15T00:00:00.000000Z",
        }
        # Active edges at (2025-06-01, 2025-06-15): a->b, b->c, d->e, a->c (superseded later on 2025-06-20)
        assert csr["edge_count"] == 4
        assert csr["node_ids"] == ["ent_a", "ent_b", "ent_c", "ent_d", "ent_e"]
        assert len(csr["row_ptr"]) == len(csr["node_ids"]) + 1
        assert csr["row_ptr"][0] == 0
        assert csr["row_ptr"][-1] == csr["edge_count"]
        assert len(csr["col_idx"]) == csr["edge_count"]
        assert len(csr["weights"]) == csr["edge_count"]
        assert len(csr["csr_sha256"]) == 64

        # Zero raw document content or DuckDB handles anywhere in exported CSR JSON
        serialized = json.dumps(csr, sort_keys=True)
        assert "CONFIDENTIAL SUPPLY MEMO" not in serialized
        assert secret_doc not in serialized
        assert ".duckdb" not in serialized

        # Predicate filter: only depends_on -> strictly a->b and b->c
        with svc.kb_registry.open_store("supply_airgap", read_only=True) as store:
            dep_csr = export_bitemporal_csr(
                store,
                valid_at="2025-06-01T00:00:00Z",
                known_at="2025-06-15T00:00:00Z",
                custody_class="engagement_airgap",
                edge_types=["depends_on"],
            )
        assert dep_csr["edge_count"] == 2
        assert dep_csr["node_ids"] == ["ent_a", "ent_b", "ent_c"]

        # Point-in-time later known_at (2025-06-25): prior a->c superseded, replacement a->d visible!
        with svc.kb_registry.open_store("supply_airgap", read_only=True) as store:
            later_csr = export_bitemporal_csr(
                store,
                valid_at="2025-06-01T00:00:00Z",
                known_at="2025-06-25T00:00:00Z",
                custody_class="engagement_airgap",
                edge_types=["owns_equity"],
            )
        assert later_csr["edge_count"] == 1
        assert later_csr["node_ids"] == ["ent_a", "ent_d"]

        # Custody downgrade MUST fail closed
        with (
            svc.kb_registry.open_store("supply_airgap", read_only=True) as store,
            pytest.raises(NoesisError, match="custody_downgrade"),
        ):
            export_bitemporal_csr(
                store,
                valid_at="2025-06-01T00:00:00Z",
                known_at="2025-06-15T00:00:00Z",
                custody_class="public_reference",
            )
    finally:
        svc.close()


def test_bitemporal_csr_export_raw_duckdb_conn_custom_confidence_weight() -> None:
    conn = duckdb.connect(":memory:")
    try:
        conn.execute(
            """
            CREATE TABLE kg_assertions (
                assertion_id VARCHAR,
                subject_id VARCHAR,
                predicate VARCHAR,
                object_entity_id VARCHAR,
                confidence DOUBLE,
                valid_from TIMESTAMPTZ,
                valid_to TIMESTAMPTZ,
                recorded_at TIMESTAMPTZ
            )
            """
        )
        conn.execute(
            """
            INSERT INTO kg_assertions VALUES
                ('e1', 'n1', 'supplies', 'n2', 0.92, '2025-01-01T00:00:00Z', '2025-06-02T00:00:00Z', '2025-01-10T00:00:00Z'),
                ('e2', 'n2', 'supplies', 'n3', 0.75, '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z'),
                ('e3', 'n3', 'supplies', 'n1', 0.88, '2025-01-01T00:00:00Z', '2025-06-01T00:00:00Z', '2025-01-10T00:00:00Z'),
                ('e4', 'n1', 'supplies', 'n3', 0.50, '2025-01-01T00:00:00Z', NULL, '2025-07-01T00:00:00Z')
            """
        )
        csr = export_bitemporal_csr(
            conn,
            valid_at="2025-06-01T00:00:00Z",
            known_at="2025-06-01T00:00:00Z",
            custody_class="topical_corpus",
            weight_attr="confidence",
        )
        assert csr["edge_count"] == 2
        assert csr["node_ids"] == ["n1", "n2", "n3"]
        assert csr["weights"] == [0.92, 0.75]
    finally:
        conn.close()


def test_chora_csr_http_transport_traceparent_custody_and_zero_duckdb_isolation(tmp_path) -> None:
    svc = world(tmp_path)
    try:
        _seed_bitemporal_supply_kb(svc)
        csr = svc.export_bitemporal_csr(
            "supply_airgap",
            valid_at="2025-06-01T00:00:00Z",
            known_at="2025-06-15T00:00:00Z",
            edge_types=["depends_on"],
        )

        # Sabotage 1: injecting a DuckDB handle into csr_payload fails closed
        mem_conn = duckdb.connect(":memory:")
        try:
            poisoned = dict(csr) | {"duckdb_conn": mem_conn}
            with pytest.raises(NoesisError, match="isolation_violation"):
                analyze_bitemporal_kg_via_chora(poisoned)
        finally:
            mem_conn.close()

        # Sabotage 2: injecting raw document text fails closed
        with pytest.raises(NoesisError, match="isolation_violation"):
            analyze_bitemporal_kg_via_chora(dict(csr) | {"raw_document": "secret"})

        # Sabotage 3: tampering CSR weights invalidates csr_sha256
        tampered = dict(csr) | {"weights": [99.0, 99.0]}
        with pytest.raises(NoesisError, match="invalid_csr_digest"):
            analyze_bitemporal_kg_via_chora(tampered)

        # Live HTTP :8200 /v2/csr/analyze via injectable client with W3C traceparent & engagement_airgap custody
        parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
        parent_span_id = "00f067aa0ba902b7"
        incoming_tp = f"00-{parent_trace_id}-{parent_span_id}-01"

        captured: dict[str, Any] = {}

        def fake_http_client(
            url: str,
            payload: dict[str, Any] | Any,
            headers: dict[str, str] | Any,
        ) -> dict[str, Any]:
            captured["url"] = url
            captured["payload"] = dict(payload)
            captured["headers"] = dict(headers)
            return {
                "results": {
                    "pagerank": {"ent_a": 0.2, "ent_b": 0.35, "ent_c": 0.45},
                    "centrality": {"ent_a": 0.0, "ent_b": 0.5, "ent_c": 0.0},
                    "wcc": {"component_count": 1, "components": [{"component_id": "wcc_001", "size": 3}]},
                }
            }

        recorder = InMemorySpanRecorder()
        otlp_sent: list[bytes] = []
        otlp_gate = OtlpHttpSpanExporter(
            "http://127.0.0.1:4318",
            transport=lambda _u, body, _h: (otlp_sent.append(body), 200)[1],
        )

        class _FanOut:
            def emit(self, span: Any) -> None:
                recorder.emit(span)
                otlp_gate.emit(span)

        analysis = analyze_bitemporal_kg_via_chora(
            csr,
            operators=("pagerank", "centrality", "wcc"),
            chora_endpoint="http://127.0.0.1:8200",
            traceparent=incoming_tp,
            http_client=fake_http_client,
            span_exporter=_FanOut(),
        )

        assert analysis["schema"] == CHORA_CSR_ANALYSIS_SCHEMA
        assert analysis["backend"] == "chora_http"
        assert analysis["endpoint"] == "http://127.0.0.1:8200/v2/csr/analyze"
        assert captured["url"] == "http://127.0.0.1:8200/v2/csr/analyze"
        assert captured["payload"]["csr"]["schema"] == CHORA_CSR_SCHEMA
        assert captured["payload"]["custody_class"] == "engagement_airgap"
        assert captured["headers"]["X-Aristoteles-Custody-Class"] == "engagement_airgap"
        assert captured["headers"]["traceparent"].startswith(f"00-{parent_trace_id}-")
        assert captured["payload"]["_meta"]["traceparent"] == captured["headers"]["traceparent"]
        assert captured["payload"]["_meta"]["aristoteles.custody.class"] == "engagement_airgap"
        assert "CONFIDENTIAL SUPPLY MEMO" not in json.dumps(captured["payload"])

        # ADR-0014 span metadata conformance & OBS-INV-02 remote export drop for engagement_airgap
        assert len(recorder.spans) == 1
        span = recorder.spans[0]
        assert validate_span_conformance(span) == []
        assert span.trace_id == parent_trace_id
        assert span.parent_span_id == parent_span_id
        assert span.custody_class == "engagement_airgap"
        assert otlp_sent == []
        assert otlp_gate.dropped_restricted_count == 1
    finally:
        svc.close()


def test_chora_csr_local_fallback_pagerank_bottleneck_wcc_and_choravp1(tmp_path) -> None:
    svc = world(tmp_path)
    try:
        _seed_bitemporal_supply_kb(svc)
        csr = svc.export_bitemporal_csr(
            "supply_airgap",
            valid_at="2025-06-01T00:00:00Z",
            known_at="2025-06-15T00:00:00Z",
            edge_types=["depends_on", "controls"],
        )
        # Edges: ent_a -> ent_b -> ent_c (component 1), ent_d -> ent_e (component 2)
        res1 = analyze_bitemporal_kg_via_chora(csr, operators=("pagerank", "centrality", "wcc"))
        res2 = analyze_bitemporal_kg_via_chora(csr, operators=("pagerank", "centrality", "wcc"))

        assert res1["backend"] == "local_csr"
        assert res1["pagerank"] == res2["pagerank"]
        assert res1["centrality"] == res2["centrality"]
        assert res1["wcc"] == res2["wcc"]
        assert res1["choravp1"]["frame_sha256"] == res2["choravp1"]["frame_sha256"]

        # Sink node ent_c accumulates highest PageRank in chain a -> b -> c
        assert res1["pagerank"]["ent_c"] > res1["pagerank"]["ent_b"] > res1["pagerank"]["ent_a"]
        # Bottleneck bridge ent_b has strictly highest betweenness centrality
        assert res1["centrality"]["ent_b"] > 0.0
        assert res1["top_bottlenecks"][0]["node_id"] == "ent_b"
        # WCC finds 2 disconnected components: {ent_a, ent_b, ent_c} and {ent_d, ent_e}
        assert res1["wcc"]["component_count"] == 2
        assert [c["node_ids"] for c in res1["wcc"]["components"]] == [
            ["ent_a", "ent_b", "ent_c"],
            ["ent_d", "ent_e"],
        ]

        # CHORAVP1 frame descriptor is valid and decodable by decode_choravp1
        vp = res1["choravp1"]
        assert vp["magic"] == CHORAVP1_MAGIC.decode("ascii")
        assert vp["record_stride_bytes"] == 64
        decoded = decode_choravp1(base64.b64decode(vp["frame_b64"]))
        assert decoded["schema"] == "chora.viewport-v1"
        assert len(decoded["nodes"]) == 5
        assert len(decoded["edges"]) == 3
    finally:
        svc.close()


def test_quantitative_claim_sabotage_gate_missing_discount_rate_abstains_before_traj0() -> None:
    cf_digest = _sha256("Annual free cash flow is $120M over 5 years.")
    years_digest = _sha256("Projection horizon is 5 years.")

    # Case A: explicit unbound discount_rate
    claim_explicit_unbound: dict[str, Any] = {
        "model_id": "dcf_missing_discount_rate",
        "claim": "Projected 5-year discounted terminal value exceeds $500M",
        "parameters": {
            "cashflow_m": {
                "value": 600.0,
                "source_kind": "noesis_cited",
                "source_ref": "filing://10k-2025#L112",
                "source_digest": cf_digest,
            },
            "years": {
                "value": 5.0,
                "source_kind": "noesis_cited",
                "source_ref": "filing://10k-2025#L115",
                "source_digest": years_digest,
            },
            "discount_rate": {
                "type": "f64",
                "status": "unbound",
                "source_kind": "unbound",
            },
        },
        "formulas": {
            "pv_m": "cashflow_m / ((1.0 + discount_rate) ** years)",
        },
        "claimed_bound": {"metric": "pv_m", "op": ">=", "value": 500.0},
    }

    runner_called = False

    def spy_runner(_model: Any) -> dict[str, Any]:
        nonlocal runner_called
        runner_called = True
        return {"status": "verified_envelope", "trajectories_executed": 100}

    lowered = lower_quantitative_claim_to_chora(claim_explicit_unbound)
    assert lowered["schema"] == CHORA_MODEL_SCHEMA
    assert lowered["parameters"]["discount_rate"]["status"] == "unbound"
    assert lowered["parameters"]["discount_rate"]["source_kind"] == "unbound"

    receipt = audit_quantitative_claim(claim_explicit_unbound, chora_runner=spy_runner)
    assert runner_called is False
    assert receipt["schema"] == QUANTITATIVE_AUDIT_RECEIPT_SCHEMA
    assert receipt["verdict"] == "ABSTAIN"
    assert receipt["reason"] == "needs_parameters"
    assert receipt["chora_status"] == "needs_parameters"
    assert receipt["chora_receipt"]["schema"] == CHORA_RECEIPT_SCHEMA
    assert receipt["chora_receipt"]["status"] == "needs_parameters"
    assert receipt["trajectories_executed"] == 0
    assert receipt["missing_parameters"] == ["discount_rate"]
    assert verify_quantitative_audit_receipt(receipt) is True

    # Case B: implicit omission (formula references discount_rate not listed in parameters at all)
    claim_implicit_omission = dict(claim_explicit_unbound)
    claim_implicit_omission["parameters"] = {
        k: v for k, v in claim_explicit_unbound["parameters"].items() if k != "discount_rate"
    }
    receipt_implicit = audit_quantitative_claim(claim_implicit_omission, chora_runner=spy_runner)
    assert runner_called is False
    assert receipt_implicit["verdict"] == "ABSTAIN"
    assert receipt_implicit["chora_status"] == "needs_parameters"
    assert receipt_implicit["trajectories_executed"] == 0
    assert receipt_implicit["missing_parameters"] == ["discount_rate"]


def test_quantitative_claim_caller_assumed_and_bad_span_digest_rejected_fail_closed() -> None:
    cf_digest = _sha256("Cashflow = 600M")
    claim_with_assumed: dict[str, Any] = {
        "model_id": "assumed_discount_sabotage",
        "claim": "PV >= 500M using guessed discount rate",
        "parameters": {
            "cashflow_m": {
                "value": 600.0,
                "source_kind": "noesis_cited",
                "source_ref": "span://sp_cf",
                "source_digest": cf_digest,
            },
            "discount_rate": {
                "value": 0.02,
                "source_kind": "caller_assumed",
            },
        },
        "formulas": {"pv_m": "cashflow_m / (1.0 + discount_rate)"},
        "claimed_bound": {"metric": "pv_m", "op": ">=", "value": 500.0},
    }
    receipt = audit_quantitative_claim(claim_with_assumed, allow_caller_assumed=False)
    assert receipt["verdict"] == "ABSTAIN"
    assert receipt["chora_status"] == "provenance_rejected"
    assert receipt["trajectories_executed"] == 0
    assert any("caller_assumed" in err for err in receipt["provenance_errors"])

    # Mismatched INV-01 kb_spans quote_sha256 fails closed
    wrong_digest = _sha256("Tampered quote text")
    claim_bad_span: dict[str, Any] = {
        "model_id": "tampered_span_digest",
        "claim": "PV >= 500M",
        "parameters": {
            "cashflow_m": {
                "value": 600.0,
                "source_kind": "noesis_cited",
                "span_id": "sp_cf",
                "source_digest": wrong_digest,
            },
        },
        "formulas": {"pv_m": "cashflow_m"},
        "claimed_bound": {"metric": "pv_m", "op": ">=", "value": 500.0},
    }
    bad_receipt = audit_quantitative_claim(
        claim_bad_span,
        kb_spans=[{"span_id": "sp_cf", "quote_sha256": cf_digest}],
    )
    assert bad_receipt["verdict"] == "ABSTAIN"
    assert bad_receipt["chora_status"] == "provenance_rejected"
    assert bad_receipt["trajectories_executed"] == 0


def test_quantitative_claim_refuted_and_verified_signed_receipts() -> None:
    signing_key = ed25519.Ed25519PrivateKey.generate()
    pub_pem = (
        signing_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )

    cf_quote = "Terminal cashflow is $600M."
    rate_quote = "WACC discount rate is 10%."
    years_quote = "Horizon is 5 years."
    spans = [
        {"span_id": "sp_cf", "quote_sha256": _sha256(cf_quote)},
        {"span_id": "sp_rate", "quote_sha256": _sha256(rate_quote)},
        {"span_id": "sp_years", "quote_sha256": _sha256(years_quote)},
    ]

    # 600 / (1.10^5) = 372.5528M -> contradicts claimed >= 500M -> REFUTED!
    refuted_spec: dict[str, Any] = {
        "model_id": "paper_npv_overstatement",
        "claim": "5-year discounted value is at least $500M at 10% WACC",
        "parameters": {
            "cashflow_m": {"value": 600.0, "source_kind": "noesis_cited", "span_id": "sp_cf"},
            "discount_rate": {"value": 0.10, "source_kind": "noesis_cited", "span_id": "sp_rate"},
            "years": {"value": 5.0, "source_kind": "noesis_cited", "span_id": "sp_years"},
        },
        "formulas": {
            "pv_m": "cashflow_m / ((1.0 + discount_rate) ** years)",
        },
        "claimed_bound": {"metric": "pv_m", "op": ">=", "value": 500.0},
    }

    refuted = audit_quantitative_claim(refuted_spec, kb_spans=spans, signing_key=signing_key)
    assert refuted["verdict"] == "REFUTED"
    assert refuted["chora_status"] == "invariant_violated"
    assert refuted["trajectories_executed"] == 1
    assert len(refuted["model_sha256"]) == 64
    assert len(refuted["input_provenance_merkle_root"]) == 64
    assert refuted["witness"] is not None
    assert refuted["witness"]["schema"] == CHORA_WITNESS_SCHEMA
    assert refuted["witness"]["margin"] < 0.0
    assert abs(refuted["witness"]["state_at_violation"]["pv_m"] - (600.0 / (1.1**5))) < 1e-6
    assert refuted["witness_sha256"] is not None
    assert refuted["chora_receipt"]["model_sha256"] == refuted["model_sha256"]
    assert refuted["chora_receipt"]["input_provenance_merkle_root"] == refuted["input_provenance_merkle_root"]
    assert verify_quantitative_audit_receipt(refuted, trusted_public_key_pem=pub_pem) is True

    # Tampering receipt invalidates Ed25519 signature verification
    tampered_receipt = dict(refuted) | {"verdict": "VERIFIED"}
    assert verify_quantitative_audit_receipt(tampered_receipt, trusted_public_key_pem=pub_pem) is False

    # Same cited parameters, realistic claim <= 400M -> VERIFIED!
    verified_spec = dict(refuted_spec) | {
        "model_id": "paper_npv_accurate",
        "claim": "5-year discounted value lies between $350M and $400M at 10% WACC",
        "claimed_bound": {"metric": "pv_m", "min": 350.0, "max": 400.0},
    }
    verified = audit_quantitative_claim(verified_spec, kb_spans=spans, signing_key=signing_key)
    assert verified["verdict"] == "VERIFIED"
    assert verified["chora_status"] == "verified_envelope"
    assert verified["witness"] is None
    assert verified["witness_sha256"] is None
    assert verified["trajectories_executed"] == 1
    assert verify_quantitative_audit_receipt(verified, trusted_public_key_pem=pub_pem) is True


def test_adr0017_mcp_tools_end_to_end_with_tracing(tmp_path) -> None:
    svc = world(tmp_path)
    try:
        _seed_bitemporal_supply_kb(svc)
        recorder = InMemorySpanRecorder()
        server = build(svc, background=False, span_exporter=recorder)

        parent_trace_id = "0af7651916cd43dd8448eb211c80319c"
        parent_span_id = "b7ad6b7169203331"
        traceparent = f"00-{parent_trace_id}-{parent_span_id}-01"

        async def run_client() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
            async with Client(server) as client:

                async def _unwrap(payload: dict[str, Any]) -> dict[str, Any]:
                    if payload.get("schema") == "noesis.artifact-v1":
                        assert "uri" in payload
                        raw = (await client.read_resource(payload["uri"]))[0].text
                        return dict(json.loads(raw))
                    return payload

                csr_raw = (
                    await client.call_tool(
                        "export_bitemporal_csr",
                        {
                            "kb_id": "supply_airgap",
                            "valid_at": "2025-06-01T00:00:00Z",
                            "known_at": "2025-06-15T00:00:00Z",
                            "edge_types": ["depends_on"],
                        },
                        meta={"traceparent": traceparent},
                    )
                ).data
                csr_res = await _unwrap(csr_raw)

                analysis_raw = (
                    await client.call_tool(
                        "analyze_bitemporal_kg_via_chora",
                        {"csr_payload": csr_res, "operators": ["pagerank", "centrality", "wcc"]},
                        meta={"traceparent": traceparent},
                    )
                ).data
                if analysis_raw.get("schema") == "noesis.artifact-v1":
                    assert analysis_raw["summary"]["custody_class"] == "engagement_airgap"
                    assert analysis_raw["summary"]["csr_sha256"] == csr_res["csr_sha256"]
                analysis_res = await _unwrap(analysis_raw)

                abstain_raw = (
                    await client.call_tool(
                        "audit_quantitative_claim",
                        {
                            "claim_spec": {
                                "claim": "Projected margin exceeds 25%",
                                "parameters": {
                                    "rev": {
                                        "value": 100.0,
                                        "source_kind": "noesis_cited",
                                        "source_ref": "filing://q4#L10",
                                        "source_digest": _sha256("Revenue = 100M"),
                                    },
                                    "discount_rate": {"status": "unbound", "source_kind": "unbound"},
                                },
                                "formulas": {"net": "rev / (1 + discount_rate)"},
                                "claimed_bound": {"metric": "net", "op": ">=", "value": 80.0},
                            }
                        },
                        meta={"traceparent": traceparent},
                    )
                ).data
                if abstain_raw.get("schema") == "noesis.artifact-v1":
                    assert abstain_raw["summary"]["verdict"] == "ABSTAIN"
                    assert abstain_raw["summary"]["chora_status"] == "needs_parameters"
                abstain_res = await _unwrap(abstain_raw)
                return csr_res, analysis_res, abstain_res

        csr_res, analysis_res, abstain_res = asyncio.run(run_client())
        assert csr_res["schema"] == CHORA_CSR_SCHEMA
        assert csr_res["custody_class"] == "engagement_airgap"
        assert analysis_res["custody_class"] == "engagement_airgap"
        assert analysis_res["trace_metadata"]["trace_id"] == parent_trace_id
        assert abstain_res["verdict"] == "ABSTAIN"
        assert abstain_res["chora_status"] == "needs_parameters"

        # Verify ADR-0014 spans: all conformant, all share parent_trace_id, airgap custody preserved, ABSTAIN outcome recorded
        for span in recorder.spans:
            assert validate_span_conformance(span) == []
            assert span.trace_id == parent_trace_id

        airgap_spans = [s for s in recorder.spans if "bitemporal" in s.name or "chora/v2_csr_analyze" in s.name]
        assert len(airgap_spans) >= 3
        assert all(s.custody_class == "engagement_airgap" for s in airgap_spans)

        audit_spans = [s for s in recorder.spans if "audit_quantitative_claim" in s.name]
        assert len(audit_spans) == 1
        assert audit_spans[0].outcome == "abstain"
    finally:
        svc.close()

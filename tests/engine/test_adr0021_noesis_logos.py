"""Tests & Sabotage Gates for ADR-0021 Logos Bitemporal KG Deduction, Fragility Cutsets & Normative Z3 (LOGOS-228, LOGOS-229 / #3039)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

import duckdb
import pytest
from fastmcp import Client
from support import world

from noesis.errors import NoesisError
from noesis.kg import (
    BITEMPORAL_CONFLICT_DL,
    LOGOS_CUTSET_RESULT_SCHEMA,
    LOGOS_DATALOG_TSV_SCHEMA,
    LOGOS_DEDUCTION_RESULT_SCHEMA,
    LOGOS_RECEIPT_SCHEMA,
    LOGOS_WITNESS_SCHEMA,
    OWNERSHIP_ROLLUP_DL,
    REGULATORY_CROSSWALK_SCHEMA,
    SPDX_COMPLIANCE_SCHEMA,
    AssertionInput,
    EntityInput,
    EvidenceSpanInput,
    check_regulatory_crosswalk,
    check_spdx_license_compliance,
    compute_epistemic_fragility_cutset,
    export_bitemporal_tsv_facts,
    run_bitemporal_kg_deduction,
)
from noesis.mcp.server import build
from noesis.mcp.spill import LIMIT
from noesis.mcp.tracing import InMemorySpanRecorder, validate_span_conformance


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _seed_cyclic_ownership_and_conflict_kb(
    service: Any,
    kb_id: str = "corp_airgap",
    custody_class: str = "engagement_airgap",
) -> str:
    secret_memo = "TOP SECRET ENGAGEMENT MEMO: Beneficial ownership schedule MUST NEVER cross into Logos :8300."
    doc_sha = _sha256(secret_memo)
    rec = service.kb_registry.kb_create(
        {
            "kb_id": kb_id,
            "title": "Corporate Ownership & Bitemporal Conflict KB",
            "custody_class": custody_class,
        }
    )
    (rec.capture_root / f"{doc_sha}.txt").write_text(secret_memo, encoding="utf-8")

    with service.kb_registry.open_store(kb_id) as store:
        for ent in (
            EntityInput("ent_parent", "organization", "Apex Sovereign Holdings", "380", summary_cited=secret_memo),
            EntityInput("ent_a", "organization", "Alpha Holding Ltd", "380", summary_cited=secret_memo),
            EntityInput("ent_b", "organization", "Beta Intermediate SA", "380", summary_cited=secret_memo),
            EntityInput("ent_c", "organization", "Gamma Cross-Holdings AG", "380", summary_cited=secret_memo),
            EntityInput("ent_d", "organization", "Delta Operating Corp", "380", summary_cited=secret_memo),
            EntityInput("ent_alice", "person_public", "Alice Mercer", "380"),
            EntityInput("ent_bob", "person_public", "Bob Vance", "380"),
        ):
            store.add_entity(ent)

        span = EvidenceSpanInput(
            span_id="sp_secret_memo",
            artifact_sha256=doc_sha,
            locator_kind="utf8_char_range",
            start_offset=0,
            end_offset=len(secret_memo),
            quote_sha256=doc_sha,
        )

        # Ownership graph with 3-node cross-holding cycle A -> B -> C -> A, plus Parent -> A and D subsidiary_of C
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_parent_a",
                subject_id="ent_parent",
                predicate="owns_equity",
                object_entity_id="ent_a",
                literal_num=0.80,
                unit_ucum="1",
                origin_cluster_id="orig_registry_1",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-02-01T00:00:00Z",
            ),
            evidence_spans=[span],
        )
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_a_b",
                subject_id="ent_a",
                predicate="owns_equity",
                object_entity_id="ent_b",
                literal_num=60.0,  # percentage form -> 0.60
                unit_ucum="%",
                origin_cluster_id="orig_registry_1",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-02-01T00:00:00Z",
            )
        )
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_b_c",
                subject_id="ent_b",
                predicate="owns_equity",
                object_entity_id="ent_c",
                literal_num=0.75,
                unit_ucum="1",
                origin_cluster_id="orig_registry_2",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-02-01T00:00:00Z",
            )
        )
        # Back-edge completing cycle C -> A
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_c_a_cycle",
                subject_id="ent_c",
                predicate="owns_equity",
                object_entity_id="ent_a",
                literal_num=0.20,
                unit_ucum="1",
                origin_cluster_id="orig_registry_2",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-02-01T00:00:00Z",
            )
        )
        # Reversed subsidiary edge: D subsidiary_of C  =>  C controls D
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_d_sub_c",
                subject_id="ent_d",
                predicate="subsidiary_of",
                object_entity_id="ent_c",
                origin_cluster_id="orig_filing_3",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-02-01T00:00:00Z",
            )
        )
        # Expired edge at valid_at=2025-06-01 (valid_to == valid_at must be excluded)
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_expired_control",
                subject_id="ent_d",
                predicate="controls",
                object_entity_id="ent_parent",
                origin_cluster_id="orig_old",
                valid_from="2024-01-01T00:00:00Z",
                valid_to="2025-06-01T00:00:00Z",
                recorded_at="2024-02-01T00:00:00Z",
            )
        )
        # Retroactively recorded edge AFTER known_at=2025-06-15 (must be excluded)
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_future_known",
                subject_id="ent_parent",
                predicate="controls",
                object_entity_id="ent_d",
                origin_cluster_id="orig_late",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-07-01T00:00:00Z",
            )
        )

        # Functional conflict at (2025-06-01, 2025-06-15): two overlapping headquartered_in values for ent_d
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_hq_zurich",
                subject_id="ent_d",
                predicate="headquartered_in",
                literal_text="Zurich",
                origin_cluster_id="orig_filing_a",
                valid_from="2025-01-01T00:00:00Z",
                valid_to="2025-09-01T00:00:00Z",
                recorded_at="2025-03-01T00:00:00Z",
            )
        )
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_hq_dublin",
                subject_id="ent_d",
                predicate="headquartered_in",
                literal_text="Dublin",
                origin_cluster_id="orig_filing_b",
                valid_from="2025-04-01T00:00:00Z",
                valid_to="2025-12-31T00:00:00Z",
                recorded_at="2025-05-01T00:00:00Z",
            )
        )
        # Adjacent non-overlapping functional assertions on ent_a (CEO change: Alice [2024..2025-05-01), Bob [2025-05-01..))
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_ceo_alice_prior",
                subject_id="ent_a",
                predicate="ceo_of",
                object_entity_id="ent_alice",
                origin_cluster_id="orig_board_1",
                valid_from="2024-01-01T00:00:00Z",
                valid_to="2025-05-01T00:00:00Z",
                recorded_at="2024-01-10T00:00:00Z",
            )
        )
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_ceo_bob_current",
                subject_id="ent_a",
                predicate="ceo_of",
                object_entity_id="ent_bob",
                origin_cluster_id="orig_board_2",
                valid_from="2025-05-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-05-02T00:00:00Z",
            )
        )
        # Stance contradiction: SUPPORTS vs REFUTES on ent_b legal_status="ACTIVE"
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_status_supports",
                subject_id="ent_b",
                predicate="legal_status",
                literal_text="ACTIVE",
                stance="SUPPORTS",
                origin_cluster_id="orig_reg_1",
                valid_from="2025-01-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-02-01T00:00:00Z",
            )
        )
        store.add_assertion(
            AssertionInput(
                assertion_id="asrt_status_refutes",
                subject_id="ent_b",
                predicate="legal_status",
                literal_text="ACTIVE",
                stance="REFUTES",
                origin_cluster_id="orig_reg_2",
                valid_from="2025-03-01T00:00:00Z",
                valid_to=None,
                recorded_at="2025-04-01T00:00:00Z",
            )
        )
    return secret_memo


def test_cyclic_ownership_rollup_and_bitemporal_conflict_detection(tmp_path) -> None:
    svc = world(tmp_path)
    try:
        secret_memo = _seed_cyclic_ownership_and_conflict_kb(svc)

        # 1. Read-only TSV export contains zero raw document text or DuckDB handles
        with svc.kb_registry.open_store("corp_airgap", read_only=True) as store:
            tsv_export = export_bitemporal_tsv_facts(
                store,
                valid_at="2025-06-01T00:00:00Z",
                known_at="2025-06-15T00:00:00Z",
            )
        assert tsv_export["schema"] == LOGOS_DATALOG_TSV_SCHEMA
        assert tsv_export["read_only"] is True
        assert tsv_export["custody_class"] == "engagement_airgap"
        serialized_tsv = json.dumps(tsv_export, sort_keys=True)
        assert "TOP SECRET ENGAGEMENT MEMO" not in serialized_tsv
        assert secret_memo not in serialized_tsv
        assert ".duckdb" not in serialized_tsv
        assert "asrt_expired_control" not in serialized_tsv
        assert "asrt_future_known" not in serialized_tsv

        # Custody downgrade MUST fail closed
        with (
            svc.kb_registry.open_store("corp_airgap", read_only=True) as store,
            pytest.raises(NoesisError, match="custody_downgrade"),
        ):
            export_bitemporal_tsv_facts(
                store,
                valid_at="2025-06-01T00:00:00Z",
                known_at="2025-06-15T00:00:00Z",
                custody_class="public_reference",
            )

        # 2. Run both Souffle templates (ownership_rollup.dl + bitemporal_conflict.dl)
        assert ".decl reachable_control" in OWNERSHIP_ROLLUP_DL
        assert ".decl bitemporal_conflict" in BITEMPORAL_CONFLICT_DL
        with svc.kb_registry.open_store("corp_airgap", read_only=True) as store:
            res = run_bitemporal_kg_deduction(
                store,
                valid_at="2025-06-01T00:00:00Z",
                known_at="2025-06-15T00:00:00Z",
            )

        assert res["schema"] == LOGOS_DEDUCTION_RESULT_SCHEMA
        assert res["backend"] == "local_souffle_fallback"
        assert res["custody_class"] == "engagement_airgap"
        assert res["receipt"]["schema"] == LOGOS_RECEIPT_SCHEMA
        assert res["receipt"]["verdict"] == "REFUTED"
        assert res["verdict"] == "REFUTED"

        # Cycle A -> B -> C -> A detected cleanly without infinite loop
        assert len(res["ownership_cycles"]) == 1
        cycle = res["ownership_cycles"][0]
        assert cycle["entities"] == ["ent_a", "ent_b", "ent_c"]
        assert cycle["assertion_ids"] == ["asrt_a_b", "asrt_b_c", "asrt_c_a_cycle"]

        # Transitive rollup: ent_parent -> ent_d = 0.80 * 0.60 * 0.75 * 1.0 = 0.36 >= 0.25 (beneficial_control)
        rollup_by_pair = {(r["controller_id"], r["controlled_id"]): r for r in res["ownership_rollup"]}
        parent_to_d = rollup_by_pair[("ent_parent", "ent_d")]
        assert parent_to_d["inferred"] is True
        assert parent_to_d["direct"] is False
        assert parent_to_d["min_hops"] == 4
        assert abs(parent_to_d["effective_ownership_share"] - 0.36) < 1e-6
        assert parent_to_d["beneficial_control"] is True
        assert parent_to_d["assertion_ids"] == [
            "asrt_a_b",
            "asrt_b_c",
            "asrt_d_sub_c",
            "asrt_parent_a",
        ]

        # Reversed subsidiary_of edge: ent_c -> ent_d is direct
        c_to_d = rollup_by_pair[("ent_c", "ent_d")]
        assert c_to_d["direct"] is True
        assert c_to_d["assertion_ids"] == ["asrt_d_sub_c"]

        # Bitemporal conflicts: Zurich vs Dublin (functional_value_conflict) + ACTIVE SUPPORTS/REFUTES (stance_contradiction)
        # Adjacent CEO transition (Alice [2024..2025-05-01), Bob [2025-05-01..)) produces ZERO conflict!
        assert res["conflict_count"] == 2
        by_kind = {c["conflict_kind"]: c for c in res["bitemporal_conflicts"]}
        assert set(by_kind) == {"functional_value_conflict", "stance_contradiction"}

        hq_cfl = by_kind["functional_value_conflict"]
        assert hq_cfl["subject_id"] == "ent_d"
        assert hq_cfl["predicate"] == "headquartered_in"
        assert hq_cfl["assertion_ids"] == ["asrt_hq_dublin", "asrt_hq_zurich"]
        assert hq_cfl["overlap_start"] == "2025-04-01T00:00:00.000000Z"
        assert hq_cfl["overlap_end"] == "2025-09-01T00:00:00.000000Z"

        stance_cfl = by_kind["stance_contradiction"]
        assert stance_cfl["subject_id"] == "ent_b"
        assert stance_cfl["predicate"] == "legal_status"
        assert stance_cfl["assertion_ids"] == ["asrt_status_refutes", "asrt_status_supports"]

        # Also verify scanning full timeline at known_at (valid_at=None) STILL produces zero false CEO conflict
        with svc.kb_registry.open_store("corp_airgap", read_only=True) as store:
            all_time = run_bitemporal_kg_deduction(
                store,
                valid_at=None,
                known_at="2025-06-15T00:00:00Z",
                templates=("bitemporal_conflict.dl",),
            )
        assert all(c["predicate"] != "ceo_of" for c in all_time["bitemporal_conflicts"])
        assert all_time["conflict_count"] == 2
    finally:
        svc.close()


def test_bitemporal_conflict_superseded_and_injectable_logos_client(tmp_path) -> None:
    svc = world(tmp_path)
    try:
        secret_memo = _seed_cyclic_ownership_and_conflict_kb(svc)
        # Supersede the conflicting Dublin assertion on 2025-06-20 -> clean at known_at=2025-06-25
        with svc.kb_registry.open_store("corp_airgap") as store:
            store.supersede_assertion(
                "asrt_hq_dublin",
                AssertionInput(
                    assertion_id="asrt_hq_zurich_confirmed",
                    subject_id="ent_d",
                    predicate="headquartered_in",
                    literal_text="Zurich",
                    origin_cluster_id="orig_filing_b",
                    valid_from="2025-04-01T00:00:00Z",
                    valid_to="2025-12-31T00:00:00Z",
                    recorded_at="2025-06-20T00:00:00Z",
                ),
                superseded_at="2025-06-20T00:00:00Z",
            )
            store.supersede_assertion(
                "asrt_status_refutes",
                AssertionInput(
                    assertion_id="asrt_status_confirmed",
                    subject_id="ent_b",
                    predicate="legal_status",
                    literal_text="ACTIVE",
                    stance="SUPPORTS",
                    origin_cluster_id="orig_reg_2",
                    valid_from="2025-03-01T00:00:00Z",
                    valid_to=None,
                    recorded_at="2025-06-20T00:00:00Z",
                ),
                superseded_at="2025-06-20T00:00:00Z",
            )

        captured: list[tuple[str, dict[str, Any], dict[str, str]]] = []
        parent_trace_id = "11223344556677889900aabbccddeeff"
        tp = f"00-{parent_trace_id}-0102030405060708-01"

        def fake_logos_client(url: str, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
            captured.append((url, dict(payload), dict(headers)))
            return {
                "ownership_rollup": [
                    {
                        "controller_id": "ent_parent",
                        "controlled_id": "ent_d",
                        "direct": False,
                        "inferred": True,
                        "min_hops": 4,
                        "effective_ownership_share": 0.36,
                        "beneficial_control": True,
                        "assertion_ids": ["asrt_a_b", "asrt_b_c", "asrt_d_sub_c", "asrt_parent_a"],
                        "path_count": 1,
                    }
                ],
                "ownership_cycles": [
                    {
                        "entities": ["ent_a", "ent_b", "ent_c"],
                        "assertion_ids": ["asrt_a_b", "asrt_b_c", "asrt_c_a_cycle"],
                        "size": 3,
                    }
                ],
                "bitemporal_conflicts": [],
            }

        with svc.kb_registry.open_store("corp_airgap", read_only=True) as store:
            remote_res = run_bitemporal_kg_deduction(
                store,
                valid_at="2025-06-01T00:00:00Z",
                known_at="2025-06-25T00:00:00Z",
                logos_client=fake_logos_client,
                traceparent=tp,
            )

        assert remote_res["backend"] == "logos_http"
        assert remote_res["verdict"] == "PROVEN_UNBOUNDED"
        assert remote_res["conflict_count"] == 0
        assert remote_res["receipt"]["verdict"] == "PROVEN_UNBOUNDED"
        assert remote_res["trace_metadata"]["trace_id"] == parent_trace_id
        assert len(captured) == 1
        url, wire_payload, wire_headers = captured[0]
        assert url.endswith("/v1/datalog/run")
        assert wire_headers["X-Aristoteles-Custody-Class"] == "engagement_airgap"
        assert parent_trace_id in wire_headers["traceparent"]
        wire_json = json.dumps(wire_payload, sort_keys=True)
        assert secret_memo not in wire_json
        assert ".duckdb" not in wire_json
        assert "facts_tsv" in wire_payload

        # Fallback when Logos client raises OSError -> still produces clean PROVEN_UNBOUNDED locally!
        def failing_client(_url: str, _payload: Any, _headers: Any) -> dict[str, Any]:
            raise OSError("Logos :8300 offline")

        with svc.kb_registry.open_store("corp_airgap", read_only=True) as store:
            local_res = run_bitemporal_kg_deduction(
                store,
                valid_at="2025-06-01T00:00:00Z",
                known_at="2025-06-25T00:00:00Z",
                logos_client=failing_client,
            )
        assert local_res["backend"] == "local_souffle_fallback"
        assert local_res["conflict_count"] == 0
        assert local_res["verdict"] == "PROVEN_UNBOUNDED"
    finally:
        svc.close()


def test_minimal_epistemic_fragility_cutsets_bottleneck_and_disjoint() -> None:
    conn = duckdb.connect(":memory:")
    try:
        conn.execute(
            """
            CREATE TABLE kg_assertions (
                assertion_id VARCHAR,
                subject_id VARCHAR,
                predicate VARCHAR,
                object_entity_id VARCHAR,
                literal_num DOUBLE,
                literal_text VARCHAR,
                unit_ucum VARCHAR,
                stance VARCHAR,
                derivation_kind VARCHAR,
                origin_cluster_id VARCHAR,
                valid_from TIMESTAMPTZ,
                valid_to TIMESTAMPTZ,
                recorded_at TIMESTAMPTZ,
                superseded_at TIMESTAMPTZ
            )
            """
        )
        # Graph 1 (Shared bottleneck): HoldCo -> Mid1 -> Hub -> Target AND HoldCo -> Mid2 -> Hub -> Target
        # Retracting ONLY asrt_hub_target breaks BOTH supporting paths!
        conn.execute(
            """
            INSERT INTO kg_assertions VALUES
                ('asrt_claim_bottleneck', 'HoldCo', 'controls', 'Target', NULL, NULL, NULL, 'SUPPORTS', 'LOGOS_INFERRED', 'logos', '2025-01-01T00:00:00Z', NULL, '2025-02-01T00:00:00Z', NULL),
                ('asrt_h_m1', 'HoldCo', 'owns_equity', 'Mid1', 0.8, NULL, NULL, 'SUPPORTS', 'EXTRACTED', 'orig_1', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL),
                ('asrt_m1_hub', 'Mid1', 'owns_equity', 'Hub', 0.8, NULL, NULL, 'SUPPORTS', 'EXTRACTED', 'orig_1', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL),
                ('asrt_h_m2', 'HoldCo', 'owns_equity', 'Mid2', 0.8, NULL, NULL, 'SUPPORTS', 'EXTRACTED', 'orig_2', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL),
                ('asrt_m2_hub', 'Mid2', 'owns_equity', 'Hub', 0.8, NULL, NULL, 'SUPPORTS', 'EXTRACTED', 'orig_2', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL),
                ('asrt_hub_target', 'Hub', 'controls', 'Target', NULL, NULL, NULL, 'SUPPORTS', 'EXTRACTED', 'orig_shared', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL),

                -- Graph 2 (Two completely disjoint paths): Alpha -> P1 -> Omega AND Alpha -> P2 -> Omega
                ('asrt_claim_disjoint', 'Alpha', 'controls', 'Omega', NULL, NULL, NULL, 'SUPPORTS', 'LOGOS_INFERRED', 'logos', '2025-01-01T00:00:00Z', NULL, '2025-02-01T00:00:00Z', NULL),
                ('asrt_a_p1', 'Alpha', 'controls', 'P1', NULL, NULL, NULL, 'SUPPORTS', 'EXTRACTED', 'orig_a', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL),
                ('asrt_p1_o', 'P1', 'controls', 'Omega', NULL, NULL, NULL, 'SUPPORTS', 'EXTRACTED', 'orig_a', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL),
                ('asrt_a_p2', 'Alpha', 'controls', 'P2', NULL, NULL, NULL, 'SUPPORTS', 'EXTRACTED', 'orig_b', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL),
                ('asrt_p2_o', 'P2', 'controls', 'Omega', NULL, NULL, NULL, 'SUPPORTS', 'EXTRACTED', 'orig_b', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL),

                -- Leaf extracted assertion
                ('asrt_leaf_only', 'Solo', 'headquartered_in', NULL, NULL, 'Basel', NULL, 'SUPPORTS', 'EXTRACTED', 'orig_solo', '2025-01-01T00:00:00Z', NULL, '2025-01-10T00:00:00Z', NULL)
            """
        )

        # Case 1: Shared bottleneck -> minimal cutset MUST be exactly ['asrt_hub_target'] (size 1)
        bottleneck = compute_epistemic_fragility_cutset(
            conn,
            "asrt_claim_bottleneck",
            valid_at="2025-06-01T00:00:00Z",
            known_at="2025-06-15T00:00:00Z",
        )
        assert bottleneck["schema"] == LOGOS_CUTSET_RESULT_SCHEMA
        assert bottleneck["cutset_assertion_ids"] == ["asrt_hub_target"]
        assert bottleneck["cutset_size"] == 1
        assert bottleneck["supporting_path_count"] == 2
        assert bottleneck["fragility_classification"] == "SINGLE_POINT_OF_FAILURE"
        assert bottleneck["witness"]["schema"] == LOGOS_WITNESS_SCHEMA
        assert bottleneck["witness"]["witness_kind"] == "unsat_core"
        assert bottleneck["witness"]["cutset_assertion_ids"] == ["asrt_hub_target"]
        assert bottleneck["witness"]["cited_assertion_ids"] == ["asrt_hub_target"]
        assert bottleneck["receipt"]["schema"] == LOGOS_RECEIPT_SCHEMA
        assert bottleneck["receipt"]["verdict"] == "OPTIMAL_SAT"
        assert "asrt_hub_target" in bottleneck["cited_assertion_ids"]
        assert "#minimize { 1,A : retract(A) }." in bottleneck["asp_program"]

        # Case 2: Disjoint paths -> minimal cutset MUST have size 2 hitting both paths
        disjoint = compute_epistemic_fragility_cutset(
            conn,
            "asrt_claim_disjoint",
            valid_at="2025-06-01T00:00:00Z",
            known_at="2025-06-15T00:00:00Z",
        )
        assert disjoint["cutset_size"] == 2
        assert disjoint["fragility_classification"] == "CORROBORATED"
        chosen = set(disjoint["cutset_assertion_ids"])
        assert bool(chosen & {"asrt_a_p1", "asrt_p1_o"})
        assert bool(chosen & {"asrt_a_p2", "asrt_p2_o"})

        # Case 3: Leaf extracted assertion -> cutset is itself
        leaf = compute_epistemic_fragility_cutset(
            conn,
            "asrt_leaf_only",
            valid_at="2025-06-01T00:00:00Z",
            known_at="2025-06-15T00:00:00Z",
        )
        assert leaf["cutset_assertion_ids"] == ["asrt_leaf_only"]
        assert leaf["cutset_size"] == 1

        # Case 4: Injectable Clingo client returning unsound non-hitting set falls back fail-closed to exact cutset!
        def unsound_clingo(_url: str, _payload: Any, _headers: Any) -> dict[str, Any]:
            return {"cutset_assertion_ids": ["asrt_h_m1"]}  # misses path 2!

        guarded = compute_epistemic_fragility_cutset(
            conn,
            "asrt_claim_bottleneck",
            valid_at="2025-06-01T00:00:00Z",
            known_at="2025-06-15T00:00:00Z",
            logos_client=unsound_clingo,
        )
        assert guarded["cutset_assertion_ids"] == ["asrt_hub_target"]
    finally:
        conn.close()


def test_spdx_license_compliance_matrix_and_witnesses() -> None:
    # 1. GPL-2.0-only + Apache-2.0 incompatibility (transitive chain!)
    gpl2_apache2 = check_spdx_license_compliance(
        dependencies=[
            {"id": "web_app", "license": "Apache-2.0", "depends_on": ["crypto_wrap"], "assertion_id": "asrt_dep_app"},
            {"id": "crypto_wrap", "license": "MIT", "depends_on": ["legacy_gpl2"], "assertion_id": "asrt_dep_mid"},
            {"id": "legacy_gpl2", "license": "GPL-2.0-only", "assertion_id": "asrt_dep_gpl2"},
        ],
        target_license="Apache-2.0",
        linking_mode="static",
    )
    assert gpl2_apache2["schema"] == SPDX_COMPLIANCE_SCHEMA
    assert gpl2_apache2["compliant"] is False
    assert gpl2_apache2["verdict"] == "REFUTED"
    assert "D005-SPDX-001" in gpl2_apache2["cited_rule_ids"]
    assert gpl2_apache2["witness"] is not None
    assert gpl2_apache2["witness"]["schema"] == LOGOS_WITNESS_SCHEMA
    assert gpl2_apache2["witness"]["witness_kind"] == "input_assignment"
    assert gpl2_apache2["witness"]["input_assignment"]["target_license"] == "Apache-2.0"
    assert "D005-SPDX-001" in gpl2_apache2["witness"]["violated_rule_ids"]
    assert "asrt_dep_gpl2" in gpl2_apache2["cited_assertion_ids"]
    assert gpl2_apache2["receipt"]["schema"] == LOGOS_RECEIPT_SCHEMA
    assert gpl2_apache2["receipt"]["verdict"] == "REFUTED"
    assert "(check-sat)" in gpl2_apache2["smt2_program"]

    # Check transitive chain captured on offending GPL-2.0-only package
    gpl_v = [v for v in gpl2_apache2["violations"] if v["package_id"] == "legacy_gpl2"][0]
    assert gpl_v["dependency_chain"] == ["web_app", "crypto_wrap", "legacy_gpl2"]

    # 2. AGPL-3.0-only SaaS (network) copyleft breach vs Proprietary target
    agpl_saas = check_spdx_license_compliance(
        dependencies=[
            {"id": "hosted_search_engine", "license": "AGPL-3.0-only", "assertion_id": "asrt_dep_agpl"},
        ],
        target_license="Proprietary",
        linking_mode="network",
    )
    assert agpl_saas["compliant"] is False
    assert agpl_saas["verdict"] == "REFUTED"
    assert agpl_saas["cited_rule_ids"] == ["D005-SPDX-003"]
    assert agpl_saas["witness"] is not None
    assert agpl_saas["witness"]["input_assignment"]["offending_license"] == "AGPL-3.0-only"
    assert agpl_saas["witness"]["input_assignment"]["linking_mode"] == "network"

    # Contrast: GPL-3.0-only over network SaaS does NOT trigger Section 13 network copyleft
    gpl3_saas = check_spdx_license_compliance(
        dependencies=[{"id": "internal_gpl3_svc", "license": "GPL-3.0-only"}],
        target_license="Proprietary",
        linking_mode="network",
    )
    assert gpl3_saas["compliant"] is True
    assert gpl3_saas["verdict"] == "PROVEN_UNBOUNDED"
    assert gpl3_saas["witness"] is None

    # 3. LGPL-2.1 static vs dynamic into Proprietary
    lgpl_static = check_spdx_license_compliance(
        dependencies=[{"id": "libmedia", "license": "LGPL-2.1"}],
        target_license="Proprietary",
        linking_mode="static",
    )
    assert lgpl_static["compliant"] is False
    assert "D005-SPDX-004" in lgpl_static["cited_rule_ids"]

    lgpl_dynamic = check_spdx_license_compliance(
        dependencies=[{"id": "libmedia", "license": "LGPL-2.1"}],
        target_license="Proprietary",
        linking_mode="dynamic",
    )
    assert lgpl_dynamic["compliant"] is True
    assert lgpl_dynamic["verdict"] == "PROVEN_UNBOUNDED"

    # 4. Clean MIT + Apache-2.0 + BSD-3-Clause -> PROVEN_UNBOUNDED
    clean_oss = check_spdx_license_compliance(
        dependencies=[
            {"id": "fast_json", "license": "MIT", "assertion_id": "asrt_mit"},
            {"id": "arrow_rs", "license": "Apache-2.0", "assertion_id": "asrt_apache"},
            {"id": "zstd_bsd", "license": "BSD-3-Clause", "assertion_id": "asrt_bsd"},
        ],
        target_license="Apache-2.0",
        linking_mode="static",
    )
    assert clean_oss["compliant"] is True
    assert clean_oss["verdict"] == "PROVEN_UNBOUNDED"
    assert clean_oss["violation_count"] == 0
    assert clean_oss["witness"] is None
    assert clean_oss["receipt"]["verdict"] == "PROVEN_UNBOUNDED"

    # 5. d008 Proprietary PDK IP bundled into MIT open-source release -> D008-IP-001
    pdk_leak = check_spdx_license_compliance(
        dependencies=[
            {"id": "foundry_pdk_cells", "license": "Proprietary", "pack_id": "d008_datasheets_pdk"},
        ],
        target_license="MIT",
        linking_mode="static",
    )
    assert pdk_leak["compliant"] is False
    assert "D008-IP-001" in pdk_leak["cited_rule_ids"]


def test_regulatory_control_crosswalk_gaps_and_retention_conflicts() -> None:
    # 1. Partial evidence across SOC2, ISO-27001, EU AI Act, DORA, HIPAA -> detects uncovered mandatory controls
    #    AND conflicting HIPAA 2190-day retention vs 30-day enclave purge mandate!
    gap_res = check_regulatory_crosswalk(
        frameworks=["SOC2", "ISO-27001", "EU AI Act", "DORA", "HIPAA"],
        evidence_artifacts=[
            {
                "artifact_id": "ev_mfa_policy",
                "assertion_id": "asrt_ev_mfa",
                "capabilities": ["access_control"],
                "status": "verified",
            },
            {
                "artifact_id": "ev_expired_audit",
                "assertion_id": "asrt_ev_expired",
                "capabilities": ["audit_logging"],
                "status": "expired",  # fail-closed: expired artifact must NOT cover controls
            },
        ],
        retention_mandates=[
            {
                "scope": "ephi_records",
                "purge_within_days": 30,
                "rule_id": "D340-NDA-PURGE-30D",
                "framework": "CLIENT_NDA",
                "assertion_id": "asrt_nda_purge_30d",
            }
        ],
    )
    assert gap_res["schema"] == REGULATORY_CROSSWALK_SCHEMA
    assert gap_res["compliant"] is False
    assert gap_res["verdict"] == "REFUTED"
    assert gap_res["receipt"]["schema"] == LOGOS_RECEIPT_SCHEMA
    assert gap_res["receipt"]["verdict"] == "REFUTED"
    assert gap_res["covered_count"] == 3  # SOC2-CC6.1, ISO27001-A.5.15, HIPAA-164.312a via access_control crosswalk!
    assert gap_res["uncovered_count"] > 0
    uncovered_ids = {c["control_id"] for c in gap_res["uncovered_controls"]}
    assert "SOC2-CC7.2" in uncovered_ids  # expired audit artifact rejected
    assert "EUAI-ART-14" in uncovered_ids
    assert "DORA-ART-24" in uncovered_ids

    # Retention vs purge conflict on ephi_records (HIPAA 2190d >= vs NDA <= 30d)
    assert gap_res["conflict_count"] == 1
    ret_cfl = gap_res["retention_conflicts"][0]
    assert ret_cfl["rule_id"] == "D340-RETENTION-CONFLICT"
    assert ret_cfl["scope"] == "ephi_records"
    assert ret_cfl["min_retention_days"] == 2190
    assert ret_cfl["max_retention_days"] == 30
    assert "asrt_nda_purge_30d" in ret_cfl["assertion_ids"]
    assert "asrt_nda_purge_30d" in gap_res["cited_assertion_ids"]
    assert gap_res["witness"] is not None
    assert gap_res["witness"]["schema"] == LOGOS_WITNESS_SCHEMA
    assert "ephi_records" in gap_res["witness"]["input_assignment"]["conflicting_retention_scopes"]
    assert "(set-logic QF_LIA)" in gap_res["smt2_program"]

    # 2. Full coverage across SOC2 + ISO-27001 + compatible retention window (365 <= days <= 730) -> PROVEN_UNBOUNDED
    clean_reg = check_regulatory_crosswalk(
        frameworks=["SOC2", "ISO-27001"],
        evidence_artifacts=[
            {
                "artifact_id": "ev_access_and_logs",
                "assertion_id": "asrt_ev_1",
                "capabilities": ["access_control", "audit_logging"],
                "status": "verified",
            },
            {
                "artifact_id": "ev_change_and_purge",
                "assertion_id": "asrt_ev_2",
                "capabilities": ["change_management", "data_disposal"],
                "status": "verified",
            },
        ],
        retention_mandates=[
            {
                "scope": "audit_logs",
                "max_retention_days": 730,
                "rule_id": "D340-PRIVACY-MAX-2Y",
                "framework": "GDPR",
                "assertion_id": "asrt_gdpr_max_2y",
            }
        ],
    )
    assert clean_reg["compliant"] is True
    assert clean_reg["verdict"] == "PROVEN_UNBOUNDED"
    assert clean_reg["uncovered_count"] == 0
    assert clean_reg["conflict_count"] == 0
    assert clean_reg["witness"] is None
    assert clean_reg["receipt"]["verdict"] == "PROVEN_UNBOUNDED"
    assert {"asrt_ev_1", "asrt_ev_2", "asrt_d340_soc2_cc6_1"} <= set(clean_reg["cited_assertion_ids"])


def test_adr0021_mcp_tools_and_adr0014_custody_tracing(tmp_path) -> None:
    svc = world(tmp_path)
    try:
        _seed_cyclic_ownership_and_conflict_kb(svc)
        # Add an inferred control claim to test compute_epistemic_fragility_cutset via MCP
        with svc.kb_registry.open_store("corp_airgap") as store:
            store.add_assertion(
                AssertionInput(
                    assertion_id="asrt_claim_parent_controls_d",
                    subject_id="ent_parent",
                    predicate="controls",
                    object_entity_id="ent_d",
                    derivation_kind="LOGOS_INFERRED",
                    origin_cluster_id="logos_souffle",
                    logos_receipt_id="rcpt_logos_seed0001",
                    valid_from="2025-01-01T00:00:00Z",
                    valid_to=None,
                    recorded_at="2025-06-01T00:00:00Z",
                )
            )

        recorder = InMemorySpanRecorder()
        server = build(svc, background=False, span_exporter=recorder)

        parent_trace_id = "abcdef0123456789fedcba9876543210"
        parent_span_id = "1234567890abcdef"
        traceparent = f"00-{parent_trace_id}-{parent_span_id}-01"

        async def run_client() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
            async with Client(server) as client:

                async def _unwrap(payload: dict[str, Any]) -> dict[str, Any]:
                    if payload.get("schema") == "noesis.artifact-v1":
                        assert len(json.dumps(payload, ensure_ascii=False).encode()) <= LIMIT
                        raw = (await client.read_resource(payload["uri"]))[0].text
                        return dict(json.loads(raw))
                    return payload

                ded_raw = (
                    await client.call_tool(
                        "run_bitemporal_kg_deduction",
                        {
                            "kb_id": "corp_airgap",
                            "valid_at": "2025-06-01T00:00:00Z",
                            "known_at": "2025-06-15T00:00:00Z",
                        },
                        meta={"traceparent": traceparent},
                    )
                ).data
                if ded_raw.get("schema") == "noesis.artifact-v1":
                    assert ded_raw["summary"]["custody_class"] == "engagement_airgap"
                    assert ded_raw["summary"]["conflict_count"] == 2
                ded_res = await _unwrap(ded_raw)

                cut_raw = (
                    await client.call_tool(
                        "compute_epistemic_fragility_cutset",
                        {
                            "kb_id": "corp_airgap",
                            "claim_assertion_id": "asrt_claim_parent_controls_d",
                            "valid_at": "2025-06-01T00:00:00Z",
                            "known_at": "2025-06-15T00:00:00Z",
                        },
                        meta={"traceparent": traceparent},
                    )
                ).data
                cut_res = await _unwrap(cut_raw)

                spdx_raw = (
                    await client.call_tool(
                        "check_spdx_license_compliance",
                        {
                            "dependencies": [
                                {"id": "a", "license": "GPL-2.0-only"},
                                {"id": "b", "license": "Apache-2.0"},
                            ],
                            "target_license": "Apache-2.0",
                            "linking_mode": "static",
                            "custody_class": "engagement_airgap",
                        },
                        meta={"traceparent": traceparent},
                    )
                ).data
                spdx_res = await _unwrap(spdx_raw)

                reg_raw = (
                    await client.call_tool(
                        "check_regulatory_crosswalk",
                        {
                            "frameworks": ["SOC2", "HIPAA"],
                            "evidence_artifacts": [
                                {"artifact_id": "ev1", "assertion_id": "asrt_ev1", "capabilities": ["access_control"]}
                            ],
                            "custody_class": "engagement_airgap",
                        },
                        meta={"traceparent": traceparent},
                    )
                ).data
                reg_res = await _unwrap(reg_raw)
                return ded_res, cut_res, spdx_res, reg_res

        ded_res, cut_res, spdx_res, reg_res = asyncio.run(run_client())
        assert ded_res["conflict_count"] == 2
        assert ded_res["trace_metadata"]["trace_id"] == parent_trace_id
        assert cut_res["cutset_size"] == 1
        assert cut_res["witness"]["schema"] == LOGOS_WITNESS_SCHEMA
        assert spdx_res["compliant"] is False
        assert "D005-SPDX-001" in spdx_res["cited_rule_ids"]
        assert reg_res["compliant"] is False
        assert reg_res["uncovered_count"] > 0

        # Every ADR-0014 span must be conformant, inherit parent_trace_id, preserve engagement_airgap custody,
        # and contain zero raw document text!
        assert len(recorder.spans) >= 4
        for span in recorder.spans:
            assert validate_span_conformance(span) == []
            assert span.trace_id == parent_trace_id
            assert span.custody_class == "engagement_airgap"
            assert "TOP SECRET ENGAGEMENT MEMO" not in json.dumps(span.attributes, sort_keys=True)
    finally:
        svc.close()

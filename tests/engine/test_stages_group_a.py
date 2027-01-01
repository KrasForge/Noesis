"""Unit and regression tests for packaged stage facades Group A (Modes 1-3, NOESIS-3205)."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from noesis.control import Control, command_intake_mode, start_intake_mode, validate_exit_artifact
from noesis.errors import NoesisError
from noesis.mcp.spill import LIMIT, read_artifact
from noesis.stages import (
    AwarenessStage,
    DeepResearchStage,
    ExplorationStage,
    enclave_artifacts_dir,
    stage_db_path,
    validate_namespace,
)


def _byte_len(payload: dict) -> int:
    return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


# stages-group-a/REQ-017
def test_zero_src_kb_imports_in_packaged_stages() -> None:
    stages_dir = Path(__file__).resolve().parents[2] / "src" / "noesis" / "stages"
    py_files = sorted(stages_dir.glob("*.py"))
    expected = {"__init__.py", "_store.py", "awareness.py", "exploration.py", "deep_research.py"}
    assert {p.name for p in py_files} >= expected

    forbidden_prefixes = ("src.kb", "kb", "src.ingestion", "src.config")
    violations: list[str] = []
    for path in py_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith(forbidden_prefixes):
                        violations.append(f"{path.name}: import {alias.name}")
            elif (
                isinstance(node, ast.ImportFrom)
                and node.level == 0
                and node.module
                and node.module.startswith(forbidden_prefixes)
            ):
                violations.append(f"{path.name}: from {node.module} import ...")
    assert violations == []


# stages-group-a/REQ-017
def test_enclave_duckdb_isolation_and_namespace_validation(tmp_path: Path) -> None:
    for bad in ("../escape", "a/b", "a\\b", ".", "..", "bad space"):
        with pytest.raises(NoesisError) as exc:
            validate_namespace(bad)
        assert exc.value.code == "invalid_namespace"

    assert stage_db_path(tmp_path, "alpha") == tmp_path / "enclaves" / "alpha" / "stages.duckdb"
    assert stage_db_path(tmp_path, "beta") == tmp_path / "enclaves" / "beta" / "stages.duckdb"

    control = Control(tmp_path / "control_state.sqlite")
    try:
        alpha_session = start_intake_mode(control, "awareness", intent="Alpha scan", owner="alice", namespace="alpha")
        beta_session = start_intake_mode(control, "awareness", intent="Beta scan", owner="alice", namespace="beta")

        with (
            AwarenessStage(tmp_path, "alpha", control=control) as alpha_stage,
            AwarenessStage(tmp_path, "beta", control=control) as beta_stage,
        ):
            assert alpha_stage.db_path.exists()
            assert beta_stage.db_path.exists()
            assert alpha_stage.db_path != beta_stage.db_path

            ingested = alpha_stage.ingest_item(
                "alice",
                item_id="item-alpha-1",
                original_url="https://example.org/alpha",
                title="Alpha note",
                content="Enclave alpha content",
            )
            assert _byte_len(ingested) <= LIMIT
            assert beta_stage.list_items("alice")["count"] == 0

            with pytest.raises(NoesisError) as exc:
                alpha_stage.triage_awareness(
                    "alice",
                    beta_session["session_id"],
                    "item-alpha-1",
                    "cross-enclave-cmd",
                    decision="watch",
                )
            assert exc.value.code == "enclave_mismatch"

            # Valid mutation rolls artifacts into alpha session only
            alpha_stage.triage_awareness(
                "alice",
                alpha_session["session_id"],
                "item-alpha-1",
                "alpha-triage-1",
                decision="watch",
            )
            assert control.intake.get(alpha_session["session_id"])["artifacts"]["watermark_advanced"] is True
            assert control.intake.get(beta_session["session_id"])["artifacts"] == {}
    finally:
        control.close()


# stages-group-a/REQ-017
def test_spill_ceiling_2048_bytes_for_oversized_response(tmp_path: Path) -> None:
    with AwarenessStage(tmp_path, "alpha") as stage:
        big_body = "x" * 3500
        stage.ingest_item(
            "alice",
            item_id="item-big",
            original_url="https://example.org/big",
            title="Large article",
            content=big_body,
            summary="Cited summary",
            cited=True,
        )
        resp = stage.inspect_item("alice", "item-big")
        assert _byte_len(resp) <= LIMIT
        assert resp["schema"] == "noesis.artifact-v1"
        assert resp["uri"].startswith("artifact://")
        full = read_artifact(enclave_artifacts_dir(tmp_path, "alpha"), resp["sha256"])
        assert "Large article" in full


# stages-group-a/REQ-018
def test_awareness_triage_watermark_uncited_and_zero_promotions(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        session = start_intake_mode(
            control, "awareness", intent="Daily triage", owner="alice", namespace="internal_eng"
        )
        with AwarenessStage(tmp_path, "internal_eng", control=control) as stage:
            stage.ingest_item(
                "alice",
                item_id="i1",
                original_url="https://news.example.org/1",
                title="Cited signal",
                content="Important cited news " * 30,
                summary="Summary backed by URL",
                cited=True,
            )
            stage.ingest_item(
                "alice",
                item_id="i2",
                original_url="https://news.example.org/2",
                title="Uncited item",
                content="Unverified draft",
                summary="Uncited summary",
                cited=False,
            )

            suggestion = stage.suggest_awareness_item("alice", "i1", compare_novelty=True)
            assert _byte_len(suggestion) <= LIMIT
            assert suggestion["uncited_summaries"] == 0
            assert "novelty" in suggestion["questions"]

            with pytest.raises(NoesisError) as uncited_exc:
                stage.suggest_awareness_item("alice", "i2")
            assert uncited_exc.value.code == "uncited_summary_forbidden"

            # Uncited summary must be rejected before mutating DuckDB or SQLite
            with pytest.raises(NoesisError) as exc:
                stage.triage_awareness(
                    "alice",
                    session["session_id"],
                    "i2",
                    "cmd-uncited",
                    decision="escalate",
                )
            assert exc.value.code == "uncited_summary_forbidden"
            assert control.intake.get(session["session_id"])["revision"] == 1
            assert stage.inspect_item("alice", "i2")["item"]["decision"] is None

            # Triage cited item as escalate with 0 promoted items passes exit gate
            triaged = stage.triage_awareness(
                "alice",
                session["session_id"],
                "i1",
                "cmd-triage-1",
                decision="escalate",
            )
            assert _byte_len(triaged) <= LIMIT
            assert triaged["watermark_advanced"] is True
            assert triaged["uncited_summaries"] == 0
            assert triaged["promoted_count"] == 0
            assert triaged["exit_gate_passed"] is True

            # Idempotent replay returns cached result; differing payload raises conflict
            replay = stage.triage_awareness(
                "alice",
                session["session_id"],
                "i1",
                "cmd-triage-1",
                decision="escalate",
            )
            assert replay["idempotent"] is True
            with pytest.raises(NoesisError) as conflict_exc:
                stage.triage_awareness(
                    "alice",
                    session["session_id"],
                    "i1",
                    "cmd-triage-1",
                    decision="discard",
                )
            assert conflict_exc.value.code == "idempotency_conflict"

            artifacts = control.intake.get(session["session_id"])["artifacts"]
            assert artifacts["watermark_advanced"] is True
            assert artifacts["uncited_summaries"] == 0
            assert artifacts["promoted_items"] == []
            assert validate_exit_artifact("awareness", artifacts) == []

            completed = command_intake_mode(control, session["session_id"], "complete")
            assert completed["status"] == "completed"
    finally:
        control.close()


# stages-group-a/REQ-018
def test_awareness_promote_allows_up_to_three_and_rejects_fourth(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        session = start_intake_mode(control, "awareness", intent="Escalate top items", owner="alice")
        with AwarenessStage(tmp_path, "internal_eng", control=control) as stage:
            for idx in range(1, 5):
                stage.ingest_item(
                    "alice",
                    item_id=f"item-{idx}",
                    original_url=f"https://source-{idx}.example.org/post",
                    title=f"Signal {idx}",
                    content=f"Cited body {idx}",
                    summary=f"Summary {idx}",
                    cited=True,
                )
            # Item 5 is watched, not escalated -> promotion must fail
            stage.ingest_item(
                "alice",
                item_id="item-watch",
                original_url="https://watch.example.org/post",
                title="Watch item",
                content="Body",
                cited=True,
            )
            stage.triage_awareness_batch(
                "alice",
                session["session_id"],
                {
                    "item-1": "escalate",
                    "item-2": "escalate",
                    "item-3": "escalate",
                    "item-4": "escalate",
                    "item-watch": "watch",
                },
                "batch-1",
            )

            with pytest.raises(NoesisError) as not_esc:
                stage.promote_awareness_item(
                    "alice",
                    session["session_id"],
                    "item-watch",
                    "prom-watch",
                    target_mode="exploration",
                    intent="Should fail",
                )
            assert not_esc.value.code == "not_escalated"

            for idx in range(1, 4):
                promoted = stage.promote_awareness_item(
                    "alice",
                    session["session_id"],
                    f"item-{idx}",
                    f"prom-{idx}",
                    target_mode="exploration",
                    intent=f"Explore signal {idx}",
                )
                assert _byte_len(promoted) <= LIMIT
                assert promoted["watermark_advanced"] is True
                assert promoted["uncited_summaries"] == 0
                assert promoted["promoted_count"] == idx
                child = control.intake.get(promoted["target_session_id"])
                assert child["origin_session_id"] == session["session_id"]

            # 4th promoted item must be rejected
            with pytest.raises(NoesisError) as limit_exc:
                stage.promote_awareness_item(
                    "alice",
                    session["session_id"],
                    "item-4",
                    "prom-4",
                    target_mode="exploration",
                    intent="Too many promotions",
                )
            assert limit_exc.value.code == "promotion_limit_exceeded"

            artifacts = control.intake.get(session["session_id"])["artifacts"]
            assert artifacts["promoted_items"] == ["item-1", "item-2", "item-3"]
            assert validate_exit_artifact("awareness", artifacts) == []
    finally:
        control.close()


# stages-group-a/REQ-019
def test_exploration_capture_and_link_update_concept_map_gaps_and_questions(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        session = start_intake_mode(
            control,
            "exploration",
            intent="Explore distributed consensus",
            owner="alice",
            decimal_packs=["d070_news_media"],
        )
        other_session = start_intake_mode(control, "exploration", intent="Other trail", owner="alice")

        with ExplorationStage(tmp_path, "internal_eng", control=control) as stage:
            first = stage.capture(
                "alice",
                session["session_id"],
                "cap-1",
                url="https://docs.alpha.org/consensus",
                title="Raft Consensus Overview",
                content="Leader election quorum heartbeat log replication consensus.",
                open_questions=["How does Raft compare to Viewstamped Replication?"],
            )
            assert _byte_len(first) <= LIMIT
            assert first["from_visit_id"] is None
            assert first["node_count"] == 1
            assert first["edge_count"] == 0
            assert first["exit_gate_passed"] is True

            # from_visit_id referencing non-existent or foreign visit is rejected
            with pytest.raises(NoesisError) as missing_visit:
                stage.capture(
                    "alice",
                    other_session["session_id"],
                    "cap-other",
                    url="https://docs.beta.org/x",
                    title="Invalid parent",
                    content="Body",
                    from_visit_id=first["visit_id"],
                )
            assert missing_visit.value.code == "from_visit_not_found"

            linked = stage.link_feed_item(
                "alice",
                session["session_id"],
                "link-1",
                feed_item_id="feed-42",
                url="https://papers.beta.org/paxos-quorum",
                title="Paxos Quorum Notes",
                content="Paxos quorum ballots leader consensus replication.",
                from_visit_id=first["visit_id"],
            )
            assert _byte_len(linked) <= LIMIT
            assert linked["from_visit_id"] == first["visit_id"]
            assert linked["node_count"] == 2
            assert linked["edge_count"] == 1
            assert linked["exit_gate_passed"] is True

            artifacts = control.intake.get(session["session_id"])["artifacts"]
            cmap = artifacts["concept_map"]
            assert cmap["roots"] == [first["visit_id"]]
            assert cmap["edges"] == [
                {"from_visit_id": first["visit_id"], "to_visit_id": linked["visit_id"], "kind": "feed_link"}
            ]
            assert artifacts["pack_gap_report"]["gap_count"] > 0
            assert "How does Raft compare to Viewstamped Replication?" in artifacts["open_questions"]
            assert validate_exit_artifact("exploration", artifacts) == []

            suggestions = stage.suggest_related_sources("alice", session["session_id"], first["source_id"])
            assert suggestions["count"] == 1
            decided = stage.decide_related_source(
                "alice",
                session["session_id"],
                suggestions["suggestions"][0]["suggestion_id"],
                "accept",
            )
            assert decided["decision"] == "accept"

            completed = command_intake_mode(control, session["session_id"], "complete")
            assert completed["status"] == "completed"
    finally:
        control.close()


# stages-group-a/REQ-020
def test_deep_research_active_limit_enforced_and_env_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("INTAKE_ACTIVE_RESEARCH_LIMIT", raising=False)
    control = Control(tmp_path / "control_state.sqlite")
    try:
        sessions = [
            start_intake_mode(control, "deep_research", intent=f"Research {i}", owner="alice")
            for i in range(1, 5)
        ]
        with DeepResearchStage(tmp_path, "internal_eng", control=control) as stage:
            assert stage.active_research_limit == 3
            created = []
            for idx in range(3):
                resp = stage.start_research_topic(
                    "alice",
                    sessions[idx]["session_id"],
                    f"proj-cmd-{idx}",
                    title=f"Topic {idx}",
                    intent=f"Investigate {idx}",
                )
                assert _byte_len(resp) <= LIMIT
                assert resp["active_research_count"] == idx + 1
                created.append(resp["project_id"])

            # Replay while at limit succeeds idempotently
            replay = stage.start_research_topic(
                "alice",
                sessions[0]["session_id"],
                "proj-cmd-0",
                title="Topic 0",
                intent="Investigate 0",
            )
            assert replay["idempotent"] is True

            # 4th concurrent active project is rejected
            with pytest.raises(NoesisError) as limit_exc:
                stage.start_research_topic(
                    "alice",
                    sessions[3]["session_id"],
                    "proj-cmd-3",
                    title="Topic 3",
                    intent="Over limit",
                )
            assert limit_exc.value.code == "active_research_limit_exceeded"
            assert stage.list_projects("alice", status="active")["count"] == 3
            assert control.intake.get(sessions[3]["session_id"])["revision"] == 1

            # Pausing one frees a slot; reactivating old one while full is rejected
            stage.set_project_status("alice", created[0], "paused")
            fourth = stage.start_research_topic(
                "alice",
                sessions[3]["session_id"],
                "proj-cmd-3",
                title="Topic 3",
                intent="Now allowed",
            )
            assert fourth["active_research_count"] == 3
            with pytest.raises(NoesisError) as reactivate_exc:
                stage.set_project_status("alice", created[0], "active")
            assert reactivate_exc.value.code == "active_research_limit_exceeded"

        monkeypatch.setenv("INTAKE_ACTIVE_RESEARCH_LIMIT", "not-a-number")
        with pytest.raises(NoesisError) as cfg_exc:
            DeepResearchStage(tmp_path, "internal_eng", control=control)
        assert cfg_exc.value.code == "invalid_config"
    finally:
        control.close()


# stages-group-a/REQ-020
def test_deep_research_exit_gate_checks_independent_origins_and_counter_search(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        session = start_intake_mode(control, "deep_research", intent="Verify claim independence", owner="alice")
        with DeepResearchStage(tmp_path, "internal_eng", control=control) as stage:
            proj = stage.start_research_topic(
                "alice",
                session["session_id"],
                "dr-1",
                title="Claim Study",
                intent="Check origins and counter-evidence",
            )
            pid = proj["project_id"]

            # Two URLs from the same canonical host / publisher count as ONE origin
            s1 = stage.add_source(
                "alice",
                pid,
                url="https://www.example.org/article-a",
                title="Article A",
                publisher="Example Press",
            )
            s2 = stage.add_source(
                "alice",
                pid,
                url="https://mirror.other.org/article-b",
                title="Mirror B",
                publisher="Example Press, Inc.",
            )
            s3 = stage.add_source(
                "alice",
                pid,
                url="https://independent-lab.edu/report",
                title="Independent Lab Report",
                publisher="Independent Lab",
            )

            # High-confidence claim with only 1 effective origin and no counter-search fails exit gate
            c1 = stage.record_claim(
                "alice",
                pid,
                claim_id="claim-1",
                text="System latency dropped 40%",
                confidence="high",
                verdict="SUPPORTED",
                source_ids=[s1["source_id"], s2["source_id"]],
            )
            assert _byte_len(c1) <= LIMIT
            assert c1["effective_origins"] == 1
            assert c1["meets_independence_gate"] is False
            assert c1["exit_gate_passed"] is False
            assert "deep_research:claim_0_needs_2_independent_origins" in c1["unmet_checks"]
            assert "deep_research:counter_search_not_logged" in c1["unmet_checks"]

            blocked = command_intake_mode(control, session["session_id"], "complete")
            assert blocked["exit_gate_passed"] is False
            assert blocked["status"] == "active"

            # Add 2nd independent origin, but still missing counter-evidence search -> still fails
            c2 = stage.record_claim(
                "alice",
                pid,
                claim_id="claim-1",
                text="System latency dropped 40%",
                confidence="high",
                verdict="SUPPORTED",
                source_ids=[s1["source_id"], s3["source_id"]],
            )
            assert c2["effective_origins"] == 2
            assert c2["meets_independence_gate"] is True
            assert c2["unmet_checks"] == ["deep_research:counter_search_not_logged"]

            # Log counter-evidence search and save bundle -> passes exit gate
            cs = stage.log_counter_search(
                "alice",
                pid,
                query="latency regression OR benchmark critique",
                findings_summary="No contradicting peer-reviewed benchmarks found.",
            )
            assert cs["counter_search_logged"] is True
            assert cs["exit_gate_passed"] is True

            saved = stage.save_bundle(
                "alice",
                pid,
                abstain_ledger={"contradictions": [], "missing": ["p99 tail"], "undecided": []},
            )
            assert _byte_len(saved) <= LIMIT
            assert saved["exit_gate_passed"] is True

            artifacts = control.intake.get(session["session_id"])["artifacts"]
            assert validate_exit_artifact("deep_research", artifacts) == []

            exported = stage.export_bundle("alice", pid)
            assert _byte_len(exported) <= LIMIT

            completed = command_intake_mode(control, session["session_id"], "complete")
            assert completed["status"] == "completed"
    finally:
        control.close()

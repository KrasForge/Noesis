"""Unit and regression tests for packaged Group B stage facades (Modes 4-7)."""

from __future__ import annotations

import ast
import sqlite3
import sys
import unittest
from pathlib import Path
from typing import Any

_SRC = str(Path(__file__).resolve().parents[2] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from noesis.stages import (  # noqa: E402
    COMPOSITION_BLOCK_KINDS,
    DECIMAL_PRECISION,
    STEP_KINDS,
    CreationStage,
    DecisionSupportStage,
    ExternalizationStage,
    ProblemSolvingStage,
    StageError,
    authored_report_to_composition,
    build_release_bundle,
    compute_pareto_frontier,
    compute_sensitivity_receipt,
    scrub_pii,
    validate_authored_report,
    validate_composition_blocks,
    validate_problem_step,
)


def _conn(case: unittest.TestCase) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    case.addCleanup(conn.close)
    return conn


class TestPackagingPurity(unittest.TestCase):
    def test_stages_package_uses_only_stdlib_and_noesis_stages(self) -> None:
        # stages-group-b/REQ-021 stages-group-b/REQ-022 stages-group-b/REQ-023 stages-group-b/REQ-024
        stages_dir = Path(_SRC) / "noesis" / "stages"
        stdlib = sys.stdlib_module_names
        for py_file in sorted(stages_dir.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib, f"Non-stdlib import {alias.name} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    top = node.module.split(".")[0]
                    self.assertTrue(
                        top in stdlib or node.module.startswith("noesis.stages"),
                        f"Disallowed import from {node.module} in {py_file.name}",
                    )


class TestProblemSolvingStage(unittest.TestCase):
    def test_req021_step_kinds_and_diagnostic_fields(self) -> None:
        # stages-group-b/REQ-021
        self.assertEqual(STEP_KINDS, {"hypothesis", "proposal", "reported_attempt", "verification"})
        conn = _conn(self)
        stage = ProblemSolvingStage(conn, now=lambda: 1000)
        session = stage.start_session(
            "internal_eng",
            "prob-1",
            symptom="500 on /api/export",
            environment="prod-linux-py312",
            urgency="high",
            success_check="GET /api/export returns 200",
            principal_id="alice",
        )
        self.assertEqual(session["revision"], 1)
        self.assertFalse(session["data"]["blocker_resolved"])

        # Hypothesis populates discriminating_experiment and forbids observation/passed.
        s2 = stage.record_step(
            "internal_eng",
            session["session_id"],
            "cmd-hyp",
            expected_revision=1,
            kind="hypothesis",
            summary="Connection pool exhausted",
            next_action="Inspect pg_stat_activity",
            principal_id="alice",
        )
        self.assertEqual(s2["revision"], 2)
        hyp = s2["data"]["problem_trail"][-1]
        self.assertEqual(hyp["kind"], "hypothesis")
        self.assertEqual(hyp["discriminating_experiment"], "Inspect pg_stat_activity")
        self.assertFalse(hyp["blocker_resolved"])
        self.assertFalse(s2["artifact"]["blocker_resolved"])

        # Proposal populates discriminating_experiment when omitted explicitly.
        s3 = stage.record_step(
            "internal_eng",
            session["session_id"],
            "cmd-prop",
            expected_revision=2,
            kind="proposal",
            summary="Increase pool max_size from 10 to 32",
            principal_id="alice",
        )
        self.assertEqual(s3["data"]["problem_trail"][-1]["discriminating_experiment"], "Increase pool max_size from 10 to 32")

        # Reported attempt requires observation and populates diagnostic_span.
        s4 = stage.record_step(
            "internal_eng",
            session["session_id"],
            "cmd-att",
            expected_revision=3,
            kind="reported_attempt",
            summary="Applied pool resize in staging",
            observation="staging latency dropped from 900ms to 42ms",
            principal_id="alice",
        )
        self.assertEqual(s4["data"]["diagnostic_span"], "staging latency dropped from 900ms to 42ms")
        self.assertFalse(s4["data"]["blocker_resolved"])

        # Passing verification with evidence resolves the blocker.
        s5 = stage.record_step(
            "internal_eng",
            session["session_id"],
            "cmd-ver-pass",
            expected_revision=4,
            kind="verification",
            summary="Verified /api/export under load",
            observation="200 OK across 500 requests, span=trace-abc",
            passed=True,
            diagnostic_span="trace-abc:export:span-42",
            references=[{"kind": "evidence", "id": "ev-1"}],
            principal_id="alice",
        )
        self.assertTrue(s5["data"]["blocker_resolved"])
        self.assertTrue(s5["data"]["problem_trail"][-1]["blocker_resolved"])
        self.assertTrue(s5["data"]["verified"])
        self.assertEqual(s5["status"], "completed")
        self.assertEqual(s5["artifact"]["diagnostic_span"], "trace-abc:export:span-42")
        self.assertTrue(s5["artifact"]["blocker_resolved"])

        # Subsequent failing verification resets blocker_resolved back to False.
        s6 = stage.record_step(
            "internal_eng",
            session["session_id"],
            "cmd-ver-fail",
            expected_revision=5,
            kind="verification",
            summary="Re-checked after deploy",
            observation="intermittent 500 resumed",
            passed=False,
            principal_id="alice",
        )
        self.assertFalse(s6["data"]["blocker_resolved"])
        self.assertFalse(s6["data"]["verified"])
        self.assertEqual(s6["status"], "active")

    def test_req021_rejects_invalid_steps_and_enforces_cas_and_idempotency(self) -> None:
        # stages-group-b/REQ-021
        with self.assertRaises(StageError) as ctx:
            validate_problem_step(kind="freeform_note", summary="not allowed")
        self.assertEqual(ctx.exception.code, "invalid_step")

        with self.assertRaises(StageError):
            validate_problem_step(kind="hypothesis", summary="h", observation="bad")

        with self.assertRaises(StageError):
            validate_problem_step(kind="proposal", summary="p", passed=True)

        with self.assertRaises(StageError):
            validate_problem_step(kind="reported_attempt", summary="a", observation=None)

        with self.assertRaises(StageError):
            validate_problem_step(kind="verification", summary="v", observation="ok", passed=None)

        with self.assertRaises(StageError) as ctx_ev:
            validate_problem_step(kind="verification", summary="v", observation="ok", passed=True, references=[])
        self.assertEqual(ctx_ev.exception.code, "verification_evidence_required")

        conn = _conn(self)
        stage = ProblemSolvingStage(conn, now=lambda: 2000)
        s1 = stage.start_session(
            "internal_eng",
            "prob-2",
            symptom="disk full",
            environment="linux",
            urgency="medium",
            success_check="df < 80%",
            principal_id="alice",
        )
        # Idempotent replay returns identical session with idempotent=True.
        replay = stage.start_session(
            "internal_eng",
            "prob-2",
            symptom="disk full",
            environment="linux",
            urgency="medium",
            success_check="df < 80%",
            principal_id="alice",
        )
        self.assertTrue(replay["idempotent"])
        self.assertEqual(replay["session_id"], s1["session_id"])

        # Divergent payload raises idempotency_conflict.
        with self.assertRaises(StageError) as conflict:
            stage.start_session(
                "internal_eng",
                "prob-2",
                symptom="different symptom",
                environment="linux",
                urgency="medium",
                success_check="df < 80%",
                principal_id="alice",
            )
        self.assertEqual(conflict.exception.code, "idempotency_conflict")

        # Stale expected_revision raises revision_conflict.
        with self.assertRaises(StageError) as rev_err:
            stage.record_step(
                "internal_eng",
                s1["session_id"],
                "cmd-stale",
                expected_revision=99,
                kind="hypothesis",
                summary="old cache",
                principal_id="alice",
            )
        self.assertEqual(rev_err.exception.code, "revision_conflict")

        # Non-owner cannot inspect or append.
        with self.assertRaises(StageError) as forb:
            stage.inspect_session("internal_eng", s1["session_id"], principal_id="bob")
        self.assertEqual(forb.exception.code, "forbidden")


class TestDecisionSupportStage(unittest.TestCase):
    def test_req022_decimal_exact_sensitivity_and_revision_persistence(self) -> None:
        # stages-group-b/REQ-022
        conn = _conn(self)
        stage = DecisionSupportStage(conn, now=lambda: 3000)
        created = stage.create_decision(
            "internal_eng",
            "dec-1",
            weights={"cost": "0.1", "latency": "0.2"},
            utilities={
                "opt_a": {"cost": "1.0", "latency": "1.0"},
                "opt_b": {"cost": "0.5", "latency": "2.0"},
                "opt_c": {"cost": "0.2", "latency": "0.5"},
            },
            directions={"cost": "max", "latency": "max"},
            rationale="Compare cache architectures",
            selected_option="opt_b",
            invalidation_triggers=["traffic > 50k rps"],
            principal_id="alice",
        )
        # Verify Decimal-exact arithmetic: opt_a = (0.1*1 + 0.2*1) / 0.3 = 1 exactly.
        self.assertEqual(created["latest_receipt"]["decimal_precision"], DECIMAL_PRECISION)
        self.assertEqual(created["latest_receipt"]["rounding"], "half-even")
        self.assertEqual(created["latest_receipt"]["baseline"]["scores"]["opt_a"], "1.0")
        self.assertEqual(created["selected_option"], "opt_b")
        # opt_c is dominated by opt_a and opt_b; both opt_a and opt_b are Pareto optimal.
        self.assertEqual(created["pareto_frontier"], ["opt_a", "opt_b"])
        self.assertEqual(created["invalidation_triggers"], ["traffic > 50k rps"])
        self.assertIn("rows", created["tradeoff_matrix"])

        # Execute sensitivity tool with scenario that flips ordering -> auto trigger persisted.
        receipt = stage.calculate_sensitivity(
            "internal_eng",
            created["decision_id"],
            scenarios=[{"assumption": "cost dominates", "weights": {"cost": "0.9", "latency": "0.1"}}],
            principal_id="alice",
        )
        self.assertTrue(receipt["scenarios"][0]["ordering_changed"])
        self.assertTrue(any("cost dominates" in t for t in receipt["invalidation_triggers"]))
        self.assertEqual(receipt["pareto_frontier"], ["opt_a", "opt_b"])

        # Execute revision tool -> new revision + new receipt persisted in SQLite.
        revised = stage.revise_decision(
            "internal_eng",
            created["decision_id"],
            "rev-2",
            expected_revision=1,
            clear_selected_option=True,
            rationale="Defer selection to Pareto frontier",
            principal_id="alice",
        )
        self.assertEqual(revised["revision"], 2)
        self.assertIsNone(revised["selected_option"])
        self.assertEqual(revised["pareto_frontier"], ["opt_a", "opt_b"])
        self.assertEqual(revised["invalidation_triggers"], ["traffic > 50k rps"])

        receipts = stage.list_receipts("internal_eng", created["decision_id"], principal_id="alice")
        self.assertEqual(len(receipts), 3)  # initial + sensitivity + revision
        db_count = conn.execute("SELECT COUNT(*) FROM stage_decision_sensitivity_receipts").fetchone()[0]
        self.assertEqual(db_count, 3)

    def test_req022_rejects_bad_decimals_and_computes_min_direction_pareto(self) -> None:
        # stages-group-b/REQ-022
        frontier = compute_pareto_frontier(
            {
                "cheap_slow": {"cost": "10", "latency_ms": "200"},
                "pricey_fast": {"cost": "50", "latency_ms": "20"},
                "pricey_slow": {"cost": "80", "latency_ms": "250"},
            },
            directions={"cost": "min", "latency_ms": "min"},
        )
        self.assertEqual(frontier, ["cheap_slow", "pricey_fast"])

        for bad in (True, "NaN", "Infinity", "1e200"):
            with self.assertRaises(StageError):
                compute_sensitivity_receipt(
                    decision_id="d",
                    decision_revision=1,
                    decision_hash="h",
                    weights={"c": bad},
                    utilities={"a": {"c": "1"}, "b": {"c": "2"}},
                    invalidation_triggers=["t"],
                )

        # Missing invalidation_triggers with no ordering-flip scenario is rejected.
        with self.assertRaises(StageError) as trig_err:
            compute_sensitivity_receipt(
                decision_id="d",
                decision_revision=1,
                decision_hash="h",
                weights={"c": "1"},
                utilities={"a": {"c": "1"}, "b": {"c": "2"}},
                invalidation_triggers=[],
            )
        self.assertEqual(trig_err.exception.code, "missing_invalidation_triggers")

        # Ties preserved and missing inputs stay unranked.
        tie_receipt = compute_sensitivity_receipt(
            decision_id="d",
            decision_revision=1,
            decision_hash="h",
            weights={"c": "1"},
            utilities={"a": {"c": "1"}, "b": {"c": "1"}, "c": {"c": None}},
            invalidation_triggers=["new data"],
        )
        self.assertEqual(tie_receipt["baseline"]["ordering_with_ties"], [["a", "b"]])
        self.assertIsNone(tie_receipt["baseline"]["scores"]["c"])
        self.assertEqual(tie_receipt["baseline"]["missing_inputs"], {"c": ["c"]})


class TestCreationStage(unittest.TestCase):
    def test_req023_typed_blocks_and_publication_always_false(self) -> None:
        # stages-group-b/REQ-023
        self.assertEqual(
            COMPOSITION_BLOCK_KINDS,
            {"cited_fact", "quote", "derived_figure", "author_thesis", "open_question"},
        )
        bib = [{"id": "src-1", "title": "Spec"}]
        blocks = [
            {"kind": "cited_fact", "text": "WAL mode enables concurrent reads.", "citations": ["src-1"]},
            {"kind": "quote", "text": "Explicit is better than implicit.", "source": "PEP 20"},
            {"kind": "derived_figure", "text": "Throughput rose 3.2x", "run_id": "run-9", "formula": "320/100"},
            {"kind": "author_thesis", "text": "Stage facades simplify auditing."},
            {"kind": "open_question", "text": "Should snapshots expire after 90 days?"},
        ]
        conn = _conn(self)
        stage = CreationStage(
            conn,
            now=lambda: 4000,
            build_adapters={"static_site": lambda state: {"html": state["markdown"]}},
        )
        created = stage.create_project(
            "internal_eng",
            "cr-1",
            title="WAL Design Note",
            artifact_type="static_site",
            composition={"blocks": blocks},
            bibliography=bib,
            principal_id="alice",
        )
        self.assertFalse(created["publication_authorized"])
        self.assertFalse(created["artifact"]["publication_authorized"])
        self.assertTrue(created["thesis_separated"])

        exported = stage.export_project("internal_eng", created["project_id"], principal_id="alice")
        self.assertFalse(exported["publication_authorized"])
        self.assertIn("**[cited_fact]**", exported["authored_report_export"]["markdown"])

        built = stage.record_build("internal_eng", created["project_id"], "bld-1", principal_id="alice")
        self.assertEqual(built["status"], "built")
        self.assertFalse(built["publication_authorized"])
        self.assertFalse(built["receipt"]["publication_authorized"])

        # Caller trying to authorize publication fails closed.
        with self.assertRaises(StageError) as pub_err:
            stage.create_project(
                "internal_eng",
                "cr-forbidden",
                title="Try Publish",
                artifact_type="post",
                composition={"blocks": blocks},
                bibliography=bib,
                publication_authorized=True,
                principal_id="alice",
            )
        self.assertEqual(pub_err.exception.code, "publication_forbidden")

    def test_req023_rejects_bad_block_kinds_uncited_evidence_and_bad_reports(self) -> None:
        # stages-group-b/REQ-023
        with self.assertRaises(StageError) as bad_kind:
            validate_composition_blocks([{"kind": "opinion", "text": "nope"}])
        self.assertEqual(bad_kind.exception.code, "invalid_block_kind")

        for evidence_kind in ("cited_fact", "quote", "derived_figure"):
            with self.assertRaises(StageError) as uncited:
                validate_composition_blocks([{"kind": evidence_kind, "text": "missing source"}])
            self.assertEqual(uncited.exception.code, "uncited_evidence_block")

        with self.assertRaises(StageError) as unknown_cite:
            validate_composition_blocks(
                [{"kind": "cited_fact", "text": "x", "citations": ["missing"]}],
                bibliography=[{"id": "src-1"}],
            )
        self.assertEqual(unknown_cite.exception.code, "unknown_citation")

        # Valid authored report converts cleanly to typed composition blocks.
        report: dict[str, Any] = {
            "title": "Audit Report",
            "snapshot": {"rev": 1},
            "bibliography": [{"id": "b1", "label": "Primary Log"}],
            "sections": [
                {
                    "id": "sec-1",
                    "assertions": [
                        {"id": "a1", "text": "Zero errors observed.", "kind": "sourced", "dependencies": [], "citations": ["b1"]},
                        {"id": "a2", "text": "We should keep monitoring.", "kind": "commentary", "dependencies": ["a1"], "citations": []},
                    ],
                }
            ],
            "limitations": ["Observed on staging only"],
        }
        validated = validate_authored_report(report)
        self.assertFalse(validated["publication_authorized"])
        comp = authored_report_to_composition(report)
        self.assertEqual([b["kind"] for b in comp["blocks"]], ["cited_fact", "author_thesis"])
        self.assertFalse(comp["publication_authorized"])

        # Cyclic dependencies are rejected.
        cyclic = {
            **report,
            "sections": [
                {
                    "id": "sec-1",
                    "assertions": [
                        {"id": "a1", "text": "One", "kind": "commentary", "dependencies": ["a2"], "citations": []},
                        {"id": "a2", "text": "Two", "kind": "commentary", "dependencies": ["a1"], "citations": []},
                    ],
                }
            ],
        }
        with self.assertRaises(StageError):
            validate_authored_report(cyclic)


class TestExternalizationStage(unittest.TestCase):
    def test_req024_promote_and_record_run_emit_bundle_hashes_and_no_publish(self) -> None:
        # stages-group-b/REQ-024
        prob_conn = _conn(self)
        prob = ProblemSolvingStage(prob_conn, now=lambda: 5000)
        p1 = prob.start_session(
            "internal_eng",
            "p-ext",
            symptom="stale cache",
            environment="linux",
            urgency="low",
            success_check="cache hit rate > 90%",
            principal_id="alice",
        )
        p2 = prob.record_step(
            "internal_eng",
            p1["session_id"],
            "cmd-ok",
            expected_revision=1,
            kind="verification",
            summary="Flush restored hit rate",
            observation="hit rate 96%",
            passed=True,
            references=[{"kind": "evidence", "id": "ev-cache"}],
            principal_id="alice",
        )

        ext_conn = _conn(self)
        ext = ExternalizationStage(ext_conn, now=lambda: 6000)
        playbook = ext.promote_problem(
            "internal_eng",
            p2,
            "pb-1",
            title="Cache Flush Runbook",
            prerequisites=["Read metrics access"],
            environment="prod-linux",
            steps=[{"id": "s1", "instruction": "Flush redis prefix", "verification": "hit rate > 90%"}],
            verification="hit rate 96%",
            source_rationale="Verified incident fix",
            principal_id="alice",
        )
        self.assertIn("release_bundle", playbook)
        self.assertTrue(playbook["artifact_hash"])
        self.assertEqual(len(playbook["build_hashes"]), 2)
        self.assertEqual(playbook["build_hashes"][0], playbook["build_hashes"][1])
        self.assertEqual(playbook["artifact_hash"], playbook["build_hashes"][0])
        self.assertTrue(playbook["reproducible_build_verified"])
        self.assertFalse(playbook["publication_authorized"])
        self.assertFalse(playbook["release_bundle"]["publication_authorized"])
        self.assertFalse(playbook["artifact"]["publication_authorized"])

        # Record a playbook run with PII scrubbing enabled.
        run = ext.record_run(
            "internal_eng",
            playbook["playbook_id"],
            "run-1",
            step_results=[
                {
                    "step_id": "s1",
                    "status": "passed",
                    "output": "Contact alice@example.com or 10.20.30.40 with token Bearer abcdef123456",
                }
            ],
            apply_pii_scrub=True,
            public_garden=True,
            principal_id="alice",
        )
        self.assertTrue(run["pii_scrubbed"])
        self.assertFalse(run["publication_authorized"])
        self.assertNotIn("alice@example.com", run["step_results"][0]["output"])
        self.assertNotIn("10.20.30.40", run["step_results"][0]["output"])
        self.assertNotIn("abcdef123456", run["step_results"][0]["output"])
        self.assertIn("release_bundle", run)
        self.assertTrue(run["artifact_hash"])
        self.assertEqual(len(run["build_hashes"]), 2)
        self.assertEqual(run["build_hashes"][0], run["build_hashes"][1])

    def test_req024_rejects_unverified_nonreproducible_and_publication_true(self) -> None:
        # stages-group-b/REQ-024
        ext = ExternalizationStage(_conn(self), now=lambda: 7000)
        with self.assertRaises(StageError) as unver:
            ext.promote_problem(
                "internal_eng",
                {"mode": "Problem-Solving", "status": "active", "data": {"verified": False}},
                "pb-bad",
                title="Unverified",
                prerequisites=[],
                environment="linux",
                steps=[{"instruction": "do x", "verification": "check x"}],
                verification="none",
                source_rationale="none",
                principal_id="alice",
            )
        self.assertEqual(unver.exception.code, "unverified_problem")

        # Divergent double-build fails closed.
        counter = {"n": 0}

        def nondet_builder() -> dict[str, int]:
            counter["n"] += 1
            return {"build": counter["n"]}

        with self.assertRaises(StageError) as nonrepro:
            build_release_bundle(
                source_kind="playbook",
                source_id="pb:1",
                source_revision=1,
                payload={"ok": True},
                builder=nondet_builder,
            )
        self.assertEqual(nonrepro.exception.code, "non_reproducible_build")

        # publication_authorized=True rejected.
        with self.assertRaises(StageError) as pub:
            build_release_bundle(
                source_kind="playbook",
                source_id="pb:1",
                source_revision=1,
                payload={"ok": True},
                publication_authorized=True,
            )
        self.assertEqual(pub.exception.code, "publication_forbidden")

        scrubbed, count = scrub_pii({"ssn": "123-45-6789", "phone": "555-123-4567", "key": "sk-1234567890abcd"})
        self.assertGreaterEqual(count, 3)
        self.assertEqual(scrubbed["ssn"], "[REDACTED_SSN]")
        self.assertEqual(scrubbed["phone"], "[REDACTED_PHONE]")
        self.assertEqual(scrubbed["key"], "[REDACTED_SECRET]")


if __name__ == "__main__":
    unittest.main()

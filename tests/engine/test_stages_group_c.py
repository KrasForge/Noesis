"""Unit and regression tests for packaged stage facades Group C (Modes 8-10).

Covers NOESIS-3205 requirements:
- stages-group-c/REQ-025 (Internalization: answer masking & FSRS back-pointers)
- stages-group-c/REQ-026 (Iteration: semantic_diff, citations_lock_refreshed, unresolved_drift_count)
- stages-group-c/REQ-027 (Maintenance: preview_hash guard, inbox_queue_cleared, doctor_exit_code)
"""

from __future__ import annotations

import ast
import sqlite3
import sys
import unittest
from pathlib import Path
from typing import Any

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from noesis.errors import NoesisError  # noqa: E402
from noesis.stages import (  # noqa: E402
    STAGE_FACADE_MODES,
    InternalizationStage,
    IterationStage,
    MaintenanceStage,
    compute_doctor_status,
    compute_semantic_diff,
    count_unresolved_drift,
    preview_hash,
    refresh_citations_lock,
    verify_practice_export,
)

USER_SCOPES = frozenset({"knowledge:read", "knowledge:intake:write"})
OPERATOR_SCOPES = frozenset({"knowledge:read", "knowledge:intake:write", "operator"})
DELETE_SCOPES = frozenset(
    {"knowledge:read", "knowledge:intake:write", "knowledge:maintenance:admin", "knowledge:retention:execute"}
)


class _Clock:
    def __init__(self, start: int = 1_700_000_000_000) -> None:
        self.value = start

    def __call__(self) -> int:
        self.value += 1000
        return self.value


def _sqlite_conn(*, autocommit: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", isolation_level=None if autocommit else "")
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _sample_card(
    card_id: str = "c1",
    *,
    source_id: str | None = "src-001",
    bundle_sha256: str | None = None,
    references: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    card: dict[str, Any] = {
        "id": card_id,
        "kind": "recall",
        "prompt": "What does CAS prevent?",
        "answer": "Lost updates from concurrent writers.",
        "mastery_criterion": "Explain compare-and-swap revision check unaided.",
        "references": references if references is not None else [],
    }
    if source_id is not None:
        card["source_id"] = source_id
    if bundle_sha256 is not None:
        card["bundle_sha256"] = bundle_sha256
    return card


class TestPackaging(unittest.TestCase):
    def test_pure_packaged_no_legacy_imports(self) -> None:
        self.assertEqual(STAGE_FACADE_MODES, {"internalization": 8, "iteration": 9, "maintenance": 10})
        stages_dir = SRC_ROOT / "noesis" / "stages"
        forbidden = {"duckdb", "jsonschema", "src"}
        for path in sorted(stages_dir.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden, f"{path.name}: {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    self.assertNotIn(node.module.split(".")[0], forbidden, f"{path.name}: {node.module}")


class TestInternalizationStage(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = _sqlite_conn()
        self.clock = _Clock()
        self.stage = InternalizationStage(self.conn, now=self.clock)

    def tearDown(self) -> None:
        self.conn.close()

    def test_attempt_phase_masks_answer_until_reveal_then_assess(self) -> None:
        # stages-group-c/REQ-025
        pack = self.stage.practice.create_pack(
            "internal_eng",
            "pack-1",
            "Concurrency Basics",
            [_sample_card("c1", source_id="src-cas-1")],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        started = self.stage.practice.start_review(
            "internal_eng",
            pack["pack_id"],
            "c1",
            "rev-1",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertEqual(started["status"], "active")
        self.assertTrue(started["answer_masked"])
        self.assertNotIn("answer", started)
        self.assertNotIn("answer_status", started)

        # Cannot jump straight to reveal or assess before attempt.
        with self.assertRaises(NoesisError) as reveal_early:
            self.stage.practice.command_review(
                "internal_eng",
                started["review_id"],
                "cmd-early-reveal",
                1,
                "reveal",
                {},
                principal_id="alice",
                scopes=USER_SCOPES,
            )
        self.assertEqual(reveal_early.exception.code, "invalid_status")

        with self.assertRaises(NoesisError) as assess_early:
            self.stage.practice.command_review(
                "internal_eng",
                started["review_id"],
                "cmd-early-assess",
                1,
                "assess",
                {"passed": True, "notes": "skipped"},
                principal_id="alice",
                scopes=USER_SCOPES,
            )
        self.assertEqual(assess_early.exception.code, "invalid_status")

        attempted = self.stage.practice.command_review(
            "internal_eng",
            started["review_id"],
            "cmd-attempt",
            1,
            "attempt",
            {"answer": "Stops stale overwrites", "assisted": False},
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertEqual(attempted["status"], "attempted")
        self.assertTrue(attempted["answer_masked"])
        self.assertNotIn("answer", attempted)
        self.assertNotIn("answer_status", attempted)

        # Inspecting and idempotently replaying attempt MUST continue masking the answer.
        inspected = self.stage.practice.inspect_review(
            "internal_eng",
            started["review_id"],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertNotIn("answer", inspected)
        self.assertTrue(inspected["answer_masked"])

        replayed = self.stage.practice.command_review(
            "internal_eng",
            started["review_id"],
            "cmd-attempt",
            1,
            "attempt",
            {"answer": "Stops stale overwrites", "assisted": False},
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertTrue(replayed["idempotent"])
        self.assertNotIn("answer", replayed)

        # Cannot assess directly from attempted phase.
        with self.assertRaises(NoesisError) as assess_before_reveal:
            self.stage.practice.command_review(
                "internal_eng",
                started["review_id"],
                "cmd-assess-early",
                2,
                "assess",
                {"passed": True, "notes": "not revealed"},
                principal_id="alice",
                scopes=USER_SCOPES,
            )
        self.assertEqual(assess_before_reveal.exception.code, "invalid_status")

        revealed = self.stage.practice.command_review(
            "internal_eng",
            started["review_id"],
            "cmd-reveal",
            2,
            "reveal",
            {},
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertEqual(revealed["status"], "revealed")
        self.assertFalse(revealed["answer_masked"])
        self.assertEqual(revealed["answer"], "Lost updates from concurrent writers.")
        self.assertEqual(revealed["answer_status"], "authored")

        assessed = self.stage.practice.command_review(
            "internal_eng",
            started["review_id"],
            "cmd-assess",
            3,
            "assess",
            {"passed": True, "notes": "Matched core concept"},
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertEqual(assessed["status"], "assessed")
        self.assertFalse(assessed["answer_masked"])
        self.assertEqual(assessed["answer"], "Lost updates from concurrent writers.")
        self.assertEqual(assessed["fsrs"]["self_reported_unassisted_passes"], 1)
        self.assertEqual(assessed["fsrs"]["stage"], 1)

    def test_export_fsrs_cards_requires_source_id_or_bundle_sha256(self) -> None:
        # stages-group-c/REQ-025
        pack = self.stage.practice.create_pack(
            "internal_eng",
            "pack-backptr",
            "Back-Pointer Pack",
            [
                _sample_card("c-src", source_id="source-42"),
                _sample_card("c-bundle", source_id=None, bundle_sha256="b" * 64),
                _sample_card(
                    "c-ref",
                    source_id=None,
                    bundle_sha256=None,
                    references=[{"source_id": "ref-source-99"}],
                ),
            ],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        bundle = self.stage.practice.export_pack(
            "internal_eng",
            pack["pack_id"],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        check = verify_practice_export(bundle)
        self.assertTrue(check["valid"], check)
        self.assertEqual(check["fsrs_card_count"], 3)
        cards = {c["card_id"]: c for c in bundle["fsrs_cards"]}
        self.assertEqual(cards["c-src"]["source_id"], "source-42")
        self.assertEqual(cards["c-bundle"]["bundle_sha256"], "b" * 64)
        self.assertEqual(cards["c-ref"]["source_id"], "ref-source-99")

        # Exit-gate artifact shape matches IntakeLedger expectations.
        artifact = self.stage.exit_gate_artifact(
            "internal_eng",
            pack["pack_id"],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertEqual(len(artifact["fsrs_cards"]), 3)
        self.assertEqual(artifact["export_sha256"], bundle["sha256"])

        # Pack with a card lacking both source_id and bundle_sha256 MUST fail export.
        orphan_pack = self.stage.practice.create_pack(
            "internal_eng",
            "pack-orphan",
            "Orphan Pack",
            [_sample_card("c-orphan", source_id=None, bundle_sha256=None, references=[{"citation": "loose note"}])],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        with self.assertRaises(NoesisError) as export_err:
            self.stage.practice.export_pack(
                "internal_eng",
                orphan_pack["pack_id"],
                principal_id="alice",
                scopes=USER_SCOPES,
            )
        self.assertEqual(export_err.exception.code, "missing_back_pointer")

        # verify_practice_export rejects tampered export whose fsrs_card lacks back-pointers.
        from noesis.stages._common import digest

        bad_payload = {
            k: v for k, v in bundle.items() if k not in {"sha256", "exported_at_ms"}
        }
        bad_payload["fsrs_cards"] = [{k: v for k, v in bad_payload["fsrs_cards"][0].items() if k != "source_id"}]
        bad_bundle = {**bad_payload, "sha256": digest(bad_payload), "exported_at_ms": bundle["exported_at_ms"]}
        bad_check = verify_practice_export(bad_bundle)
        self.assertFalse(bad_check["valid"])
        self.assertIn("back-pointer", bad_check["reason"])

    def test_drafts_and_skills_support_backpointers_and_basis_separation(self) -> None:
        # stages-group-c/REQ-025
        drafts = self.stage.drafts.build(
            [{"id": "d1", "question": "Q1?", "claim": "A1.", "source_id": "src-d1"}],
            bundle_sha256="a" * 64,
        )
        self.assertEqual(drafts["count"], 1)
        pack = self.stage.practice.create_pack(
            "internal_eng",
            "pack-from-draft",
            "Draft Pack",
            drafts["cards"],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        exported = self.stage.practice.export_fsrs_cards(
            "internal_eng",
            pack["pack_id"],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertEqual(exported[0]["source_id"], "src-d1")
        self.assertEqual(exported[0]["bundle_sha256"], "a" * 64)

        skill = self.stage.skills.create(
            "internal_eng",
            "skill-1",
            "WAL Debugging",
            "Diagnose WAL checkpoints",
            linked_card_ids=["d1"],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.stage.skills.record_assessment(
            "internal_eng",
            skill["skill_id"],
            "a1",
            passed=True,
            basis="self_reported_unaided_recall",
            notes="Recalled cleanly",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.stage.skills.record_assessment(
            "internal_eng",
            skill["skill_id"],
            "a2",
            passed=True,
            basis="observed_procedure",
            notes="Verified on staging",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        ev = self.stage.skills.evidence("internal_eng", skill["skill_id"], principal_id="alice", scopes=USER_SCOPES)
        self.assertEqual(ev["total"], 2)
        self.assertIn("self_reported_unaided_recall", ev["evidence_by_basis"])
        self.assertIn("observed_procedure", ev["evidence_by_basis"])

    def test_revision_conflict_and_owner_isolation(self) -> None:
        pack = self.stage.practice.create_pack(
            "internal_eng",
            "pack-auth",
            "Auth Pack",
            [_sample_card("c1", source_id="s1")],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        with self.assertRaises(NoesisError) as unauth:
            self.stage.practice.inspect_pack(
                "internal_eng",
                pack["pack_id"],
                principal_id="bob",
                scopes=USER_SCOPES,
            )
        self.assertEqual(unauth.exception.code, "unauthorized")

        self.stage.practice.revise_pack(
            "internal_eng",
            pack["pack_id"],
            "rev-pack-2",
            1,
            [_sample_card("c1", source_id="s1"), _sample_card("c2", source_id="s2")],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        with self.assertRaises(NoesisError) as conflict:
            self.stage.practice.revise_pack(
                "internal_eng",
                pack["pack_id"],
                "rev-pack-stale",
                1,
                [_sample_card("c3", source_id="s3")],
                principal_id="alice",
                scopes=USER_SCOPES,
            )
        self.assertEqual(conflict.exception.code, "revision_conflict")


class TestIterationStage(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = _sqlite_conn(autocommit=True)
        self.clock = _Clock()
        self.stage = IterationStage(self.conn, now=self.clock)

    def tearDown(self) -> None:
        self.conn.close()

    def test_accept_playbook_revision_computes_diff_lock_and_drift(self) -> None:
        # stages-group-c/REQ-026
        base = {
            "title": "Incident Triage",
            "steps": [{"id": "s1", "action": "Check logs"}, {"id": "s2", "action": "Notify lead"}],
            "citations": [{"id": "cit-1", "sha256": "1111", "status": "drifted"}],
        }
        started = self.stage.store.start_playbook(
            "internal_eng",
            "iter-1",
            playbook_id="pb-triage",
            base_content=base,
            stability_criteria="Zero drift across two dry runs",
            principal_id="alice",
            scopes=USER_SCOPES,
            drift_items=[{"id": "drift-a", "status": "open"}],
        )
        self.assertEqual(started["unresolved_drift_count"], 2)  # drift-a + drifted cit-1

        # Accept without proposal fails.
        with self.assertRaises(NoesisError) as no_prop:
            self.stage.store.accept(
                "internal_eng",
                "iter-1",
                "acc-early",
                expected_revision=1,
                principal_id="alice",
                scopes=USER_SCOPES,
            )
        self.assertEqual(no_prop.exception.code, "proposal_required")

        # Stability before accept fails.
        with self.assertRaises(NoesisError) as no_acc:
            self.stage.store.review_stability(
                "internal_eng",
                "iter-1",
                "stab-early",
                expected_revision=1,
                stable=True,
                observation="too early",
                principal_id="alice",
                scopes=USER_SCOPES,
            )
        self.assertEqual(no_acc.exception.code, "revision_required")

        proposed = {
            "title": "Incident Triage v2",
            "steps": [
                {"id": "s1", "action": "Check structured logs"},
                {"id": "s3", "action": "Capture snapshot"},
            ],
            "citations": [{"id": "cit-1", "sha256": "2222", "status": "ok"}, {"id": "cit-2", "sha256": "3333"}],
            "owner_team": "platform",
        }
        self.stage.store.propose(
            "internal_eng",
            "iter-1",
            "prop-1",
            expected_revision=1,
            proposed_content=proposed,
            rationale="Update log step and resolve drifted citation",
            principal_id="alice",
            scopes=USER_SCOPES,
        )

        accepted = self.stage.store.accept(
            "internal_eng",
            "iter-1",
            "acc-1",
            expected_revision=2,
            principal_id="alice",
            scopes=USER_SCOPES,
            drift_items=[{"id": "drift-a", "status": "open"}],
        )
        self.assertEqual(accepted["accepted_revision"], 3)
        self.assertTrue(accepted["citations_lock_refreshed"])
        self.assertNotEqual(accepted["citations_lock_sha256"], started["citations_lock_sha256"])
        self.assertTrue(accepted["citations_lock"]["changed"])
        self.assertEqual(accepted["unresolved_drift_count"], 1)  # cit-1 fixed, drift-a still open

        sem_diff = accepted["semantic_diff"]
        self.assertTrue(sem_diff["has_changes"])
        self.assertEqual(sem_diff["added_fields"], ["owner_team"])
        self.assertEqual(sem_diff["added_citations"], ["cit-2"])
        self.assertEqual(sem_diff["step_changes"]["added"], ["s3"])
        self.assertEqual(sem_diff["step_changes"]["removed"], ["s2"])
        self.assertEqual(sem_diff["step_changes"]["modified"], ["s1"])
        self.assertTrue(sem_diff["unified_diff"])

        # Idempotent replay of accept returns identical snapshot without bumping revision.
        replay = self.stage.store.accept(
            "internal_eng",
            "iter-1",
            "acc-1",
            expected_revision=2,
            principal_id="alice",
            scopes=USER_SCOPES,
            drift_items=[{"id": "drift-a", "status": "open"}],
        )
        self.assertTrue(replay["idempotent"])
        self.assertEqual(replay["revision"], 3)

        # Evaluate stability with remaining drift -> unstable, still refreshes lock & diff.
        stab_1 = self.stage.store.review_stability(
            "internal_eng",
            "iter-1",
            "stab-1",
            expected_revision=3,
            stable=True,
            observation="Run 1 completed with one open drift item",
            principal_id="alice",
            scopes=USER_SCOPES,
            citations=[
                {"id": "cit-1", "sha256": "2222", "status": "ok"},
                {"id": "cit-2", "sha256": "4444", "status": "drifted"},
            ],
            drift_items=[{"id": "drift-a", "status": "resolved"}],
        )
        self.assertTrue(stab_1["citations_lock_refreshed"])
        self.assertEqual(stab_1["unresolved_drift_count"], 1)  # cit-2 drifted
        self.assertEqual(stab_1["status"], "unstable")
        self.assertEqual(stab_1["semantic_diff"]["diff_sha256"], sem_diff["diff_sha256"])

        # Evaluate stability with all drift resolved -> stable, exit gate ready.
        stab_2 = self.stage.store.review_stability(
            "internal_eng",
            "iter-1",
            "stab-2",
            expected_revision=4,
            stable=True,
            observation="Run 2 verified clean with zero drift",
            principal_id="alice",
            scopes=USER_SCOPES,
            citations=[
                {"id": "cit-1", "sha256": "2222", "status": "ok"},
                {"id": "cit-2", "sha256": "5555", "status": "ok"},
            ],
            drift_items=[{"id": "drift-a", "resolved": True}],
        )
        self.assertTrue(stab_2["citations_lock_refreshed"])
        self.assertEqual(stab_2["unresolved_drift_count"], 0)
        self.assertEqual(stab_2["status"], "stable")

        artifact = self.stage.exit_gate_artifact(
            "internal_eng",
            "iter-1",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertTrue(artifact["semantic_diff"]["has_changes"])
        self.assertTrue(artifact["citations_lock_refreshed"])
        self.assertEqual(artifact["unresolved_drift_count"], 0)

    def test_pure_diff_lock_and_drift_helpers(self) -> None:
        # stages-group-c/REQ-026
        same = compute_semantic_diff({"a": 1}, {"a": 1})
        self.assertFalse(same["has_changes"])
        self.assertEqual(same["summary"], "no changes")

        lock1 = refresh_citations_lock(["c1", "c2"])
        lock2 = refresh_citations_lock(["c2", "c1"], previous_lock_sha256=lock1["citations_lock_sha256"])
        self.assertFalse(lock2["changed"])
        self.assertTrue(lock2["citations_lock_refreshed"])

        self.assertEqual(
            count_unresolved_drift(
                [{"id": "c1", "status": "resolved"}, {"id": "d2", "status": "open"}],
                {"drifted_citations": ["c1", "c3"]},
            ),
            2,  # d2 + c3; c1 is resolved
        )


class TestMaintenanceStage(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = _sqlite_conn()
        self.clock = _Clock()
        self.stage = MaintenanceStage(self.conn, now=self.clock)

    def tearDown(self) -> None:
        self.conn.close()

    def test_repair_archive_delete_require_preview_hash_clear_queue_and_record_doctors(self) -> None:
        # stages-group-c/REQ-027
        self.stage.store.register_target(
            "internal_eng",
            "proj-repair",
            kind="research_project",
            status="active",
            source_pin="rev-1",
            latest_source_rev="rev-2",
            in_inbox_queue=True,
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.stage.store.register_target(
            "internal_eng",
            "proj-archive",
            kind="research_project",
            status="stale",
            in_inbox_queue=True,
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.stage.store.register_target(
            "internal_eng",
            "obj-delete",
            kind="retention_object",
            status="expired",
            retained=True,
            in_inbox_queue=True,
            principal_id="alice",
            scopes=USER_SCOPES,
        )

        session = self.stage.store.start(
            "internal_eng",
            "maint-1",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertEqual(len(session["findings"]), 3)
        self.assertEqual(session["remaining_queue_items"], 3)
        self.assertFalse(session["inbox_queue_cleared"])

        by_target = {f["target"]["id"]: f["id"] for f in session["findings"]}

        # 1. Mismatched preview hash rejects repair with zero mutation.
        repair_preview = self.stage.store.preview_impact(
            "internal_eng",
            "maint-1",
            by_target["proj-repair"],
            "repair",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        with self.assertRaises(NoesisError) as bad_hash:
            self.stage.store.execute(
                "internal_eng",
                "maint-1",
                "exec-bad-hash",
                expected_revision=1,
                finding_id=by_target["proj-repair"],
                action="repair",
                reviewed_preview_hash="0" * 64,
                principal_id="alice",
                scopes=USER_SCOPES,
                noesis_doctor=lambda: 0,
                metron_doctor=lambda: 0,
            )
        self.assertEqual(bad_hash.exception.code, "impact_changed")

        # Stale preview after target mutation (new dependent added) also rejects.
        self.stage.store.register_target(
            "internal_eng",
            "proj-repair",
            kind="research_project",
            status="active",
            source_pin="rev-1",
            latest_source_rev="rev-2",
            dependents=["dep-x"],
            in_inbox_queue=True,
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        with self.assertRaises(NoesisError) as stale_hash:
            self.stage.store.execute(
                "internal_eng",
                "maint-1",
                "exec-stale-hash",
                expected_revision=1,
                finding_id=by_target["proj-repair"],
                action="repair",
                reviewed_preview_hash=repair_preview["preview_hash"],
                principal_id="alice",
                scopes=USER_SCOPES,
                noesis_doctor=lambda: 0,
                metron_doctor=lambda: 0,
            )
        self.assertEqual(stale_hash.exception.code, "impact_changed")

        # Re-preview and execute repair (queue still has 2 remaining items).
        fresh_repair_preview = self.stage.store.preview_impact(
            "internal_eng",
            "maint-1",
            by_target["proj-repair"],
            "repair",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        repaired = self.stage.store.execute(
            "internal_eng",
            "maint-1",
            "exec-repair",
            expected_revision=1,
            finding_id=by_target["proj-repair"],
            action="repair",
            reviewed_preview_hash=fresh_repair_preview["preview_hash"],
            principal_id="alice",
            scopes=USER_SCOPES,
            noesis_doctor=lambda: {"exit_code": 0},
            metron_doctor=lambda: {"exit_code": 2},
        )
        self.assertEqual(repaired["remaining_queue_items"], 2)
        self.assertFalse(repaired["inbox_queue_cleared"])
        self.assertEqual(repaired["doctor_exit_code"], 2)
        self.assertEqual(repaired["noesis_doctor_exit_code"], 0)
        self.assertEqual(repaired["metron_doctor_exit_code"], 2)
        self.assertTrue(repaired["noesis_doctor_ok"])
        self.assertFalse(repaired["metron_doctor_ok"])
        self.assertEqual(repaired["maintenance_action"]["new_target_status"], "active")

        # Idempotent replay does not repeat mutation or fail on live preview mismatch.
        replayed = self.stage.store.execute(
            "internal_eng",
            "maint-1",
            "exec-repair",
            expected_revision=1,
            finding_id=by_target["proj-repair"],
            action="repair",
            reviewed_preview_hash=fresh_repair_preview["preview_hash"],
            principal_id="alice",
            scopes=USER_SCOPES,
            noesis_doctor=lambda: 0,
            metron_doctor=lambda: 0,
        )
        self.assertTrue(replayed["idempotent"])
        self.assertEqual(replayed["revision"], 2)

        # 2. Execute archive (queue drops to 1 remaining item).
        archive_preview = self.stage.store.preview_impact(
            "internal_eng",
            "maint-1",
            by_target["proj-archive"],
            "archive",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        archived = self.stage.store.execute(
            "internal_eng",
            "maint-1",
            "exec-archive",
            expected_revision=2,
            finding_id=by_target["proj-archive"],
            action="archive",
            reviewed_preview_hash=archive_preview["preview_hash"],
            principal_id="alice",
            scopes=USER_SCOPES,
            noesis_doctor=lambda: 1,
            metron_doctor=lambda: 0,
        )
        self.assertEqual(archived["remaining_queue_items"], 1)
        self.assertFalse(archived["inbox_queue_cleared"])
        self.assertEqual(archived["doctor_exit_code"], 1)
        self.assertEqual(archived["maintenance_action"]["new_target_status"], "archived")

        # 3. Delete requires confirm_delete=True and retention delete scopes.
        delete_preview = self.stage.store.preview_impact(
            "internal_eng",
            "maint-1",
            by_target["obj-delete"],
            "delete",
            principal_id="alice",
            scopes=DELETE_SCOPES,
        )
        with self.assertRaises(NoesisError) as no_confirm:
            self.stage.store.execute(
                "internal_eng",
                "maint-1",
                "exec-del-noconfirm",
                expected_revision=3,
                finding_id=by_target["obj-delete"],
                action="delete",
                reviewed_preview_hash=delete_preview["preview_hash"],
                confirm_delete=False,
                principal_id="alice",
                scopes=DELETE_SCOPES,
                noesis_doctor=lambda: 0,
                metron_doctor=lambda: 0,
            )
        self.assertEqual(no_confirm.exception.code, "delete_confirmation_required")

        with self.assertRaises(NoesisError) as no_scope:
            self.stage.store.execute(
                "internal_eng",
                "maint-1",
                "exec-del-noscope",
                expected_revision=3,
                finding_id=by_target["obj-delete"],
                action="delete",
                reviewed_preview_hash=delete_preview["preview_hash"],
                confirm_delete=True,
                principal_id="alice",
                scopes=USER_SCOPES,
                noesis_doctor=lambda: 0,
                metron_doctor=lambda: 0,
            )
        self.assertEqual(no_scope.exception.code, "unauthorized")

        # Delete last queued item with healthy doctors -> queue cleared, doctor_exit_code == 0!
        deleted = self.stage.store.execute(
            "internal_eng",
            "maint-1",
            "exec-delete",
            expected_revision=3,
            finding_id=by_target["obj-delete"],
            action="delete",
            reviewed_preview_hash=delete_preview["preview_hash"],
            confirm_delete=True,
            principal_id="alice",
            scopes=DELETE_SCOPES,
            noesis_doctor=lambda: 0,
            metron_doctor=lambda: 0,
        )
        self.assertEqual(deleted["remaining_queue_items"], 0)
        self.assertTrue(deleted["inbox_queue_cleared"])
        self.assertEqual(deleted["doctor_exit_code"], 0)
        self.assertTrue(deleted["noesis_doctor_ok"])
        self.assertTrue(deleted["metron_doctor_ok"])
        self.assertEqual(deleted["maintenance_action"]["new_target_status"], "deleted")

        health = self.stage.store.assess_health(
            "internal_eng",
            "maint-1",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertTrue(health["healthy"])

        artifact = self.stage.exit_gate_artifact(
            "internal_eng",
            "maint-1",
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        self.assertTrue(artifact["inbox_queue_cleared"])
        self.assertEqual(artifact["remaining_queue_items"], 0)
        self.assertEqual(artifact["doctor_exit_code"], 0)

    def test_delete_blocked_by_hold_and_missing_doctor_fails_cleanly(self) -> None:
        # stages-group-c/REQ-027
        self.stage.store.register_target(
            "internal_eng",
            "obj-held",
            kind="retention_object",
            status="expired",
            retained=True,
            holds=["legal-hold-1"],
            principal_id="alice",
            scopes=USER_SCOPES,
        )
        session = self.stage.store.start("internal_eng", "maint-hold", principal_id="alice", scopes=USER_SCOPES)
        fid = session["findings"][0]["id"]
        preview = self.stage.store.preview_impact(
            "internal_eng", "maint-hold", fid, "delete", principal_id="alice", scopes=DELETE_SCOPES
        )
        self.assertFalse(preview["allowed"])
        with self.assertRaises(NoesisError) as blocked:
            self.stage.store.execute(
                "internal_eng",
                "maint-hold",
                "exec-held",
                expected_revision=1,
                finding_id=fid,
                action="delete",
                reviewed_preview_hash=preview["preview_hash"],
                confirm_delete=True,
                principal_id="alice",
                scopes=DELETE_SCOPES,
                noesis_doctor=0,
                metron_doctor=0,
            )
        self.assertEqual(blocked.exception.code, "retention_blocked")

        # Missing doctor runners fail cleanly before mutating target.
        self.stage.store.register_target(
            "internal_eng",
            "job-1",
            kind="maintenance_job",
            status="failed",
            principal_id="alice",
            scopes=OPERATOR_SCOPES,
        )
        s2 = self.stage.store.start("internal_eng", "maint-nodoc", principal_id="alice", scopes=OPERATOR_SCOPES)
        jfid = s2["findings"][0]["id"]
        jp = self.stage.store.preview_impact(
            "internal_eng", "maint-nodoc", jfid, "refresh", principal_id="alice", scopes=OPERATOR_SCOPES
        )
        with self.assertRaises(NoesisError) as nodoc:
            self.stage.store.execute(
                "internal_eng",
                "maint-nodoc",
                "exec-nodoc",
                expected_revision=1,
                finding_id=jfid,
                action="refresh",
                reviewed_preview_hash=jp["preview_hash"],
                principal_id="alice",
                scopes=OPERATOR_SCOPES,
            )
        self.assertEqual(nodoc.exception.code, "doctor_unavailable")

        # Target status stayed 'failed' (no partial mutation).
        post_target = self.stage.store._load_target("internal_eng", "job-1")
        self.assertEqual(post_target["status"], "failed")

    def test_doctor_status_helpers_reject_bool_and_combine_nonzero(self) -> None:
        # stages-group-c/REQ-027
        ok = compute_doctor_status(0, 0)
        self.assertEqual(ok["doctor_exit_code"], 0)
        self.assertTrue(ok["noesis_doctor_ok"])
        self.assertTrue(ok["metron_doctor_ok"])

        m_fail = compute_doctor_status(0, 2)
        self.assertEqual(m_fail["doctor_exit_code"], 2)
        n_fail = compute_doctor_status(3, 2)
        self.assertEqual(n_fail["doctor_exit_code"], 3)

        with self.assertRaises(NoesisError):
            compute_doctor_status(True, 0)

        self.assertEqual(preview_hash({"a": 1, "preview_hash": "x"}), preview_hash({"a": 1, "preview_hash": "y"}))


if __name__ == "__main__":
    unittest.main()

"""Regression tests for control_state.sqlite WAL migration, idempotency, and revision locking."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from noesis.control import Control, command_intake_mode, start_intake_mode
from noesis.errors import NoesisError


def _count(control: Control, table: str, where: str = "", params: tuple = ()) -> int:
    sql = f"SELECT COUNT(*) AS n FROM {table}"
    if where:
        sql += f" WHERE {where}"
    return int(control.rows(sql, params)[0]["n"])


# intake-ledger-wal/REQ-003
def test_schema_migration_extends_legacy_intake_sessions_and_enforces_limits(tmp_path: Path) -> None:
    db_path = tmp_path / "control_state.sqlite"
    legacy = sqlite3.connect(db_path)
    legacy.executescript(
        """
        CREATE TABLE intake_sessions (
          session_id TEXT PRIMARY KEY,
          mode TEXT NOT NULL,
          status TEXT NOT NULL,
          owner TEXT NOT NULL,
          intent TEXT NOT NULL,
          time_budget_min INTEGER NOT NULL,
          elapsed_min REAL NOT NULL,
          active_since TEXT,
          origin_session_id TEXT,
          decimal_packs TEXT NOT NULL,
          metadata TEXT NOT NULL,
          artifacts TEXT NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          revision INTEGER NOT NULL
        );
        INSERT INTO intake_sessions VALUES (
          'intake_legacy_1', 'awareness', 'active', 'alice', 'Legacy scan', 15, 0.0,
          '2027-01-01T00:00:00Z', NULL, '["d070_news_media"]', '{}', '{}',
          '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z', 1
        );
        """
    )
    legacy.commit()
    legacy.close()

    control = Control(db_path)
    try:
        cols = {str(r["name"]) for r in control.rows("PRAGMA table_info(intake_sessions)")}
        assert {
            "namespace",
            "request_key",
            "references_json",
            "workspace_links_json",
            "plugin_links_json",
            "artifacts",
        }.issubset(cols)
        assert control.rows("PRAGMA journal_mode")[0]["journal_mode"].lower() == "wal"

        migrated = control.intake.get("intake_legacy_1")
        assert migrated["namespace"] == "internal_eng"
        assert migrated["request_key"] is None
        assert migrated["references"] == []
        assert migrated["workspace_links"] == []
        assert migrated["plugin_links"] == []

        # Exact max limits succeed.
        ok = start_intake_mode(
            control,
            "awareness",
            intent="At boundary",
            references=[f"ref-{i}" for i in range(1000)],
            workspace_links=[f"ws-{i}" for i in range(20)],
            plugin_links=[f"pl-{i}" for i in range(20)],
        )
        assert ok["namespace"] == "internal_eng"
        assert len(ok["references"]) == 1000
        assert len(ok["workspace_links"]) == 20
        assert len(ok["plugin_links"]) == 20

        # Exceeding each cap fails closed.
        with pytest.raises(ValueError, match="references_limit_exceeded"):
            start_intake_mode(control, "awareness", references=[f"r-{i}" for i in range(1001)])
        with pytest.raises(ValueError, match="workspace_links_limit_exceeded"):
            start_intake_mode(control, "awareness", workspace_links=[f"w-{i}" for i in range(21)])
        with pytest.raises(ValueError, match="plugin_links_limit_exceeded"):
            start_intake_mode(control, "awareness", plugin_links=[f"p-{i}" for i in range(21)])
    finally:
        control.close()


# intake-ledger-wal/REQ-004
def test_start_idempotent_replay_returns_frozen_snapshot(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        first = start_intake_mode(
            control,
            "awareness",
            owner="alice",
            namespace="research",
            request_key="req-001",
            intent="Daily digest",
            references=["ref:1"],
        )
        assert first["idempotent"] is False
        assert first["revision"] == 1
        assert _count(control, "intake_sessions") == 1

        # Mutate the session after start; replay must still return the frozen initial snapshot.
        paused = command_intake_mode(control, first["session_id"], "pause", actor="alice", expected_revision=1)
        assert paused["status"] == "paused"
        assert paused["revision"] == 2

        replay = start_intake_mode(
            control,
            "awareness",
            owner="alice",
            namespace="research",
            request_key="req-001",
            intent="Daily digest",
            references=["ref:1"],
        )
        assert replay["idempotent"] is True
        assert replay["session_id"] == first["session_id"]
        assert replay["revision"] == 1
        assert replay["status"] == "active"
        assert _count(control, "intake_sessions") == 1
        assert _count(control, "intake_events", "session_id = ?", (first["session_id"],)) == 2
        assert _count(control, "intake_session_revisions", "session_id = ?", (first["session_id"],)) == 2

        # Different namespace or owner is a distinct idempotency key.
        other_ns = start_intake_mode(
            control,
            "awareness",
            owner="alice",
            namespace="internal_eng",
            request_key="req-001",
            intent="Daily digest",
            references=["ref:1"],
        )
        assert other_ns["session_id"] != first["session_id"]
        assert other_ns["idempotent"] is False
        assert _count(control, "intake_sessions") == 2
    finally:
        control.close()


# intake-ledger-wal/REQ-005
def test_start_idempotency_conflict_raises_without_mutation(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        first = start_intake_mode(
            control,
            "awareness",
            owner="alice",
            namespace="research",
            request_key="req-conflict",
            intent="Original intent",
        )
        events_before = _count(control, "intake_events")
        revs_before = _count(control, "intake_session_revisions")
        with pytest.raises(ValueError, match="idempotency_conflict"):
            start_intake_mode(
                control,
                "awareness",
                owner="alice",
                namespace="research",
                request_key="req-conflict",
                intent="Tampered intent",
            )
        assert _count(control, "intake_sessions") == 1
        assert _count(control, "intake_events") == events_before
        assert _count(control, "intake_session_revisions") == revs_before
        assert control.intake.get(first["session_id"])["intent"] == "Original intent"
    finally:
        control.close()


# intake-ledger-wal/REQ-006
def test_cas_expected_revision_records_commands_and_revisions(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        s = start_intake_mode(control, "deep_research", owner="bob", intent="CAS check")
        sid = s["session_id"]
        assert s["revision"] == 1

        r2 = command_intake_mode(control, sid, "pause", actor="bob", expected_revision=1)
        assert r2["revision"] == 2
        assert r2["status"] == "paused"

        r3 = control.intake.mutate_stage(
            sid,
            expected_revision=2,
            metadata={"stage": "collect"},
            references=["doc:1"],
            actor="bob",
        )
        assert r3["revision"] == 3
        assert r3["references"] == ["doc:1"]

        cmds = control.intake.commands(sid)
        assert [(c["action"], c["expected_revision"], c["new_revision"]) for c in cmds] == [
            ("pause", 1, 2),
            ("stage_mutation", 2, 3),
        ]
        revs = control.intake.revisions(sid)
        assert [r["revision"] for r in revs] == [1, 2, 3]
        assert revs[0]["status"] == "active"
        assert revs[1]["status"] == "paused"
        assert revs[2]["snapshot"]["references"] == ["doc:1"]
    finally:
        control.close()


# intake-ledger-wal/REQ-007
def test_expected_revision_mismatch_raises_without_rows(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        s = start_intake_mode(control, "awareness", owner="bob", intent="Conflict test")
        sid = s["session_id"]
        command_intake_mode(control, sid, "pause", actor="bob", expected_revision=1)

        events_before = _count(control, "intake_events", "session_id = ?", (sid,))
        revs_before = _count(control, "intake_session_revisions", "session_id = ?", (sid,))
        cmds_before = _count(control, "intake_commands", "session_id = ?", (sid,))

        with pytest.raises(ValueError, match="revision_conflict"):
            command_intake_mode(control, sid, "resume", actor="bob", expected_revision=1)
        with pytest.raises(ValueError, match="revision_conflict"):
            control.intake.mutate_stage(sid, expected_revision=99, note="stale")

        assert _count(control, "intake_events", "session_id = ?", (sid,)) == events_before
        assert _count(control, "intake_session_revisions", "session_id = ?", (sid,)) == revs_before
        assert _count(control, "intake_commands", "session_id = ?", (sid,)) == cmds_before
        assert control.intake.get(sid)["revision"] == 2
        assert control.intake.get(sid)["status"] == "paused"
    finally:
        control.close()


# intake-ledger-wal/REQ-008
def test_append_only_triggers_block_update_and_delete(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        s = start_intake_mode(control, "awareness", owner="carol", intent="Trigger check")
        command_intake_mode(control, s["session_id"], "pause", actor="carol", expected_revision=1)

        conn = sqlite3.connect(tmp_path / "control_state.sqlite")
        try:
            with pytest.raises(sqlite3.DatabaseError, match="intake events never change"):
                conn.execute("UPDATE intake_events SET action = 'tamper'")
            with pytest.raises(sqlite3.DatabaseError, match="intake events never change"):
                conn.execute("DELETE FROM intake_events")
            with pytest.raises(sqlite3.DatabaseError, match="intake session revisions never change"):
                conn.execute("UPDATE intake_session_revisions SET status = 'tamper'")
            with pytest.raises(sqlite3.DatabaseError, match="intake session revisions never change"):
                conn.execute("DELETE FROM intake_session_revisions")
            with pytest.raises(sqlite3.DatabaseError, match="intake commands never change"):
                conn.execute("UPDATE intake_commands SET action = 'tamper'")
            with pytest.raises(sqlite3.DatabaseError, match="intake commands never change"):
                conn.execute("DELETE FROM intake_commands")
        finally:
            conn.close()
    finally:
        control.close()


# intake-ledger-wal/REQ-009
def test_promote_pauses_parent_without_mutating_mode_or_budget(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        parent = start_intake_mode(control, "awareness", owner="dana", intent="Morning watch")
        pid = parent["session_id"]

        with pytest.raises(ValueError, match="revision_conflict"):
            command_intake_mode(
                control,
                pid,
                "promote",
                promote_to_mode="deep_research",
                expected_revision=5,
            )
        assert control.intake.get(pid)["status"] == "active"
        assert _count(control, "intake_sessions") == 1

        promoted = command_intake_mode(
            control,
            pid,
            "promote",
            promote_to_mode="deep_research",
            promote_intent="Deep dive",
            actor="dana",
            expected_revision=1,
        )
        assert promoted["promoted"] is True
        reloaded_parent = control.intake.get(pid)
        assert reloaded_parent["status"] == "paused"
        assert reloaded_parent["mode"] == "awareness"
        assert reloaded_parent["time_budget_min"] == 15
        assert reloaded_parent["revision"] == 2

        child = promoted["child_session"]
        assert child["origin_session_id"] == pid
        assert child["mode"] == "deep_research"
        assert child["status"] == "active"
    finally:
        control.close()


# intake-ledger-wal/REQ-010
def test_extend_rejects_awareness_and_max_minutes_cap(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        aw = start_intake_mode(control, "awareness", owner="eve", intent="15m cap")
        with pytest.raises(NoesisError) as exc_aw:
            command_intake_mode(control, aw["session_id"], "extend", extend_minutes=5, expected_revision=1)
        assert exc_aw.value.code == "budget_cap_exceeded"
        assert control.intake.get(aw["session_id"])["time_budget_min"] == 15

        ex = start_intake_mode(control, "exploration", owner="eve", intent="120m cap", time_budget_min=90)
        with pytest.raises(NoesisError) as exc_ex:
            command_intake_mode(control, ex["session_id"], "extend", extend_minutes=45, expected_revision=1)
        assert exc_ex.value.code == "budget_cap_exceeded"
        assert control.intake.get(ex["session_id"])["time_budget_min"] == 90
    finally:
        control.close()


# intake-ledger-wal/REQ-011
def test_complete_with_unmet_checks_stays_non_terminal_and_rolls_up_artifacts(tmp_path: Path) -> None:
    control = Control(tmp_path / "control_state.sqlite")
    try:
        s = start_intake_mode(control, "awareness", owner="frank", intent="Exit gate test")
        sid = s["session_id"]

        blocked = command_intake_mode(
            control,
            sid,
            "complete",
            artifact={"watermark_advanced": False, "promoted_items": ["a", "b", "c", "d"], "uncited_summaries": 2},
            expected_revision=1,
        )
        assert blocked["status"] == "active"
        assert blocked["exit_gate_passed"] is False
        codes = {c["code"] for c in blocked["unmet_checks"]}
        assert "awareness:watermark_not_advanced" in codes
        assert "awareness:promoted_items_must_be_0_to_3" in codes
        assert "awareness:uncited_summaries_forbidden" in codes
        assert blocked["artifacts"]["exit_gate"]["passed"] is False

        done = command_intake_mode(
            control,
            sid,
            "complete",
            artifact={"watermark_advanced": True, "promoted_items": ["a"], "uncited_summaries": 0},
            expected_revision=blocked["revision"],
        )
        assert done["status"] == "completed"
        assert done["exit_gate_passed"] is True
        assert done["unmet_checks"] == []
        assert done["artifacts"]["exit_gate"]["passed"] is True
    finally:
        control.close()

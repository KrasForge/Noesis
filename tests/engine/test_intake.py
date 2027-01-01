"""Tests for unified 10-mode Information Intake state machine (NOESIS-3201 / #3019)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from support import CLAIM, two_reports

from noesis.control import (
    MODE_SLUGS,
    MODES,
    Control,
    command_intake_mode,
    export_modulo_intake_handoff,
    normalize_mode,
    preflight_intake_mode,
    route_intake_mode,
    start_intake_mode,
    validate_exit_artifact,
)
from noesis.errors import NoesisError
from noesis.mcp.server import build


def refused(code: str, call, *args, **kwargs) -> None:
    with pytest.raises(NoesisError) as exc:
        call(*args, **kwargs)
    assert exc.value.code == code, exc.value


def test_all_ten_modes_defined_with_canonical_budgets() -> None:
    assert set(MODE_SLUGS) == {
        "awareness",
        "exploration",
        "deep_research",
        "decision_support",
        "problem_solving",
        "creation",
        "externalization",
        "internalization",
        "iteration",
        "maintenance",
    }
    assert MODES["awareness"].default_minutes == 15
    assert MODES["awareness"].max_minutes == 15
    assert MODES["awareness"].extendable is False
    assert (MODES["exploration"].min_minutes, MODES["exploration"].default_minutes, MODES["exploration"].max_minutes) == (60, 90, 120)
    assert MODES["deep_research"].default_minutes == 120
    assert MODES["deep_research"].max_minutes is None
    assert MODES["decision_support"].default_minutes == 60
    assert MODES["problem_solving"].default_minutes == 45
    assert MODES["creation"].default_minutes == 120
    assert MODES["externalization"].default_minutes == 60
    assert MODES["internalization"].default_minutes == 30
    assert MODES["iteration"].default_minutes == 45
    assert (MODES["maintenance"].min_minutes, MODES["maintenance"].default_minutes, MODES["maintenance"].max_minutes) == (30, 45, 60)

    assert normalize_mode("Deep Research") == "deep_research"
    assert normalize_mode("Problem-Solving") == "problem_solving"
    refused("invalid_mode", normalize_mode, "unknown_mode")


def test_route_intake_mode_deterministic_priority() -> None:
    # Maintenance (broken circuit / failed watch) beats everything else
    res = route_intake_mode({"broken_circuit": True, "blocked_build": True, "explicit_choice": True})
    assert res["mode"] == "maintenance"

    # Drifted citation -> iteration
    assert route_intake_mode({"drifted_citation": True, "broad_horizon": True})["mode"] == "iteration"
    assert route_intake_mode("We detected a drifted citation in citations.lock.json")["mode"] == "iteration"

    # Concrete anomaly / blocked build -> problem_solving
    assert route_intake_mode("Blocked build after RFC ambiguity")["mode"] == "problem_solving"

    # Explicit choice among options -> decision_support
    assert route_intake_mode("Help me decide between option A vs option B with trade-offs")["mode"] == "decision_support"

    # Broad horizon -> awareness
    assert route_intake_mode("Morning briefing across active watches")["mode"] == "awareness"

    # Exploration vs Deep Research
    assert route_intake_mode("Survey an unfamiliar domain and map terminology in d330_economics_markets")["mode"] == "exploration"
    assert route_intake_mode("Deep research to falsify whether primary evidence supports the claim")["mode"] == "deep_research"

    # Creation, Externalization, Internalization
    assert route_intake_mode("Compose dossier using composition.v1")["mode"] == "creation"
    assert route_intake_mode("Publish release as reproducible PDF or public garden site.zip")["mode"] == "externalization"
    assert route_intake_mode("Internalize into Askesis FSRS spaced repetition flashcards")["mode"] == "internalization"

    # Override preserves suggested_mode
    overridden = route_intake_mode("Morning briefing", override="deep_research")
    assert overridden["mode"] == "deep_research"
    assert overridden["suggested_mode"] == "awareness"
    assert overridden["overridden"] is True


def test_preflight_checks_decimal_packs_licenses_metron_and_scopes(service, tmp_path: Path) -> None:
    # Healthy preflight on demo pack
    ok = service.preflight_intake_mode("exploration", decimal_packs=["demo"], token_scopes=["knowledge:read"])
    assert ok["ready"] is True
    assert ok["checks"]["decimal_packs"]["available"] == ["demo"]
    assert ok["checks"]["metron"]["status"] == "fresh"

    # Missing scope blocks maintenance
    blocked_scope = service.preflight_intake_mode("maintenance", decimal_packs=["demo"], token_scopes=["knowledge:read"])
    assert blocked_scope["ready"] is False
    assert any(b["code"] == "missing_scope" and b["scope"] == "knowledge:reviews:write" for b in blocked_scope["blockers"])

    # Stale Metron snapshot triggers blocker
    stale = service.preflight_intake_mode("deep_research", decimal_packs=["demo"], max_metron_age_hours=0.0001)
    assert stale["ready"] is False
    assert any(b["code"] == "stale_metron_snapshot" for b in stale["blockers"])

    # License not accepted check (pack with gated license & missing evidence_doc)
    pack_dir = tmp_path / "custom_packs" / "areas" / "restricted_fin"
    pack_dir.mkdir(parents=True)
    (pack_dir / "pack.toml").write_text(
        'pack_api = "v2"\n'
        'area = "restricted_fin"\n'
        'title = "Restricted Finance"\n'
        'tier = "A"\n'
        'status = "active"\n'
        'decimal_class = "300"\n'
        'decimal_division = "330"\n'
        'decimal_id = "d330_economics_markets"\n'
        'gate = "osint_gated"\n'
        'record_shapes = ["time_series"]\n\n'
        "[[datasets]]\n"
        'id = "rates"\n'
        'title = "Rates"\n'
        'key = ["id"]\n\n'
        "[[providers]]\n"
        'id = "vendor_rates"\n'
        'publisher = "Vendor"\n'
        'origin_org = "org.vendor"\n'
        'license = "Proprietary Commercial License"\n'
        'evidence_doc = "evidence/vendor_license.md"\n',
        encoding="utf-8",
    )
    unaccepted = preflight_intake_mode(
        "deep_research",
        decimal_packs=["d330_economics_markets"],
        packs_root=tmp_path / "custom_packs",
    )
    assert unaccepted["ready"] is False
    assert any(b["code"] == "license_not_accepted" for b in unaccepted["blockers"])

    # Once evidence doc exists and license is accepted, blocker clears
    evidence_doc = tmp_path / "custom_packs" / "evidence" / "vendor_license.md"
    evidence_doc.parent.mkdir(parents=True, exist_ok=True)
    evidence_doc.write_text("Accepted license terms.\n", encoding="utf-8")
    accepted = preflight_intake_mode(
        "deep_research",
        decimal_packs=["d330_economics_markets"],
        packs_root=tmp_path / "custom_packs",
        licenses_accepted=["restricted_fin", "vendor_rates"],
    )
    assert accepted["ready"] is True


def test_awareness_hard_cap_and_child_promotion_without_mutating_parent(tmp_path: Path) -> None:
    control = Control(tmp_path / "control.sqlite")
    try:
        # Hard cap enforced on start
        refused("invalid_budget", start_intake_mode, control, "awareness", time_budget_min=20)
        parent = start_intake_mode(control, "awareness", intent="Morning scan", decimal_packs=["d070_news_media"])
        assert parent["mode"] == "awareness"
        assert parent["time_budget_min"] == 15

        # Extend rejected on awareness beyond 15m hard cap
        refused("budget_cap_exceeded", command_intake_mode, control, parent["session_id"], "extend", extend_minutes=5)

        # Promote spawns child session without mutating parent mode
        promoted = command_intake_mode(
            control,
            parent["session_id"],
            "promote",
            promote_to_mode="deep_research",
            promote_intent="Investigate anomaly from morning watch",
        )
        assert promoted["promoted"] is True
        child = promoted["child_session"]
        assert child["mode"] == "deep_research"
        assert child["origin_session_id"] == parent["session_id"]
        assert child["decimal_packs"] == ["d070_news_media"]

        # intake-ledger-wal/REQ-009: Parent mode and budget are unchanged and parent is paused.
        reloaded_parent = control.intake.get(parent["session_id"])
        assert reloaded_parent["mode"] == "awareness"
        assert reloaded_parent["time_budget_min"] == 15
        assert reloaded_parent["status"] == "paused"

        # Deep research IS campaign-extendable
        extended = command_intake_mode(control, child["session_id"], "extend", extend_minutes=60)
        assert extended["time_budget_min"] == 180

        # Pause, park, resume transitions
        paused = command_intake_mode(control, child["session_id"], "pause")
        assert paused["status"] == "paused"
        parked = command_intake_mode(control, child["session_id"], "park", note="Resume after lunch")
        assert parked["status"] == "parked"
        resumed = command_intake_mode(control, child["session_id"], "resume")
        assert resumed["status"] == "active"

        # Handoff includes child lineage and mode pill
        handoff = export_modulo_intake_handoff(control, parent["session_id"])
        assert handoff["contract"] == "noesis-modulo-intake-handoff-v2"
        assert handoff["mode_pill"]["label"] == "Awareness"
        assert len(handoff["lineage"]["children"]) == 1
        assert handoff["lineage"]["children"][0]["session_id"] == child["session_id"]
    finally:
        control.close()


def test_per_mode_exit_artifact_gates(service) -> None:
    two_reports(service)
    real_bundle = service.export_evidence_bundle(CLAIM)

    # Awareness: fails with >3 promoted items or uncited summaries, passes with valid artifact
    s_aw = service.start_intake_mode("awareness", intent="Morning brief")
    # intake-ledger-wal/REQ-011: unmet exit checks leave the session non-terminal and return structured unmet_checks.
    blocked_aw_1 = service.command_intake_mode(
        s_aw["session_id"],
        "complete",
        artifact={"watermark_advanced": True, "promoted_items": ["a", "b", "c", "d"], "uncited_summaries": 0},
    )
    assert blocked_aw_1["status"] == "active"
    assert blocked_aw_1["exit_gate_passed"] is False
    assert any(c["code"] == "awareness:promoted_items_must_be_0_to_3" for c in blocked_aw_1["unmet_checks"])
    blocked_aw_2 = service.command_intake_mode(
        s_aw["session_id"],
        "complete",
        artifact={"watermark_advanced": True, "promoted_items": ["a"], "uncited_summaries": 1},
    )
    assert blocked_aw_2["status"] == "active"
    assert blocked_aw_2["exit_gate_passed"] is False
    assert any(c["code"] == "awareness:uncited_summaries_forbidden" for c in blocked_aw_2["unmet_checks"])
    done_aw = service.command_intake_mode(
        s_aw["session_id"],
        "complete",
        artifact={"watermark_advanced": True, "promoted_items": ["item-1", "item-2"], "uncited_summaries": 0},
    )
    assert done_aw["status"] == "completed"
    assert done_aw["exit_gate_passed"] is True

    # Deep Research: requires verified bundle (>=2 origins), counter-search logged, ABSTAIN ledger intact
    s_dr = service.start_intake_mode("deep_research", intent="Verify Acme Beta acquisition")
    blocked_dr_1 = service.command_intake_mode(
        s_dr["session_id"],
        "complete",
        artifact={"bundle": real_bundle},  # missing counter_search_logged
    )
    assert blocked_dr_1["status"] == "active"
    assert blocked_dr_1["exit_gate_passed"] is False
    assert len(blocked_dr_1["unmet_checks"]) >= 1
    bad_bundle = {
        "schema": "noesis-evidence-bundle-v1",
        "claims": [{"claim": "x", "confidence": "high", "independent_hosts": 1}],
        "abstain_ledger": [],
    }
    blocked_dr_2 = service.command_intake_mode(
        s_dr["session_id"],
        "complete",
        artifact={"bundle": bad_bundle, "counter_search_logged": True, "abstain_ledger_intact": True},
    )
    assert blocked_dr_2["status"] == "active"
    assert blocked_dr_2["exit_gate_passed"] is False
    assert len(blocked_dr_2["unmet_checks"]) >= 1
    done_dr = service.command_intake_mode(
        s_dr["session_id"],
        "complete",
        artifact={"bundle": real_bundle, "counter_search_logged": True, "abstain_ledger_intact": True},
    )
    assert done_dr["status"] == "completed"
    assert done_dr["exit_gate_passed"] is True

    # Validate the remaining 8 modes' exit gates (fail on empty, pass on valid contract)
    valid_artifacts = {
        "exploration": {
            "concept_map": {"nodes": ["A", "B"]},
            "pack_gap_report": {"missing": ["d332"]},
            "open_questions": ["What is the base year?"],
        },
        "decision_support": {
            "tradeoff_matrix": {"A": {"cost": 1}, "B": {"cost": 2}},
            "selected_option": "A",
            "invalidation_triggers": ["If cost exceeds 1.5"],
        },
        "problem_solving": {
            "diagnostic_span": {"locator": "rfc9110:p42"},
            "blocker_resolved": True,
        },
        "creation": {
            "composition": {
                "schema": "composition.v1",
                "blocks": [
                    {"kind": "cited_fact", "text": "Fact", "citation": "pub:1"},
                    {"kind": "author_thesis", "text": "Thesis"},
                ],
            }
        },
        "externalization": {
            "release_bundle": "release/dossier.pdf",
            "build_hashes": ["abc123", "abc123"],
        },
        "internalization": {
            "fsrs_cards": [{"front": "Q", "back": "A", "pub_id": "pub:1"}],
        },
        "iteration": {
            "semantic_diff": "- old\n+ new",
            "citations_lock_refreshed": True,
            "unresolved_drift_count": 0,
        },
        "maintenance": {
            "inbox_queue_cleared": True,
            "doctor_exit_code": 0,
        },
    }
    for mode_slug, good_artifact in valid_artifacts.items():
        assert validate_exit_artifact(mode_slug, {}) != []
        assert validate_exit_artifact(mode_slug, good_artifact) == []
        session = service.start_intake_mode(mode_slug, intent=f"Test {mode_slug}")
        completed = service.command_intake_mode(session["session_id"], "complete", artifact=good_artifact)
        assert completed["status"] == "completed"


def test_intake_tools_over_mcp(service) -> None:
    async def work() -> None:
        async with Client(build(service, background=False)) as client:
            routed = (await client.call_tool("route_intake_mode", {"prompt": "Morning briefing on watches"})).data
            assert routed["mode"] == "awareness"

            pre = (await client.call_tool("preflight_intake_mode", {"mode": "awareness", "decimal_packs": ["demo"]})).data
            assert pre["ready"] is True

            started = (await client.call_tool("start_intake_mode", {"mode": "awareness", "intent": "Daily check"})).data
            sid = started["session_id"]
            assert started["time_budget_min"] == 15

            with pytest.raises(ToolError, match="budget_cap_exceeded"):
                await client.call_tool("command_intake_mode", {"session_id": sid, "action": "extend", "extend_minutes": 10})

            handoff = (await client.call_tool("export_modulo_intake_handoff", {"session_id": sid})).data
            assert handoff["contract"] == "noesis-modulo-intake-handoff-v2"
            assert handoff["session_id"] == sid

            completed = (
                await client.call_tool(
                    "command_intake_mode",
                    {
                        "session_id": sid,
                        "action": "complete",
                        "artifact": {"watermark_advanced": True, "promoted_items": ["x"], "uncited_summaries": 0},
                    },
                )
            ).data
            assert completed["status"] == "completed"

    asyncio.run(work())

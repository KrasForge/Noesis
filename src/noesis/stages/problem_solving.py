"""Pure-packaged Problem-Solving stage facade (Mode 4 / REQ-021).

Adapts ``src/kb/intake_problem.py`` into a stdlib-only SQLite facade that
restricts trail entries to typed ``hypothesis | proposal | reported_attempt |
verification`` steps and populates ``diagnostic_span`` or
``discriminating_experiment`` alongside ``blocker_resolved``.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any

from noesis.stages._common_b import (
    Clock,
    StageError,
    canonical_json,
    ensure_wal_connection,
    now_ms,
    require_text,
    sha256_json,
)

PROBLEM_CONTRACT = "noesis-problem-trail-v1"
ACTION_CONTRACT = "noesis-problem-action-v1"
STEP_KINDS: frozenset[str] = frozenset({"hypothesis", "proposal", "reported_attempt", "verification"})
MAX_TRAIL_STEPS = 500
ACTION_PARAMETER_FIELDS: dict[str, tuple[str, ...]] = {
    "service_check": ("service", "check"),
    "log_read": ("stream", "cursor", "limit"),
    "config_diff": ("target", "baseline"),
}
ACTION_ADAPTER_ALLOWLIST: frozenset[str] = frozenset(ACTION_PARAMETER_FIELDS)

_DDL = """
CREATE TABLE IF NOT EXISTS stage_problem_sessions (
    session_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    request_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    revision INTEGER NOT NULL,
    status TEXT NOT NULL,
    state_json TEXT NOT NULL,
    UNIQUE(namespace, owner, request_key)
);
CREATE TABLE IF NOT EXISTS stage_problem_steps (
    session_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    step_json TEXT NOT NULL,
    PRIMARY KEY(session_id, seq),
    FOREIGN KEY(session_id) REFERENCES stage_problem_sessions(session_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS stage_problem_commands (
    namespace TEXT NOT NULL,
    session_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    command_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    PRIMARY KEY(namespace, session_id, principal_id, command_key)
);
"""


def _normalize_references(references: Sequence[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    if references is None:
        return []
    if not isinstance(references, Sequence) or isinstance(references, (str, bytes)):
        raise StageError("invalid_reference", "references must be a list of objects")
    normalized: list[dict[str, Any]] = []
    for raw in references:
        if not isinstance(raw, Mapping):
            raise StageError("invalid_reference", "each reference must be an object")
        kind = require_text(raw.get("kind"), "reference.kind", limit=128)
        ref_id = require_text(raw.get("id"), "reference.id", limit=512)
        entry: dict[str, Any] = {"kind": kind, "id": ref_id}
        if "revision" in raw:
            rev = raw["revision"]
            if type(rev) is not int or rev < 1:
                raise StageError("invalid_reference", "reference.revision must be a positive integer")
            entry["revision"] = rev
        if "sha256" in raw and raw["sha256"] is not None:
            entry["sha256"] = require_text(raw["sha256"], "reference.sha256", limit=128)
        normalized.append(entry)
    return normalized


def validate_problem_step(
    *,
    kind: str,
    summary: str,
    observation: str | None = None,
    next_action: str | None = None,
    passed: bool | None = None,
    diagnostic_span: str | Mapping[str, Any] | None = None,
    discriminating_experiment: str | Mapping[str, Any] | None = None,
    references: Sequence[Mapping[str, Any]] | None = None,
    require_verification_evidence: bool = True,
) -> dict[str, Any]:
    """Validate and normalize a typed troubleshooting step."""
    if not isinstance(kind, str) or kind not in STEP_KINDS:
        raise StageError(
            "invalid_step",
            f"step kind must be one of: {', '.join(sorted(STEP_KINDS))}",
        )
    clean_summary = require_text(summary, "step summary")
    clean_observation: str | None = None
    if kind in {"reported_attempt", "verification"}:
        clean_observation = require_text(observation, "observed result")
    elif observation is not None:
        raise StageError("invalid_step", "only reported_attempt and verification steps may include observation")

    if kind == "verification":
        if type(passed) is not bool:
            raise StageError("invalid_step", "verification step requires a boolean passed flag")
    elif passed is not None:
        raise StageError("invalid_step", "only verification steps may include passed")

    clean_next_action = require_text(next_action, "next action") if next_action is not None else None
    clean_refs = _normalize_references(references)
    if kind == "verification" and passed is True and require_verification_evidence and not clean_refs:
        raise StageError("verification_evidence_required", "passing verification requires at least one reference")

    resolved_span: str | dict[str, Any] | None = None
    if diagnostic_span is not None:
        if isinstance(diagnostic_span, Mapping):
            if not diagnostic_span:
                raise StageError("invalid_step", "diagnostic_span mapping must be nonempty")
            resolved_span = dict(diagnostic_span)
        else:
            resolved_span = require_text(diagnostic_span, "diagnostic_span")

    resolved_experiment: str | dict[str, Any] | None = None
    if discriminating_experiment is not None:
        if isinstance(discriminating_experiment, Mapping):
            if not discriminating_experiment:
                raise StageError("invalid_step", "discriminating_experiment mapping must be nonempty")
            resolved_experiment = dict(discriminating_experiment)
        else:
            resolved_experiment = require_text(discriminating_experiment, "discriminating_experiment")

    # Ensure every accepted step carries either diagnostic_span or discriminating_experiment.
    if resolved_span is None and resolved_experiment is None:
        if kind in {"reported_attempt", "verification"}:
            resolved_span = clean_observation
        else:
            resolved_experiment = clean_next_action or clean_summary

    blocker_resolved = kind == "verification" and passed is True
    return {
        "kind": kind,
        "summary": clean_summary,
        "observation": clean_observation,
        "next_action": clean_next_action,
        "passed": passed,
        "diagnostic_span": resolved_span,
        "discriminating_experiment": resolved_experiment,
        "blocker_resolved": blocker_resolved,
        "references": clean_refs,
    }


def build_problem_exit_artifact(state: Mapping[str, Any]) -> dict[str, Any]:
    """Project session state into a Mode 4 exit artifact."""
    data = state.get("data", {})
    if not isinstance(data, Mapping):
        data = {}
    return {
        "problem_contract": PROBLEM_CONTRACT,
        "diagnostic_span": data.get("diagnostic_span"),
        "discriminating_experiment": data.get("discriminating_experiment"),
        "blocker_resolved": bool(data.get("blocker_resolved", False)),
        "verified": bool(data.get("verified", False)),
        "verification": data.get("verification", ""),
        "problem_trail": list(data.get("problem_trail", [])),
    }


class ProblemSolvingStage:
    """Durable SQLite facade for Mode 4 (Problem-Solving)."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        initialize: bool = True,
        now: Clock | None = None,
    ) -> None:
        self.conn = conn
        self.now: Clock = now or now_ms
        ensure_wal_connection(conn)
        if initialize:
            self.conn.executescript(_DDL)

    def _load_session(self, namespace: str, session_id: str) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT state_json FROM stage_problem_sessions WHERE namespace = ? AND session_id = ?",
            (namespace, session_id),
        ).fetchone()
        if row is None:
            raise StageError("not_found", f"problem session not found: {session_id}")
        loaded: dict[str, Any] = json.loads(row[0])
        return loaded

    def start_session(
        self,
        namespace: str,
        request_key: str,
        *,
        symptom: str,
        environment: str,
        urgency: str,
        success_check: str,
        principal_id: str,
        diagnostic_span: str | Mapping[str, Any] | None = None,
        discriminating_experiment: str | Mapping[str, Any] | None = None,
        references: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Open a typed Problem-Solving session with idempotency protection."""
        ns = require_text(namespace, "namespace", limit=256)
        req_key = require_text(request_key, "request_key", limit=256)
        owner = require_text(principal_id, "principal_id", limit=256)
        inputs: dict[str, Any] = {
            "problem_contract": PROBLEM_CONTRACT,
            "symptom": require_text(symptom, "symptom"),
            "environment": require_text(environment, "environment"),
            "urgency": require_text(urgency, "urgency", limit=256),
            "success_check": require_text(success_check, "success_check"),
        }
        init_span: str | dict[str, Any] | None = None
        if diagnostic_span is not None:
            init_span = (
                dict(diagnostic_span)
                if isinstance(diagnostic_span, Mapping)
                else require_text(diagnostic_span, "diagnostic_span")
            )
        init_exp: str | dict[str, Any] | None = None
        if discriminating_experiment is not None:
            init_exp = (
                dict(discriminating_experiment)
                if isinstance(discriminating_experiment, Mapping)
                else require_text(discriminating_experiment, "discriminating_experiment")
            )
        clean_refs = _normalize_references(references)
        req_hash = sha256_json(
            {
                "inputs": inputs,
                "diagnostic_span": init_span,
                "discriminating_experiment": init_exp,
                "references": clean_refs,
            }
        )
        prior = self.conn.execute(
            "SELECT request_hash, state_json FROM stage_problem_sessions "
            "WHERE namespace = ? AND owner = ? AND request_key = ?",
            (ns, owner, req_key),
        ).fetchone()
        if prior is not None:
            if prior[0] != req_hash:
                raise StageError("idempotency_conflict", "request_key was already used with a different payload")
            cached: dict[str, Any] = json.loads(prior[1])
            cached["idempotent"] = True
            return cached

        session_id = "problem:" + sha256_json([ns, owner, req_key])[:32]
        timestamp = self.now()
        state: dict[str, Any] = {
            "contract": PROBLEM_CONTRACT,
            "session_id": session_id,
            "namespace": ns,
            "owner": owner,
            "mode": "Problem-Solving",
            "mode_slug": "problem_solving",
            "revision": 1,
            "status": "active",
            "created_at_ms": timestamp,
            "updated_at_ms": timestamp,
            "inputs": inputs,
            "references": clean_refs,
            "data": {
                "problem_trail": [],
                "diagnostic_span": init_span,
                "discriminating_experiment": init_exp,
                "blocker_resolved": False,
                "verified": False,
                "verification": "",
            },
            "artifact": {},
        }
        state["artifact"] = build_problem_exit_artifact(state)
        self.conn.execute(
            "INSERT INTO stage_problem_sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (session_id, ns, owner, req_key, req_hash, 1, "active", canonical_json(state)),
        )
        result = dict(state)
        result["idempotent"] = False
        return result

    def record_step(
        self,
        namespace: str,
        session_id: str,
        command_key: str,
        *,
        expected_revision: int,
        kind: str,
        summary: str,
        observation: str | None = None,
        next_action: str | None = None,
        passed: bool | None = None,
        diagnostic_span: str | Mapping[str, Any] | None = None,
        discriminating_experiment: str | Mapping[str, Any] | None = None,
        references: Sequence[Mapping[str, Any]] | None = None,
        principal_id: str,
        require_verification_evidence: bool = True,
    ) -> dict[str, Any]:
        """Append a typed troubleshooting step with CAS revision enforcement."""
        ns = require_text(namespace, "namespace", limit=256)
        sid = require_text(session_id, "session_id", limit=256)
        cmd_key = require_text(command_key, "command_key", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        if type(expected_revision) is not int or expected_revision < 1:
            raise StageError("invalid_revision", "expected_revision must be a positive integer")

        step = validate_problem_step(
            kind=kind,
            summary=summary,
            observation=observation,
            next_action=next_action,
            passed=passed,
            diagnostic_span=diagnostic_span,
            discriminating_experiment=discriminating_experiment,
            references=references,
            require_verification_evidence=require_verification_evidence,
        )
        req_hash = sha256_json({"expected_revision": expected_revision, "step": step})
        prior_cmd = self.conn.execute(
            """
            SELECT request_hash, response_json FROM stage_problem_commands
            WHERE namespace = ? AND session_id = ? AND principal_id = ? AND command_key = ?
            """,
            (ns, sid, actor, cmd_key),
        ).fetchone()
        if prior_cmd is not None:
            if prior_cmd[0] != req_hash:
                raise StageError("idempotency_conflict", "command_key was already used with a different payload")
            cached: dict[str, Any] = json.loads(prior_cmd[1])
            cached["idempotent"] = True
            return cached

        state = self._load_session(ns, sid)
        if state["owner"] != actor:
            raise StageError("forbidden", "only the session owner may append steps")
        if state["mode"] != "Problem-Solving" or state["inputs"].get("problem_contract") != PROBLEM_CONTRACT:
            raise StageError("invalid_mode", "session is not a typed problem trail")
        if state["revision"] != expected_revision:
            raise StageError(
                "revision_conflict",
                f"expected revision {expected_revision}, found {state['revision']}",
            )
        trail: list[dict[str, Any]] = state["data"].setdefault("problem_trail", [])
        if len(trail) >= MAX_TRAIL_STEPS:
            raise StageError("trail_full", "problem trail step limit reached")

        timestamp = self.now()
        step_entry = {**step, "seq": len(trail) + 1, "at_ms": timestamp}
        trail.append(step_entry)

        if step["diagnostic_span"] is not None:
            state["data"]["diagnostic_span"] = step["diagnostic_span"]
        if step["discriminating_experiment"] is not None:
            state["data"]["discriminating_experiment"] = step["discriminating_experiment"]

        if kind in {"reported_attempt", "verification"}:
            verified = kind == "verification" and passed is True
            state["data"]["verified"] = verified
            state["data"]["blocker_resolved"] = verified
            state["data"]["verification"] = step["observation"] if verified else ""
            state["status"] = "completed" if verified else "active"

        next_revision = state["revision"] + 1
        state["revision"] = next_revision
        state["updated_at_ms"] = timestamp
        state["artifact"] = build_problem_exit_artifact(state)

        cur = self.conn.execute(
            """
            UPDATE stage_problem_sessions
            SET revision = ?, status = ?, state_json = ?
            WHERE namespace = ? AND session_id = ? AND revision = ?
            """,
            (next_revision, state["status"], canonical_json(state), ns, sid, expected_revision),
        )
        if cur.rowcount != 1:
            raise StageError("revision_conflict", "concurrent update detected")
        self.conn.execute(
            "INSERT INTO stage_problem_steps VALUES (?, ?, ?, ?)",
            (sid, step_entry["seq"], kind, canonical_json(step_entry)),
        )
        self.conn.execute(
            "INSERT INTO stage_problem_commands VALUES (?, ?, ?, ?, ?, ?)",
            (ns, sid, actor, cmd_key, req_hash, canonical_json(state)),
        )
        result = dict(state)
        result["idempotent"] = False
        return result

    def inspect_session(self, namespace: str, session_id: str, *, principal_id: str) -> dict[str, Any]:
        ns = require_text(namespace, "namespace", limit=256)
        sid = require_text(session_id, "session_id", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        state = self._load_session(ns, sid)
        if state["owner"] != actor:
            raise StageError("forbidden", "only the session owner may inspect this session")
        return state

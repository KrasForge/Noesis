"""Packaged Mode 9 (Iteration) stage facade (NOESIS-3205, REQ-026).

Adapts ``src/kb/intake_iteration.py`` into a pure-packaged SQLite-backed module
under ``noesis.stages``.

Guarantees (REQ-026):
- Whenever iteration accepts a playbook (or typed artifact) revision or evaluates
  stability, it computes ``semantic_diff``, refreshes ``citations_lock_refreshed``
  (plus ``citations_lock_sha256``), and updates ``unresolved_drift_count``.
"""

from __future__ import annotations

import difflib
import json
import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any

from ..errors import NoesisError
from ._common_c import (
    WRITE_SCOPES,
    Clock,
    bounded_json,
    check_access,
    digest,
    now_ms,
    require_namespace,
    require_positive_int,
    require_principal,
    require_scopes,
    require_text,
)

STAGE_MODE = "iteration"
MODE_NUMBER = 9
PLAYBOOK_CONTRACT = "noesis-intake-iteration-playbook-v1"
DECISION_CONTRACT = "noesis-intake-iteration-decision-v1"
REPORT_CONTRACT = "noesis-intake-iteration-report-v1"
CONCEPT_CONTRACT = "noesis-intake-iteration-concept-v1"
MODULO_NOTE_CONTRACT = "noesis-intake-iteration-modulo-note-v1"

TARGET_CONTRACTS: dict[str, str] = {
    "playbook": PLAYBOOK_CONTRACT,
    "decision": DECISION_CONTRACT,
    "report": REPORT_CONTRACT,
    "concept": CONCEPT_CONTRACT,
    "modulo_note": MODULO_NOTE_CONTRACT,
}
DRIFT_STATUSES: frozenset[str] = frozenset({"drifted", "stale", "superseded", "missing", "broken", "unresolved"})
RESOLVED_DRIFT_STATUSES: frozenset[str] = frozenset({"resolved", "accepted", "superseded_fixed", "dismissed"})

ITERATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS iteration_sessions (
  session_id TEXT PRIMARY KEY,
  namespace TEXT NOT NULL,
  owner TEXT NOT NULL,
  target_kind TEXT NOT NULL,
  target_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS iteration_session_revisions (
  session_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_json TEXT NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (session_id, revision)
);
CREATE TABLE IF NOT EXISTS iteration_commands (
  session_id TEXT NOT NULL,
  command_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (session_id, command_key)
);
"""


def init_iteration_schema(conn: sqlite3.Connection) -> None:
    """Create SQLite tables for iteration sessions, revisions, and command idempotency."""
    conn.executescript(ITERATION_SCHEMA)


def _citation_key(entry: Mapping[str, Any] | str) -> str:
    if isinstance(entry, str):
        return entry.strip()
    for field in ("citation_id", "source_id", "id", "ref", "bundle_sha256", "url"):
        val = entry.get(field)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return digest(dict(entry))[:16]


def _citation_ids(content: Mapping[str, Any]) -> set[str]:
    raw = content.get("citations")
    if not isinstance(raw, Sequence) or isinstance(raw, str | bytes):
        return set()
    ids: set[str] = set()
    for item in raw:
        if isinstance(item, str) and item.strip():
            ids.add(item.strip())
        elif isinstance(item, Mapping):
            ids.add(_citation_key(item))
    return ids


def _step_key(step: Any, index: int) -> str:
    if isinstance(step, Mapping):
        for field in ("id", "step_id", "name"):
            val = step.get(field)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return f"index:{index}"


def _diff_steps(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, list[str]]:
    b_raw = before.get("steps")
    a_raw = after.get("steps")
    if not (isinstance(b_raw, list) or isinstance(a_raw, list)):
        return {"added": [], "removed": [], "modified": []}
    b_map = {_step_key(s, i): s for i, s in enumerate(b_raw if isinstance(b_raw, list) else [])}
    a_map = {_step_key(s, i): s for i, s in enumerate(a_raw if isinstance(a_raw, list) else [])}
    added = sorted(k for k in a_map if k not in b_map)
    removed = sorted(k for k in b_map if k not in a_map)
    modified = sorted(k for k in a_map if k in b_map and digest(a_map[k]) != digest(b_map[k]))
    return {"added": added, "removed": removed, "modified": modified}


def compute_semantic_diff(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, Any]:
    """Compute a deterministic structural and textual semantic diff between two revisions."""
    b_dict = dict(before)
    a_dict = dict(after)
    all_keys = sorted(set(b_dict) | set(a_dict))
    added_fields = [k for k in all_keys if k not in b_dict]
    removed_fields = [k for k in all_keys if k not in a_dict]
    changed_fields: list[dict[str, str]] = []
    for key in all_keys:
        if key in b_dict and key in a_dict:
            b_sha = digest(b_dict[key])
            a_sha = digest(a_dict[key])
            if b_sha != a_sha:
                changed_fields.append({"field": key, "before_sha256": b_sha, "after_sha256": a_sha})

    b_cites = _citation_ids(b_dict)
    a_cites = _citation_ids(a_dict)
    added_citations = sorted(a_cites - b_cites)
    removed_citations = sorted(b_cites - a_cites)
    step_changes = _diff_steps(b_dict, a_dict)
    has_changes = bool(added_fields or removed_fields or changed_fields)

    b_lines = json.dumps(b_dict, sort_keys=True, indent=2, ensure_ascii=False).splitlines()
    a_lines = json.dumps(a_dict, sort_keys=True, indent=2, ensure_ascii=False).splitlines()
    unified_diff = list(difflib.unified_diff(b_lines, a_lines, fromfile="before", tofile="after", lineterm=""))

    parts: list[str] = []
    if added_fields:
        parts.append(f"added={','.join(added_fields)}")
    if removed_fields:
        parts.append(f"removed={','.join(removed_fields)}")
    if changed_fields:
        parts.append(f"changed={','.join(item['field'] for item in changed_fields)}")
    summary = "; ".join(parts) if parts else "no changes"

    core: dict[str, Any] = {
        "added_fields": added_fields,
        "removed_fields": removed_fields,
        "changed_fields": changed_fields,
        "added_citations": added_citations,
        "removed_citations": removed_citations,
        "step_changes": step_changes,
        "has_changes": has_changes,
        "summary": summary,
        "unified_diff": unified_diff,
    }
    return {**core, "diff_sha256": digest(core)}


def refresh_citations_lock(
    citations: Sequence[Mapping[str, Any] | str],
    *,
    previous_lock_sha256: str | None = None,
    at_ms: int | None = None,
) -> dict[str, Any]:
    """Recompute the canonical citations lock and detect drifted citation entries."""
    entries: list[dict[str, Any]] = []
    drifted: set[str] = set()
    for raw in citations:
        if isinstance(raw, str):
            cid = require_text(raw, "citation", limit=512)
            entries.append({"id": cid, "sha256": digest(cid), "status": "ok"})
        elif isinstance(raw, Mapping):
            cid = _citation_key(raw)
            status_val = str(raw.get("status", "ok")).strip().lower()
            is_drifted = bool(raw.get("drifted")) or status_val in DRIFT_STATUSES
            entry_sha = raw.get("sha256") or raw.get("digest") or raw.get("bundle_sha256")
            if not isinstance(entry_sha, str) or not entry_sha.strip():
                entry_sha = digest(dict(raw))
            clean_entry = {
                "id": cid,
                "sha256": entry_sha.strip(),
                "status": status_val,
                "drifted": is_drifted,
            }
            entries.append(clean_entry)
            if is_drifted:
                drifted.add(cid)
        else:
            raise NoesisError("invalid_input", "each citation must be a string or object")

    entries.sort(key=lambda item: (item["id"], item["sha256"]))
    lock_sha = digest(entries)
    return {
        "citations_lock_refreshed": True,
        "citations_lock_sha256": lock_sha,
        "previous_lock_sha256": previous_lock_sha256,
        "changed": previous_lock_sha256 != lock_sha,
        "citation_count": len(entries),
        "entries": entries,
        "drifted_citations": sorted(drifted),
        "refreshed_at_ms": now_ms() if at_ms is None else at_ms,
    }


def _normalise_drift_items(items: Sequence[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    if not items:
        return []
    out: list[dict[str, Any]] = []
    for raw in items:
        if not isinstance(raw, Mapping):
            raise NoesisError("invalid_input", "each drift item must be an object")
        item_id = require_text(raw.get("id") or raw.get("citation_id") or raw.get("source_id"), "drift.id", limit=256)
        status = str(raw.get("status", "open")).strip().lower()
        resolved = raw.get("resolved") is True or status in RESOLVED_DRIFT_STATUSES
        out.append({"id": item_id, "status": "resolved" if resolved else status, "resolved": resolved})
    return out


def count_unresolved_drift(
    drift_items: Sequence[Mapping[str, Any]] | None = None,
    citations_lock: Mapping[str, Any] | None = None,
) -> int:
    """Count distinct unresolved drift items and drifted citations."""
    unresolved: set[str] = set()
    resolved_ids: set[str] = set()
    for item in _normalise_drift_items(drift_items):
        if item["resolved"]:
            resolved_ids.add(item["id"])
        else:
            unresolved.add(item["id"])
    if citations_lock is not None:
        drifted = citations_lock.get("drifted_citations")
        if isinstance(drifted, Sequence) and not isinstance(drifted, str | bytes):
            for cid in drifted:
                if isinstance(cid, str) and cid not in resolved_ids:
                    unresolved.add(cid)
    return len(unresolved)


class IterationStore:
    """SQLite-backed Mode 9 (Iteration) session store with semantic diff and drift tracking."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        initialize: bool = True,
        now: Clock | None = None,
    ) -> None:
        self.conn = conn
        self._now = now
        if initialize:
            init_iteration_schema(conn)

    def _clock(self) -> int:
        return now_ms(self._now)

    def _load(self, namespace: str, session_id: str, revision: int | None = None) -> dict[str, Any]:
        if revision is None:
            row = self.conn.execute(
                "SELECT content_json FROM iteration_sessions WHERE namespace=? AND session_id=?",
                (namespace, session_id),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT r.content_json FROM iteration_session_revisions r "
                "JOIN iteration_sessions s ON s.session_id=r.session_id "
                "WHERE s.namespace=? AND r.session_id=? AND r.revision=?",
                (namespace, session_id, revision),
            ).fetchone()
        if row is None:
            raise NoesisError("not_found", f"iteration session {session_id!r} not found")
        parsed: dict[str, Any] = json.loads(str(row[0]))
        return parsed

    def _persist(
        self,
        session_id: str,
        command_key: str,
        req_hash: str,
        updated: dict[str, Any],
        ts: int,
    ) -> None:
        next_rev = int(updated["revision"])
        encoded = json.dumps(updated, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.conn.execute(
            "UPDATE iteration_sessions SET revision=?, content_json=?, updated_at_ms=? WHERE session_id=?",
            (next_rev, encoded, ts, session_id),
        )
        self.conn.execute(
            "INSERT INTO iteration_session_revisions (session_id, revision, content_json, recorded_at_ms) "
            "VALUES (?, ?, ?, ?)",
            (session_id, next_rev, encoded, ts),
        )
        self.conn.execute(
            "INSERT INTO iteration_commands (session_id, command_key, request_hash, revision, recorded_at_ms) "
            "VALUES (?, ?, ?, ?, ?)",
            (session_id, command_key, req_hash, next_rev, ts),
        )

    def start(
        self,
        namespace: str,
        session_id: str,
        *,
        target_kind: str = "playbook",
        target_id: str,
        base_content: Mapping[str, Any],
        stability_criteria: str,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        citations: Sequence[Mapping[str, Any] | str] | None = None,
        drift_items: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Start a typed iteration session (playbook, decision, report, concept, modulo_note)."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        require_scopes(scopes, WRITE_SCOPES, "intake write scope is required")
        if target_kind not in TARGET_CONTRACTS:
            raise NoesisError("invalid_input", f"unsupported target_kind: {target_kind!r}")
        tid = require_text(target_id, "target_id", limit=256)
        criteria = require_text(stability_criteria, "stability_criteria", limit=2000)
        clean_base = bounded_json(dict(base_content), limit=200_000)
        if not isinstance(clean_base, dict):
            raise NoesisError("invalid_input", "base_content must be an object")
        raw_citations = list(citations) if citations is not None else list(clean_base.get("citations", []))
        clean_drift = _normalise_drift_items(drift_items)

        req_hash = digest([target_kind, tid, clean_base, criteria, raw_citations, clean_drift])
        existing_row = self.conn.execute(
            "SELECT content_json FROM iteration_sessions WHERE session_id=?",
            (sid,),
        ).fetchone()
        if existing_row is not None:
            existing: dict[str, Any] = json.loads(str(existing_row[0]))
            check_access(existing, principal, scopes, write=True)
            if existing.get("start_hash") != req_hash or existing.get("namespace") != ns:
                raise NoesisError("idempotency_conflict", "session_id already exists with different inputs")
            return {**existing, "idempotent": True}

        ts = self._clock()
        lock = refresh_citations_lock(raw_citations, at_ms=ts)
        unresolved = count_unresolved_drift(clean_drift, lock)
        state: dict[str, Any] = {
            "session_id": sid,
            "namespace": ns,
            "owner": principal,
            "mode": STAGE_MODE,
            "target_kind": target_kind,
            "target_id": tid,
            "iteration_contract": TARGET_CONTRACTS[target_kind],
            "revision": 1,
            "status": "active",
            "start_hash": req_hash,
            "base_content": clean_base,
            "proposed_content": None,
            "accepted_content": None,
            "accepted_revision": None,
            "stability_criteria": criteria,
            "outcomes": [],
            "citations": raw_citations,
            "drift_items": clean_drift,
            "semantic_diff": None,
            "citations_lock": lock,
            "citations_lock_refreshed": lock["citations_lock_refreshed"],
            "citations_lock_sha256": lock["citations_lock_sha256"],
            "unresolved_drift_count": unresolved,
            "stability_review": None,
            "gap_routes": [],
            "created_at_ms": ts,
            "updated_at_ms": ts,
        }
        encoded = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.conn.execute("SAVEPOINT iteration_start")
        try:
            self.conn.execute(
                "INSERT INTO iteration_sessions "
                "(session_id, namespace, owner, target_kind, target_id, revision, content_json, "
                "created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (sid, ns, principal, target_kind, tid, 1, encoded, ts, ts),
            )
            self.conn.execute(
                "INSERT INTO iteration_session_revisions (session_id, revision, content_json, recorded_at_ms) "
                "VALUES (?, ?, ?, ?)",
                (sid, 1, encoded, ts),
            )
            self.conn.execute("RELEASE SAVEPOINT iteration_start")
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT iteration_start")
            self.conn.execute("RELEASE SAVEPOINT iteration_start")
            raise
        return {**state, "idempotent": False}

    def start_playbook(
        self,
        namespace: str,
        session_id: str,
        *,
        playbook_id: str,
        base_content: Mapping[str, Any],
        stability_criteria: str,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        citations: Sequence[Mapping[str, Any] | str] | None = None,
        drift_items: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Convenience starter for playbook iteration sessions."""
        return self.start(
            namespace,
            session_id,
            target_kind="playbook",
            target_id=playbook_id,
            base_content=base_content,
            stability_criteria=stability_criteria,
            principal_id=principal_id,
            scopes=scopes,
            citations=citations,
            drift_items=drift_items,
        )

    def start_decision(self, namespace: str, session_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.start(namespace, session_id, target_kind="decision", **kwargs)

    def start_report(self, namespace: str, session_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.start(namespace, session_id, target_kind="report", **kwargs)

    def start_concept(self, namespace: str, session_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.start(namespace, session_id, target_kind="concept", **kwargs)

    def start_modulo_note(self, namespace: str, session_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.start(namespace, session_id, target_kind="modulo_note", **kwargs)

    def record_outcome(
        self,
        namespace: str,
        session_id: str,
        command_key: str,
        *,
        expected_revision: int,
        outcome: str,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        drift_items: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Record an observed outcome (and optional updated drift items)."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        key = require_text(command_key, "command_key", limit=256)
        exp_rev = require_positive_int(expected_revision, "expected_revision")
        clean_outcome = require_text(outcome, "outcome", limit=2000)
        clean_drift = _normalise_drift_items(drift_items) if drift_items is not None else None
        req_hash = digest(["record_outcome", clean_outcome, clean_drift])

        self.conn.execute("SAVEPOINT iteration_outcome")
        try:
            state = self._load(ns, sid)
            check_access(state, principal, scopes, write=True)
            replay = self.conn.execute(
                "SELECT request_hash, revision FROM iteration_commands WHERE session_id=? AND command_key=?",
                (sid, key),
            ).fetchone()
            if replay is not None:
                if str(replay[0]) != req_hash:
                    raise NoesisError("idempotency_conflict", "command_key identifies another iteration command")
                prior = self._load(ns, sid, int(replay[1]))
                self.conn.execute("RELEASE SAVEPOINT iteration_outcome")
                return {**prior, "idempotent": True}
            if int(state["revision"]) != exp_rev:
                raise NoesisError("revision_conflict", "iteration session changed; inspect before retry")
            ts = self._clock()
            updated = dict(state)
            updated["outcomes"] = [*state["outcomes"], {"outcome": clean_outcome, "at_ms": ts}]
            if clean_drift is not None:
                updated["drift_items"] = clean_drift
                updated["unresolved_drift_count"] = count_unresolved_drift(clean_drift, state.get("citations_lock"))
            updated["revision"] = exp_rev + 1
            updated["updated_at_ms"] = ts
            self._persist(sid, key, req_hash, updated, ts)
            self.conn.execute("RELEASE SAVEPOINT iteration_outcome")
            return {**updated, "idempotent": False}
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT iteration_outcome")
            self.conn.execute("RELEASE SAVEPOINT iteration_outcome")
            raise

    def propose(
        self,
        namespace: str,
        session_id: str,
        command_key: str,
        *,
        expected_revision: int,
        proposed_content: Mapping[str, Any],
        rationale: str,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        citations: Sequence[Mapping[str, Any] | str] | None = None,
        drift_items: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Propose a revised artifact and preview its ``semantic_diff``."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        key = require_text(command_key, "command_key", limit=256)
        exp_rev = require_positive_int(expected_revision, "expected_revision")
        clean_rationale = require_text(rationale, "rationale", limit=2000)
        clean_prop = bounded_json(dict(proposed_content), limit=200_000)
        if not isinstance(clean_prop, dict):
            raise NoesisError("invalid_input", "proposed_content must be an object")
        raw_cites = list(citations) if citations is not None else None
        clean_drift = _normalise_drift_items(drift_items) if drift_items is not None else None
        req_hash = digest(["propose", clean_prop, clean_rationale, raw_cites, clean_drift])

        self.conn.execute("SAVEPOINT iteration_propose")
        try:
            state = self._load(ns, sid)
            check_access(state, principal, scopes, write=True)
            replay = self.conn.execute(
                "SELECT request_hash, revision FROM iteration_commands WHERE session_id=? AND command_key=?",
                (sid, key),
            ).fetchone()
            if replay is not None:
                if str(replay[0]) != req_hash:
                    raise NoesisError("idempotency_conflict", "command_key identifies another iteration command")
                prior = self._load(ns, sid, int(replay[1]))
                self.conn.execute("RELEASE SAVEPOINT iteration_propose")
                return {**prior, "idempotent": True}
            if int(state["revision"]) != exp_rev:
                raise NoesisError("revision_conflict", "iteration session changed; inspect before retry")
            ts = self._clock()
            sem_diff = compute_semantic_diff(state["base_content"], clean_prop)
            updated = dict(state)
            updated["proposed_content"] = clean_prop
            updated["proposal_rationale"] = clean_rationale
            updated["semantic_diff"] = sem_diff
            if raw_cites is not None:
                updated["citations"] = raw_cites
            elif "citations" in clean_prop and isinstance(clean_prop["citations"], list):
                updated["citations"] = list(clean_prop["citations"])
            if clean_drift is not None:
                updated["drift_items"] = clean_drift
            updated["status"] = "proposed"
            updated["revision"] = exp_rev + 1
            updated["updated_at_ms"] = ts
            self._persist(sid, key, req_hash, updated, ts)
            self.conn.execute("RELEASE SAVEPOINT iteration_propose")
            return {**updated, "idempotent": False}
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT iteration_propose")
            self.conn.execute("RELEASE SAVEPOINT iteration_propose")
            raise

    def accept(
        self,
        namespace: str,
        session_id: str,
        command_key: str,
        *,
        expected_revision: int,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        citations: Sequence[Mapping[str, Any] | str] | None = None,
        drift_items: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Accept the proposed revision, computing diff, refreshing citations lock, and updating drift."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        key = require_text(command_key, "command_key", limit=256)
        exp_rev = require_positive_int(expected_revision, "expected_revision")
        raw_cites = list(citations) if citations is not None else None
        clean_drift = _normalise_drift_items(drift_items) if drift_items is not None else None
        req_hash = digest(["accept", raw_cites, clean_drift])

        self.conn.execute("SAVEPOINT iteration_accept")
        try:
            state = self._load(ns, sid)
            check_access(state, principal, scopes, write=True)
            replay = self.conn.execute(
                "SELECT request_hash, revision FROM iteration_commands WHERE session_id=? AND command_key=?",
                (sid, key),
            ).fetchone()
            if replay is not None:
                if str(replay[0]) != req_hash:
                    raise NoesisError("idempotency_conflict", "command_key identifies another iteration command")
                prior = self._load(ns, sid, int(replay[1]))
                self.conn.execute("RELEASE SAVEPOINT iteration_accept")
                return {**prior, "idempotent": True}
            if int(state["revision"]) != exp_rev:
                raise NoesisError("revision_conflict", "iteration session changed; inspect before retry")
            proposed = state.get("proposed_content")
            if not isinstance(proposed, Mapping):
                raise NoesisError("proposal_required", "propose a revision before accepting")

            ts = self._clock()
            sem_diff = compute_semantic_diff(state["base_content"], proposed)
            effective_citations = raw_cites if raw_cites is not None else list(state.get("citations", []))
            prev_lock_sha = state.get("citations_lock_sha256")
            lock = refresh_citations_lock(
                effective_citations,
                previous_lock_sha256=prev_lock_sha if isinstance(prev_lock_sha, str) else None,
                at_ms=ts,
            )
            effective_drift = clean_drift if clean_drift is not None else list(state.get("drift_items", []))
            unresolved = count_unresolved_drift(effective_drift, lock)

            next_rev = exp_rev + 1
            updated = dict(state)
            updated["accepted_content"] = dict(proposed)
            updated["accepted_revision"] = next_rev
            updated["semantic_diff"] = sem_diff
            updated["citations"] = effective_citations
            updated["citations_lock"] = lock
            updated["citations_lock_refreshed"] = True
            updated["citations_lock_sha256"] = lock["citations_lock_sha256"]
            updated["drift_items"] = effective_drift
            updated["unresolved_drift_count"] = unresolved
            updated["status"] = "accepted"
            updated["revision"] = next_rev
            updated["updated_at_ms"] = ts
            self._persist(sid, key, req_hash, updated, ts)
            self.conn.execute("RELEASE SAVEPOINT iteration_accept")
            return {**updated, "idempotent": False}
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT iteration_accept")
            self.conn.execute("RELEASE SAVEPOINT iteration_accept")
            raise

    def review_stability(
        self,
        namespace: str,
        session_id: str,
        command_key: str,
        *,
        expected_revision: int,
        stable: bool,
        observation: str,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        citations: Sequence[Mapping[str, Any] | str] | None = None,
        drift_items: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Evaluate stability after accepting a revision, refreshing diff, lock, and drift count."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        key = require_text(command_key, "command_key", limit=256)
        exp_rev = require_positive_int(expected_revision, "expected_revision")
        if type(stable) is not bool:
            raise NoesisError("invalid_stability", "stable must be a boolean")
        clean_obs = require_text(observation, "stability observation", limit=2000)
        raw_cites = list(citations) if citations is not None else None
        clean_drift = _normalise_drift_items(drift_items) if drift_items is not None else None
        req_hash = digest(["review_stability", stable, clean_obs, raw_cites, clean_drift])

        self.conn.execute("SAVEPOINT iteration_stability")
        try:
            state = self._load(ns, sid)
            check_access(state, principal, scopes, write=True)
            replay = self.conn.execute(
                "SELECT request_hash, revision FROM iteration_commands WHERE session_id=? AND command_key=?",
                (sid, key),
            ).fetchone()
            if replay is not None:
                if str(replay[0]) != req_hash:
                    raise NoesisError("idempotency_conflict", "command_key identifies another iteration command")
                prior = self._load(ns, sid, int(replay[1]))
                self.conn.execute("RELEASE SAVEPOINT iteration_stability")
                return {**prior, "idempotent": True}
            if int(state["revision"]) != exp_rev:
                raise NoesisError("revision_conflict", "iteration session changed; inspect before retry")
            if not state.get("accepted_revision") or not isinstance(state.get("accepted_content"), Mapping):
                raise NoesisError("revision_required", "accept the proposed artifact revision first")

            ts = self._clock()
            sem_diff = compute_semantic_diff(state["base_content"], state["accepted_content"])
            effective_citations = raw_cites if raw_cites is not None else list(state.get("citations", []))
            prev_lock_sha = state.get("citations_lock_sha256")
            lock = refresh_citations_lock(
                effective_citations,
                previous_lock_sha256=prev_lock_sha if isinstance(prev_lock_sha, str) else None,
                at_ms=ts,
            )
            effective_drift = clean_drift if clean_drift is not None else list(state.get("drift_items", []))
            unresolved = count_unresolved_drift(effective_drift, lock)

            updated = dict(state)
            updated["semantic_diff"] = sem_diff
            updated["citations"] = effective_citations
            updated["citations_lock"] = lock
            updated["citations_lock_refreshed"] = True
            updated["citations_lock_sha256"] = lock["citations_lock_sha256"]
            updated["drift_items"] = effective_drift
            updated["unresolved_drift_count"] = unresolved
            updated["stability_review"] = {
                "criteria": state["stability_criteria"],
                "stable": stable,
                "observation": clean_obs,
                "basis": "caller_reported",
                "unresolved_drift_count": unresolved,
                "at_ms": ts,
            }
            updated["status"] = "stable" if stable and unresolved == 0 else "unstable"
            updated["revision"] = exp_rev + 1
            updated["updated_at_ms"] = ts
            self._persist(sid, key, req_hash, updated, ts)
            self.conn.execute("RELEASE SAVEPOINT iteration_stability")
            return {**updated, "idempotent": False}
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT iteration_stability")
            self.conn.execute("RELEASE SAVEPOINT iteration_stability")
            raise

    def route_gap(
        self,
        namespace: str,
        session_id: str,
        command_key: str,
        *,
        expected_revision: int,
        target_mode: str,
        reason: str,
        intent: str,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Record a gap route back to an upstream mode."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        key = require_text(command_key, "command_key", limit=256)
        exp_rev = require_positive_int(expected_revision, "expected_revision")
        clean_mode = require_text(target_mode, "target_mode", limit=64)
        clean_reason = require_text(reason, "reason", limit=1000)
        clean_intent = require_text(intent, "intent", limit=1000)
        req_hash = digest(["route_gap", clean_mode, clean_reason, clean_intent])

        self.conn.execute("SAVEPOINT iteration_route_gap")
        try:
            state = self._load(ns, sid)
            check_access(state, principal, scopes, write=True)
            replay = self.conn.execute(
                "SELECT request_hash, revision FROM iteration_commands WHERE session_id=? AND command_key=?",
                (sid, key),
            ).fetchone()
            if replay is not None:
                if str(replay[0]) != req_hash:
                    raise NoesisError("idempotency_conflict", "command_key identifies another iteration command")
                prior = self._load(ns, sid, int(replay[1]))
                self.conn.execute("RELEASE SAVEPOINT iteration_route_gap")
                return {**prior, "idempotent": True}
            if int(state["revision"]) != exp_rev:
                raise NoesisError("revision_conflict", "iteration session changed; inspect before retry")
            ts = self._clock()
            updated = dict(state)
            updated["gap_routes"] = [
                *state["gap_routes"],
                {"target_mode": clean_mode, "reason": clean_reason, "intent": clean_intent, "at_ms": ts},
            ]
            updated["revision"] = exp_rev + 1
            updated["updated_at_ms"] = ts
            self._persist(sid, key, req_hash, updated, ts)
            self.conn.execute("RELEASE SAVEPOINT iteration_route_gap")
            return {**updated, "idempotent": False}
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT iteration_route_gap")
            self.conn.execute("RELEASE SAVEPOINT iteration_route_gap")
            raise

    def inspect(
        self,
        namespace: str,
        session_id: str,
        *,
        revision: int | None = None,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Inspect an iteration session at latest or specified revision."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        state = self._load(ns, sid, revision)
        check_access(state, principal, scopes, write=False)
        return state


class IterationStage:
    """Packaged facade for Mode 9 (Iteration)."""

    mode: str = STAGE_MODE
    mode_number: int = MODE_NUMBER

    def __init__(self, conn: sqlite3.Connection, *, now: Clock | None = None) -> None:
        self.conn = conn
        init_iteration_schema(conn)
        self.store = IterationStore(conn, initialize=False, now=now)

    def exit_gate_artifact(
        self,
        namespace: str,
        session_id: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Produce an exit-gate artifact payload compatible with ``IntakeLedger``."""
        state = self.store.inspect(namespace, session_id, principal_id=principal_id, scopes=scopes)
        return {
            "mode": STAGE_MODE,
            "session_id": session_id,
            "semantic_diff": state.get("semantic_diff"),
            "citations_lock_refreshed": bool(state.get("citations_lock_refreshed")),
            "citations_lock_sha256": state.get("citations_lock_sha256"),
            "unresolved_drift_count": int(state.get("unresolved_drift_count", 0)),
            "accepted_revision": state.get("accepted_revision"),
            "stability_review": state.get("stability_review"),
        }

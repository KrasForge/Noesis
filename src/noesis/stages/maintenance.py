"""Packaged Mode 10 (Maintenance) stage facade (NOESIS-3205, REQ-027).

Adapts ``src/kb/intake_maintenance.py``, ``src/kb/intake_maintenance_impact.py``,
and ``src/kb/intake_maintenance_actions.py`` into a pure-packaged SQLite-backed
module under ``noesis.stages``.

Guarantees (REQ-027):
- Executing a ``repair``, ``archive``, or ``delete`` (or ``refresh``) action
  requires a matching ``preview_hash`` computed from the live impact preview;
  stale or mismatched hashes fail with ``impact_changed`` without side effects.
- Updates ``remaining_queue_items`` and ``inbox_queue_cleared`` as queued items
  are resolved.
- Records ``doctor_exit_code`` (plus per-doctor codes and booleans) from both
  ``noesis_doctor`` and ``metron_doctor``.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from ..errors import NoesisError
from ._common_c import (
    DELETE_SCOPES,
    READ_SCOPES,
    WORKER_SCOPES,
    WRITE_SCOPES,
    Clock,
    check_access,
    digest,
    now_ms,
    require_namespace,
    require_positive_int,
    require_principal,
    require_scopes,
    require_text,
)

STAGE_MODE = "maintenance"
MODE_NUMBER = 10
MAINTENANCE_CONTRACT = "noesis-intake-maintenance-v1"
ACTION_RECEIPT_CONTRACT = "noesis-intake-maintenance-action-v1"
VALID_ACTIONS: frozenset[str] = frozenset({"refresh", "repair", "archive", "delete"})
SUPPORTED_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("maintenance_job", "refresh"),
        ("research_project", "repair"),
        ("research_project", "archive"),
    }
)

DoctorInput = int | Mapping[str, Any] | Callable[[], int | Mapping[str, Any]]

MAINTENANCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS maintenance_targets (
  target_id TEXT PRIMARY KEY,
  namespace TEXT NOT NULL,
  owner TEXT NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL,
  revision INTEGER NOT NULL,
  source_pin TEXT,
  latest_source_rev TEXT,
  dependents_json TEXT NOT NULL,
  holds_json TEXT NOT NULL,
  retained INTEGER NOT NULL,
  in_inbox_queue INTEGER NOT NULL,
  metadata_json TEXT NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS maintenance_target_revisions (
  target_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  snapshot_json TEXT NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (target_id, revision)
);
CREATE TABLE IF NOT EXISTS maintenance_sessions (
  session_id TEXT PRIMARY KEY,
  namespace TEXT NOT NULL,
  owner TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS maintenance_session_revisions (
  session_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_json TEXT NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (session_id, revision)
);
CREATE TABLE IF NOT EXISTS maintenance_commands (
  session_id TEXT NOT NULL,
  command_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (session_id, command_key)
);
"""


def init_maintenance_schema(conn: sqlite3.Connection) -> None:
    """Create SQLite tables for maintenance targets, impact history, and sessions."""
    conn.executescript(MAINTENANCE_SCHEMA)


def preview_hash(preview: Mapping[str, Any]) -> str:
    """Return the stable SHA-256 digest of an impact preview (excluding ``preview_hash``)."""
    return digest({key: value for key, value in preview.items() if key != "preview_hash"})


def _extract_exit_code(name: str, source: DoctorInput) -> int:
    raw = source() if callable(source) else source
    code = raw.get("exit_code") if isinstance(raw, Mapping) else raw
    if type(code) is not int:
        raise NoesisError("invalid_doctor_result", f"{name} must produce an integer exit_code")
    return code


def compute_doctor_status(
    noesis_doctor: DoctorInput,
    metron_doctor: DoctorInput,
    *,
    at_ms: int | None = None,
) -> dict[str, Any]:
    """Run/evaluate ``noesis_doctor`` and ``metron_doctor`` and combine their exit codes."""
    noesis_code = _extract_exit_code("noesis_doctor", noesis_doctor)
    metron_code = _extract_exit_code("metron_doctor", metron_doctor)
    combined = 0 if (noesis_code == 0 and metron_code == 0) else (noesis_code if noesis_code != 0 else metron_code)
    return {
        "doctor_exit_code": combined,
        "noesis_doctor_exit_code": noesis_code,
        "metron_doctor_exit_code": metron_code,
        "noesis_doctor_ok": noesis_code == 0,
        "metron_doctor_ok": metron_code == 0,
        "checked_at_ms": now_ms() if at_ms is None else at_ms,
    }


def _row_to_target(row: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "target_id": str(row[0]),
        "namespace": str(row[1]),
        "owner": str(row[2]),
        "kind": str(row[3]),
        "status": str(row[4]),
        "revision": int(row[5]),
        "source_pin": str(row[6]) if row[6] is not None else None,
        "latest_source_rev": str(row[7]) if row[7] is not None else None,
        "dependents": list(json.loads(str(row[8]))),
        "holds": list(json.loads(str(row[9]))),
        "retained": bool(row[10]),
        "in_inbox_queue": bool(row[11]),
        "metadata": dict(json.loads(str(row[12]))),
        "updated_at_ms": int(row[13]),
    }


_TARGET_COLS = (
    "target_id, namespace, owner, kind, status, revision, source_pin, latest_source_rev, "
    "dependents_json, holds_json, retained, in_inbox_queue, metadata_json, updated_at_ms"
)


class MaintenanceStore:
    """SQLite-backed Mode 10 (Maintenance) store with preview-hash guard and doctor checks."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        initialize: bool = True,
        now: Clock | None = None,
        noesis_doctor: DoctorInput | None = None,
        metron_doctor: DoctorInput | None = None,
    ) -> None:
        self.conn = conn
        self._now = now
        self._noesis_doctor = noesis_doctor
        self._metron_doctor = metron_doctor
        if initialize:
            init_maintenance_schema(conn)

    def _clock(self) -> int:
        return now_ms(self._now)

    def _load_target(self, namespace: str, target_id: str) -> dict[str, Any]:
        row = self.conn.execute(
            f"SELECT {_TARGET_COLS} FROM maintenance_targets WHERE namespace=? AND target_id=?",
            (namespace, target_id),
        ).fetchone()
        if row is None:
            raise NoesisError("not_found", f"maintenance target {target_id!r} not found")
        return _row_to_target(tuple(row))

    def _save_target(self, target: Mapping[str, Any]) -> None:
        encoded = json.dumps(dict(target), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.conn.execute(
            "INSERT INTO maintenance_targets "
            "(target_id, namespace, owner, kind, status, revision, source_pin, latest_source_rev, "
            "dependents_json, holds_json, retained, in_inbox_queue, metadata_json, updated_at_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(target_id) DO UPDATE SET "
            "status=excluded.status, revision=excluded.revision, source_pin=excluded.source_pin, "
            "latest_source_rev=excluded.latest_source_rev, dependents_json=excluded.dependents_json, "
            "holds_json=excluded.holds_json, retained=excluded.retained, "
            "in_inbox_queue=excluded.in_inbox_queue, metadata_json=excluded.metadata_json, "
            "updated_at_ms=excluded.updated_at_ms",
            (
                target["target_id"],
                target["namespace"],
                target["owner"],
                target["kind"],
                target["status"],
                int(target["revision"]),
                target["source_pin"],
                target["latest_source_rev"],
                json.dumps(target["dependents"], sort_keys=True),
                json.dumps(target["holds"], sort_keys=True),
                1 if target["retained"] else 0,
                1 if target["in_inbox_queue"] else 0,
                json.dumps(target["metadata"], sort_keys=True),
                int(target["updated_at_ms"]),
            ),
        )
        self.conn.execute(
            "INSERT INTO maintenance_target_revisions (target_id, revision, snapshot_json, recorded_at_ms) "
            "VALUES (?, ?, ?, ?)",
            (target["target_id"], int(target["revision"]), encoded, int(target["updated_at_ms"])),
        )

    def _load_session(self, namespace: str, session_id: str, revision: int | None = None) -> dict[str, Any]:
        if revision is None:
            row = self.conn.execute(
                "SELECT content_json FROM maintenance_sessions WHERE namespace=? AND session_id=?",
                (namespace, session_id),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT r.content_json FROM maintenance_session_revisions r "
                "JOIN maintenance_sessions s ON s.session_id=r.session_id "
                "WHERE s.namespace=? AND r.session_id=? AND r.revision=?",
                (namespace, session_id, revision),
            ).fetchone()
        if row is None:
            raise NoesisError("not_found", f"maintenance session {session_id!r} not found")
        parsed: dict[str, Any] = json.loads(str(row[0]))
        return parsed

    def _persist_session(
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
            "UPDATE maintenance_sessions SET revision=?, content_json=?, updated_at_ms=? WHERE session_id=?",
            (next_rev, encoded, ts, session_id),
        )
        self.conn.execute(
            "INSERT INTO maintenance_session_revisions (session_id, revision, content_json, recorded_at_ms) "
            "VALUES (?, ?, ?, ?)",
            (session_id, next_rev, encoded, ts),
        )
        self.conn.execute(
            "INSERT INTO maintenance_commands (session_id, command_key, request_hash, revision, recorded_at_ms) "
            "VALUES (?, ?, ?, ?, ?)",
            (session_id, command_key, req_hash, next_rev, ts),
        )

    def register_target(
        self,
        namespace: str,
        target_id: str,
        *,
        kind: str,
        status: str = "active",
        source_pin: str | None = None,
        latest_source_rev: str | None = None,
        dependents: Sequence[str] = (),
        holds: Sequence[str] = (),
        retained: bool = False,
        in_inbox_queue: bool = False,
        metadata: Mapping[str, Any] | None = None,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Register or bump a maintenance target tracked by impact previews."""
        ns = require_namespace(namespace)
        tid = require_text(target_id, "target_id", limit=256)
        principal = require_principal(principal_id)
        require_scopes(scopes, WRITE_SCOPES, "intake write scope is required")
        clean_kind = require_text(kind, "kind", limit=64)
        clean_status = require_text(status, "status", limit=64)
        existing = self.conn.execute(
            "SELECT revision, owner FROM maintenance_targets WHERE target_id=?",
            (tid,),
        ).fetchone()
        if existing is not None:
            if str(existing[1]) != principal and not (scopes & WORKER_SCOPES):
                raise NoesisError("unauthorized", "only target owner or operator may update target")
            next_rev = int(existing[0]) + 1
            owner = str(existing[1])
        else:
            next_rev = 1
            owner = principal
        ts = self._clock()
        target: dict[str, Any] = {
            "target_id": tid,
            "namespace": ns,
            "owner": owner,
            "kind": clean_kind,
            "status": clean_status,
            "revision": next_rev,
            "source_pin": source_pin,
            "latest_source_rev": latest_source_rev,
            "dependents": sorted(set(dependents)),
            "holds": sorted(set(holds)),
            "retained": bool(retained),
            "in_inbox_queue": bool(in_inbox_queue),
            "metadata": dict(metadata) if metadata is not None else {},
            "updated_at_ms": ts,
        }
        self._save_target(target)
        return target

    def scan(
        self,
        namespace: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Scan registered targets in ``namespace`` and return actionable findings."""
        ns = require_namespace(namespace)
        require_principal(principal_id)
        require_scopes(scopes, READ_SCOPES, "intake read scope is required")
        rows = self.conn.execute(
            f"SELECT {_TARGET_COLS} FROM maintenance_targets WHERE namespace=? ORDER BY target_id",
            (ns,),
        ).fetchall()
        findings: list[dict[str, Any]] = []
        queue_items: list[str] = []
        for row in rows:
            t = _row_to_target(tuple(row))
            if t["status"] in {"deleted", "archived"}:
                continue
            if t["in_inbox_queue"]:
                queue_items.append(t["target_id"])
            finding_kind: str | None = None
            suggested_action: str | None = None
            if t["kind"] == "maintenance_job" and t["status"] == "failed":
                finding_kind = "failed_maintenance_job"
                suggested_action = "refresh"
            elif (
                t["kind"] == "research_project"
                and t["source_pin"]
                and t["latest_source_rev"]
                and t["source_pin"] != t["latest_source_rev"]
            ):
                finding_kind = "superseded_research_source"
                suggested_action = "repair"
            elif t["kind"] == "research_project" and t["status"] in {"stale", "inactive"}:
                finding_kind = "stale_research_project"
                suggested_action = "archive"
            elif t["retained"] and t["status"] in {"expired", "retired"}:
                finding_kind = "retention_candidate"
                suggested_action = "delete"
            if finding_kind is not None:
                fid = "finding:" + digest([ns, t["target_id"], finding_kind])[:20]
                findings.append(
                    {
                        "id": fid,
                        "kind": finding_kind,
                        "suggested_action": suggested_action,
                        "target": {"id": t["target_id"], "kind": t["kind"]},
                        "status": "open",
                    }
                )
        return {
            "namespace": ns,
            "findings": findings,
            "inbox_queue_items": sorted(queue_items),
            "remaining_queue_items": len(queue_items),
            "scanned_at_ms": self._clock(),
        }

    def start(
        self,
        namespace: str,
        session_id: str,
        *,
        findings: Sequence[Mapping[str, Any]] | None = None,
        inbox_queue_items: Sequence[str] | None = None,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Start a typed Maintenance review session with a findings and queue snapshot."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        require_scopes(scopes, WRITE_SCOPES, "intake write scope is required")
        if findings is None or inbox_queue_items is None:
            scanned = self.scan(ns, principal_id=principal, scopes=scopes)
            snapshot_findings = [dict(f) for f in (findings if findings is not None else scanned["findings"])]
            queue = sorted(set(inbox_queue_items if inbox_queue_items is not None else scanned["inbox_queue_items"]))
        else:
            snapshot_findings = [dict(f) for f in findings]
            queue = sorted(set(inbox_queue_items))

        req_hash = digest([snapshot_findings, queue])
        existing_row = self.conn.execute(
            "SELECT content_json FROM maintenance_sessions WHERE session_id=?",
            (sid,),
        ).fetchone()
        if existing_row is not None:
            existing: dict[str, Any] = json.loads(str(existing_row[0]))
            check_access(existing, principal, scopes, write=True)
            if existing.get("start_hash") != req_hash or existing.get("namespace") != ns:
                raise NoesisError("idempotency_conflict", "session_id already exists with different snapshot")
            return {**existing, "idempotent": True}

        ts = self._clock()
        state: dict[str, Any] = {
            "session_id": sid,
            "namespace": ns,
            "owner": principal,
            "mode": STAGE_MODE,
            "maintenance_contract": MAINTENANCE_CONTRACT,
            "revision": 1,
            "start_hash": req_hash,
            "findings": snapshot_findings,
            "dispositions": {},
            "actions": [],
            "inbox_queue_items": queue,
            "remaining_queue_items": len(queue),
            "inbox_queue_cleared": len(queue) == 0,
            "doctor_exit_code": None,
            "noesis_doctor_exit_code": None,
            "metron_doctor_exit_code": None,
            "noesis_doctor_ok": None,
            "metron_doctor_ok": None,
            "doctor_status": None,
            "created_at_ms": ts,
            "updated_at_ms": ts,
        }
        encoded = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.conn.execute("SAVEPOINT maintenance_start")
        try:
            self.conn.execute(
                "INSERT INTO maintenance_sessions "
                "(session_id, namespace, owner, revision, content_json, created_at_ms, updated_at_ms) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sid, ns, principal, 1, encoded, ts, ts),
            )
            self.conn.execute(
                "INSERT INTO maintenance_session_revisions (session_id, revision, content_json, recorded_at_ms) "
                "VALUES (?, ?, ?, ?)",
                (sid, 1, encoded, ts),
            )
            self.conn.execute("RELEASE SAVEPOINT maintenance_start")
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT maintenance_start")
            self.conn.execute("RELEASE SAVEPOINT maintenance_start")
            raise
        return {**state, "idempotent": False}

    def record_finding(
        self,
        namespace: str,
        session_id: str,
        command_key: str,
        *,
        expected_revision: int,
        finding_id: str,
        disposition: str,
        notes: str,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Record a caller-reported disposition for a finding in the review snapshot."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        key = require_text(command_key, "command_key", limit=256)
        exp_rev = require_positive_int(expected_revision, "expected_revision")
        fid = require_text(finding_id, "finding_id", limit=128)
        disp = require_text(disposition, "disposition", limit=64)
        clean_notes = require_text(notes, "notes", limit=2000)
        req_hash = digest(["record_finding", fid, disp, clean_notes])

        self.conn.execute("SAVEPOINT maintenance_record_finding")
        try:
            state = self._load_session(ns, sid)
            check_access(state, principal, scopes, write=True)
            replay = self.conn.execute(
                "SELECT request_hash, revision FROM maintenance_commands WHERE session_id=? AND command_key=?",
                (sid, key),
            ).fetchone()
            if replay is not None:
                if str(replay[0]) != req_hash:
                    raise NoesisError("idempotency_conflict", "command_key identifies another maintenance command")
                prior = self._load_session(ns, sid, int(replay[1]))
                self.conn.execute("RELEASE SAVEPOINT maintenance_record_finding")
                return {**prior, "idempotent": True}
            if int(state["revision"]) != exp_rev:
                raise NoesisError("revision_conflict", "maintenance session changed; inspect before retry")
            if fid not in {item["id"] for item in state["findings"]}:
                raise NoesisError("finding_not_found", "finding is not in this review snapshot")
            ts = self._clock()
            updated = dict(state)
            dispositions = dict(state["dispositions"])
            dispositions[fid] = {"disposition": disp, "notes": clean_notes, "basis": "caller_reported", "at_ms": ts}
            updated["dispositions"] = dispositions
            updated["revision"] = exp_rev + 1
            updated["updated_at_ms"] = ts
            self._persist_session(sid, key, req_hash, updated, ts)
            self.conn.execute("RELEASE SAVEPOINT maintenance_record_finding")
            return {**updated, "idempotent": False}
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT maintenance_record_finding")
            self.conn.execute("RELEASE SAVEPOINT maintenance_record_finding")
            raise

    def preview_impact(
        self,
        namespace: str,
        session_id: str,
        finding_id: str,
        action: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Compute the live impact preview and its deterministic ``preview_hash``."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        fid = require_text(finding_id, "finding_id", limit=128)
        principal = require_principal(principal_id)
        if action not in VALID_ACTIONS:
            raise NoesisError("invalid_action", "action must be refresh, repair, archive, or delete")
        state = self._load_session(ns, sid)
        check_access(state, principal, scopes, write=False)
        finding = next((item for item in state["findings"] if item["id"] == fid), None)
        if finding is None:
            raise NoesisError("finding_not_found", "finding is not in this review snapshot")
        target_info = finding["target"]
        target = self._load_target(ns, str(target_info["id"]))
        blocked_reasons: list[str] = []
        if action == "delete":
            if target["holds"]:
                blocked_reasons.append("active_holds")
            if target["source_pin"]:
                blocked_reasons.append("active_source_pin")
            if target["dependents"]:
                blocked_reasons.append("retained_dependents")
        preview: dict[str, Any] = {
            "finding_id": fid,
            "action": action,
            "target": {
                "id": target["target_id"],
                "kind": target["kind"],
                "status": target["status"],
                "revision": target["revision"],
                "source_pin": target["source_pin"],
                "latest_source_rev": target["latest_source_rev"],
                "retained": target["retained"],
            },
            "dependents": target["dependents"],
            "holds": target["holds"],
            "clears_queue_item": target["target_id"] in state["inbox_queue_items"] or fid in state["inbox_queue_items"],
            "blocked_reasons": blocked_reasons,
            "allowed": not blocked_reasons,
        }
        return {**preview, "preview_hash": preview_hash(preview)}

    def _resolve_doctors(
        self,
        noesis_doctor: DoctorInput | None,
        metron_doctor: DoctorInput | None,
    ) -> tuple[DoctorInput, DoctorInput]:
        n_doc = noesis_doctor if noesis_doctor is not None else self._noesis_doctor
        m_doc = metron_doctor if metron_doctor is not None else self._metron_doctor
        if n_doc is None or m_doc is None:
            raise NoesisError(
                "doctor_unavailable",
                "both noesis_doctor and metron_doctor must be provided",
            )
        return n_doc, m_doc

    def execute(
        self,
        namespace: str,
        session_id: str,
        command_key: str,
        *,
        expected_revision: int,
        finding_id: str,
        action: str,
        reviewed_preview_hash: str,
        confirm_delete: bool = False,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        noesis_doctor: DoctorInput | None = None,
        metron_doctor: DoctorInput | None = None,
    ) -> dict[str, Any]:
        """Execute a preview-hash-bound maintenance action and record doctor exit codes."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        key = require_text(command_key, "command_key", limit=256)
        exp_rev = require_positive_int(expected_revision, "expected_revision")
        fid = require_text(finding_id, "finding_id", limit=128)
        preview_digest = require_text(reviewed_preview_hash, "preview_hash", limit=128)
        principal = require_principal(principal_id)
        if action not in VALID_ACTIONS:
            raise NoesisError("invalid_action", "execute refresh, repair, archive, or delete")
        if type(confirm_delete) is not bool:
            raise NoesisError("invalid_input", "confirm_delete must be a boolean")

        req_hash = digest(["execute", fid, action, preview_digest, confirm_delete])

        # Handle idempotent replay before checking live preview hash (since state changed).
        state = self._load_session(ns, sid)
        check_access(state, principal, scopes, write=True)
        replay = self.conn.execute(
            "SELECT request_hash, revision FROM maintenance_commands WHERE session_id=? AND command_key=?",
            (sid, key),
        ).fetchone()
        if replay is not None:
            if str(replay[0]) != req_hash:
                raise NoesisError("idempotency_conflict", "command_key identifies another maintenance action")
            prior = self._load_session(ns, sid, int(replay[1]))
            last_action = prior["actions"][-1] if prior["actions"] else None
            return {**prior, "maintenance_action": last_action, "idempotent": True}

        if int(state["revision"]) != exp_rev:
            raise NoesisError("revision_conflict", "maintenance session changed; inspect before retry")

        # Require matching live impact preview hash (REQ-027).
        preview = self.preview_impact(ns, sid, fid, action, principal_id=principal, scopes=scopes)
        if preview_hash(preview) != preview_digest:
            raise NoesisError("impact_changed", "impact changed since preview; preview again before executing")

        target_meta = preview["target"]
        target_kind = str(target_meta["kind"])
        if action == "delete":
            if not confirm_delete:
                raise NoesisError("delete_confirmation_required", "set confirm_delete=True to execute delete")
            require_scopes(scopes, DELETE_SCOPES, "retention delete scope is required")
            if preview["blocked_reasons"]:
                raise NoesisError(
                    "retention_blocked",
                    f"delete blocked by: {', '.join(preview['blocked_reasons'])}",
                )
        elif (target_kind, action) not in SUPPORTED_PAIRS:
            raise NoesisError(
                "action_unsupported",
                f"{action} is not executable for {target_kind} findings",
            )
        elif action == "refresh":
            require_scopes(scopes, WORKER_SCOPES, "operator or maintenance admin scope is required")

        # Ensure both doctors are available BEFORE mutating state.
        n_doc, m_doc = self._resolve_doctors(noesis_doctor, metron_doctor)

        self.conn.execute("SAVEPOINT maintenance_execute")
        try:
            target = self._load_target(ns, str(target_meta["id"]))
            ts = self._clock()
            prior_revision = int(target["revision"])
            updated_target = dict(target)
            updated_target["revision"] = prior_revision + 1
            updated_target["updated_at_ms"] = ts

            if action == "refresh":
                updated_target["status"] = "queued"
                updated_target["in_inbox_queue"] = False
            elif action == "repair":
                if not target["latest_source_rev"]:
                    raise NoesisError("source_unavailable", "the current source revision is unavailable")
                updated_target["source_pin"] = target["latest_source_rev"]
                updated_target["status"] = "active"
                updated_target["in_inbox_queue"] = False
            elif action == "archive":
                updated_target["status"] = "archived"
                updated_target["in_inbox_queue"] = False
            else:
                updated_target["status"] = "deleted"
                updated_target["deleted_at_ms"] = ts
                updated_target["in_inbox_queue"] = False

            self._save_target(updated_target)

            # Evaluate doctors and record combined + per-doctor exit codes (REQ-027).
            doctor_status = compute_doctor_status(n_doc, m_doc, at_ms=ts)

            # Update inbox queue state (REQ-027).
            remaining_queue = [item for item in state["inbox_queue_items"] if item not in {target["target_id"], fid}]
            queue_cleared = len(remaining_queue) == 0

            updated_findings = [
                {**item, "status": "resolved", "resolved_action": action, "resolved_at_ms": ts}
                if item["id"] == fid
                else dict(item)
                for item in state["findings"]
            ]
            receipt: dict[str, Any] = {
                "contract": ACTION_RECEIPT_CONTRACT,
                "finding_id": fid,
                "action": action,
                "target_id": target["target_id"],
                "target_kind": target_kind,
                "preview_hash": preview_digest,
                "prior_target_revision": prior_revision,
                "new_target_revision": int(updated_target["revision"]),
                "new_target_status": updated_target["status"],
                "inbox_queue_cleared": queue_cleared,
                "remaining_queue_items": len(remaining_queue),
                "doctor_exit_code": doctor_status["doctor_exit_code"],
                "noesis_doctor_exit_code": doctor_status["noesis_doctor_exit_code"],
                "metron_doctor_exit_code": doctor_status["metron_doctor_exit_code"],
                "noesis_doctor_ok": doctor_status["noesis_doctor_ok"],
                "metron_doctor_ok": doctor_status["metron_doctor_ok"],
                "executed_at_ms": ts,
            }
            updated_state = dict(state)
            updated_state["findings"] = updated_findings
            updated_state["actions"] = [*state["actions"], receipt]
            updated_state["inbox_queue_items"] = remaining_queue
            updated_state["remaining_queue_items"] = len(remaining_queue)
            updated_state["inbox_queue_cleared"] = queue_cleared
            updated_state["doctor_exit_code"] = doctor_status["doctor_exit_code"]
            updated_state["noesis_doctor_exit_code"] = doctor_status["noesis_doctor_exit_code"]
            updated_state["metron_doctor_exit_code"] = doctor_status["metron_doctor_exit_code"]
            updated_state["noesis_doctor_ok"] = doctor_status["noesis_doctor_ok"]
            updated_state["metron_doctor_ok"] = doctor_status["metron_doctor_ok"]
            updated_state["doctor_status"] = doctor_status
            updated_state["revision"] = exp_rev + 1
            updated_state["updated_at_ms"] = ts
            self._persist_session(sid, key, req_hash, updated_state, ts)
            self.conn.execute("RELEASE SAVEPOINT maintenance_execute")
            return {**updated_state, "maintenance_action": receipt, "idempotent": False}
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT maintenance_execute")
            self.conn.execute("RELEASE SAVEPOINT maintenance_execute")
            raise

    def assess_health(
        self,
        namespace: str,
        session_id: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        noesis_doctor: DoctorInput | None = None,
        metron_doctor: DoctorInput | None = None,
    ) -> dict[str, Any]:
        """Assess maintenance session health combining queue state and doctor exit codes."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        state = self._load_session(ns, sid)
        check_access(state, principal, scopes, write=False)
        doc_status: Any
        if (
            noesis_doctor is not None
            or metron_doctor is not None
            or (self._noesis_doctor is not None and self._metron_doctor is not None)
        ):
            n_doc, m_doc = self._resolve_doctors(noesis_doctor, metron_doctor)
            doc_status = compute_doctor_status(n_doc, m_doc, at_ms=self._clock())
        else:
            doc_status = state.get("doctor_status")
        open_findings = sum(1 for item in state["findings"] if item.get("status") != "resolved")
        doctor_code = doc_status["doctor_exit_code"] if isinstance(doc_status, Mapping) else None
        healthy = open_findings == 0 and bool(state["inbox_queue_cleared"]) and doctor_code == 0
        return {
            "session_id": sid,
            "namespace": ns,
            "open_findings": open_findings,
            "remaining_queue_items": int(state["remaining_queue_items"]),
            "inbox_queue_cleared": bool(state["inbox_queue_cleared"]),
            "doctor_exit_code": doctor_code,
            "noesis_doctor_ok": doc_status["noesis_doctor_ok"] if isinstance(doc_status, Mapping) else None,
            "metron_doctor_ok": doc_status["metron_doctor_ok"] if isinstance(doc_status, Mapping) else None,
            "healthy": healthy,
        }

    def inspect(
        self,
        namespace: str,
        session_id: str,
        *,
        revision: int | None = None,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Inspect a maintenance session at latest or specified revision."""
        ns = require_namespace(namespace)
        sid = require_text(session_id, "session_id", limit=128)
        principal = require_principal(principal_id)
        state = self._load_session(ns, sid, revision)
        check_access(state, principal, scopes, write=False)
        return state


class MaintenanceStage:
    """Packaged facade for Mode 10 (Maintenance)."""

    mode: str = STAGE_MODE
    mode_number: int = MODE_NUMBER

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        now: Clock | None = None,
        noesis_doctor: DoctorInput | None = None,
        metron_doctor: DoctorInput | None = None,
    ) -> None:
        self.conn = conn
        init_maintenance_schema(conn)
        self.store = MaintenanceStore(
            conn,
            initialize=False,
            now=now,
            noesis_doctor=noesis_doctor,
            metron_doctor=metron_doctor,
        )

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
            "inbox_queue_cleared": bool(state["inbox_queue_cleared"]),
            "remaining_queue_items": int(state["remaining_queue_items"]),
            "doctor_exit_code": state["doctor_exit_code"],
            "noesis_doctor_exit_code": state["noesis_doctor_exit_code"],
            "metron_doctor_exit_code": state["metron_doctor_exit_code"],
            "noesis_doctor_ok": state["noesis_doctor_ok"],
            "metron_doctor_ok": state["metron_doctor_ok"],
            "actions": list(state["actions"]),
        }

"""Pure-packaged Externalization stage facade (Mode 7 / REQ-024).

Adapts ``src/kb/intake_playbooks.py`` into a stdlib-only SQLite facade that
emits ``release_bundle`` and ``artifact_hash`` with reproducible double-build
``build_hashes`` or ``pii_scrubbed=True`` while always keeping
``publication_authorized=False``.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from noesis.stages._common import (
    Clock,
    StageError,
    canonical_json,
    ensure_wal_connection,
    now_ms,
    require_publication_forbidden,
    require_text,
    sha256_bytes,
    sha256_json,
)

PLAYBOOK_CONTRACT = "noesis-intake-playbook-v1"
PLAYBOOK_RUN_CONTRACT = "noesis-intake-playbook-run-v1"
RELEASE_BUNDLE_CONTRACT = "noesis-externalization-bundle-v1"
ARTIFACT_KINDS: frozenset[str] = frozenset(
    {"playbook", "checklist", "template", "default_configuration", "automation_rule"}
)
PROMOTABLE_MODES: frozenset[str] = frozenset({"Problem-Solving", "Creation", "Deep Research"})

_PII_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\b(?:ghp_|gho_|sk-|AKIA)[A-Za-z0-9_-]{8,}\b"), "[REDACTED_SECRET]"),
    (re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"), "[REDACTED_PHONE]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IP]"),
)

_DDL = """
CREATE TABLE IF NOT EXISTS stage_playbooks (
    playbook_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    request_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    revision INTEGER NOT NULL,
    UNIQUE(namespace, owner, request_key)
);
CREATE TABLE IF NOT EXISTS stage_playbook_revisions (
    playbook_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    content_json TEXT NOT NULL,
    PRIMARY KEY(playbook_id, revision),
    FOREIGN KEY(playbook_id) REFERENCES stage_playbooks(playbook_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS stage_playbook_runs (
    run_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    playbook_id TEXT NOT NULL,
    request_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    revision INTEGER NOT NULL,
    state_json TEXT NOT NULL,
    UNIQUE(namespace, owner, request_key),
    FOREIGN KEY(playbook_id) REFERENCES stage_playbooks(playbook_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS stage_playbook_release_bundles (
    bundle_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    source_id TEXT NOT NULL,
    artifact_hash TEXT NOT NULL,
    bundle_json TEXT NOT NULL
);
"""


def scrub_pii(value: Any) -> tuple[Any, int]:
    """Deterministically scrub PII patterns from nested JSON-compatible data."""
    replacements = 0
    if isinstance(value, str):
        text = value
        for pattern, marker in _PII_PATTERNS:
            text, count = pattern.subn(marker, text)
            replacements += count
        return text, replacements
    if isinstance(value, Mapping):
        scrubbed_map: dict[str, Any] = {}
        for key, item in value.items():
            clean_item, count = scrub_pii(item)
            scrubbed_map[str(key)] = clean_item
            replacements += count
        return scrubbed_map, replacements
    if isinstance(value, list):
        scrubbed_list: list[Any] = []
        for item in value:
            clean_item, count = scrub_pii(item)
            scrubbed_list.append(clean_item)
            replacements += count
        return scrubbed_list, replacements
    if isinstance(value, tuple):
        scrubbed_tuple: list[Any] = []
        for item in value:
            clean_item, count = scrub_pii(item)
            scrubbed_tuple.append(clean_item)
            replacements += count
        return scrubbed_tuple, replacements
    return value, 0


def _digest_build_output(output: Any) -> str:
    if isinstance(output, bytes):
        return sha256_bytes(output)
    if isinstance(output, str):
        return sha256_bytes(output.encode("utf-8"))
    return sha256_json(output)


def compute_double_build_hashes(builder: Callable[[], Any]) -> list[str]:
    """Execute ``builder`` twice and enforce reproducible identical SHA-256 digests."""
    first = _digest_build_output(builder())
    second = _digest_build_output(builder())
    if first != second:
        raise StageError(
            "non_reproducible_build",
            f"double-build produced divergent hashes: {first} != {second}",
        )
    return [first, second]


def _validate_steps(steps: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(steps, Sequence) or isinstance(steps, (str, bytes)) or not steps:
        raise StageError("invalid_playbook", "steps must be a nonempty list")
    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, raw in enumerate(steps):
        if not isinstance(raw, Mapping):
            raise StageError("invalid_playbook", f"step {idx} must be an object")
        step_id = require_text(raw.get("id") or f"step-{idx + 1}", f"steps[{idx}].id", limit=256)
        if step_id in seen_ids:
            raise StageError("invalid_playbook", f"duplicate step id: {step_id}")
        seen_ids.add(step_id)
        instruction = require_text(raw.get("instruction") or raw.get("action"), f"steps[{idx}].instruction")
        check = require_text(raw.get("verification") or raw.get("check"), f"steps[{idx}].verification")
        normalized.append({"id": step_id, "instruction": instruction, "verification": check})
    return normalized


def _validate_strings(values: Sequence[str], field: str) -> list[str]:
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
        raise StageError("invalid_playbook", f"{field} must be a list of strings")
    return [require_text(item, field, limit=2000) for item in values]


def build_release_bundle(
    *,
    source_kind: str,
    source_id: str,
    source_revision: int,
    payload: Mapping[str, Any],
    builder: Callable[[], Any] | None = None,
    apply_pii_scrub: bool = False,
    site_zip: str | None = None,
    public_garden: bool = False,
    publication_authorized: bool | None = None,
) -> dict[str, Any]:
    """Build a deterministic externalization release bundle."""
    require_publication_forbidden(publication_authorized)
    clean_payload: dict[str, Any]
    pii_scrubbed = False
    redactions = 0
    if apply_pii_scrub or public_garden or site_zip is not None:
        scrubbed, redactions = scrub_pii(dict(payload))
        clean_payload = scrubbed
        pii_scrubbed = True
    else:
        clean_payload = dict(payload)

    effective_builder: Callable[[], Any]
    if builder is not None:
        effective_builder = builder
    else:
        effective_builder = lambda: clean_payload  # noqa: E731

    build_hashes = compute_double_build_hashes(effective_builder)
    reproducible_verified = True
    artifact_hash = build_hashes[0]

    bundle_id = "bundle:" + sha256_json(
        [source_kind, source_id, source_revision, artifact_hash, pii_scrubbed]
    )[:32]
    bundle: dict[str, Any] = {
        "contract": RELEASE_BUNDLE_CONTRACT,
        "bundle_id": bundle_id,
        "source_kind": source_kind,
        "source_id": source_id,
        "source_revision": source_revision,
        "artifact_hash": artifact_hash,
        "build_hashes": build_hashes,
        "reproducible_build_verified": reproducible_verified,
        "pii_scrubbed": pii_scrubbed,
        "pii_redactions": redactions,
        "publication_authorized": False,
        "payload": clean_payload,
    }
    if site_zip is not None:
        bundle["site_zip"] = require_text(site_zip, "site_zip", limit=1000)
    if public_garden:
        bundle["public_garden"] = True
    return bundle


def build_externalization_exit_artifact(
    bundle: Mapping[str, Any],
    *,
    playbook_id: str | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Project a release bundle into a Mode 7 exit artifact."""
    artifact: dict[str, Any] = {
        "contract": RELEASE_BUNDLE_CONTRACT,
        "release_bundle": dict(bundle),
        "artifact_hash": bundle["artifact_hash"],
        "build_hashes": list(bundle["build_hashes"]),
        "reproducible_build_verified": bool(bundle["reproducible_build_verified"]),
        "pii_scrubbed": bool(bundle["pii_scrubbed"]),
        "publication_authorized": False,
    }
    if bundle.get("site_zip") is not None:
        artifact["site_zip"] = bundle["site_zip"]
    if bundle.get("public_garden") is True:
        artifact["public_garden"] = True
    if playbook_id is not None:
        artifact["playbook_id"] = playbook_id
    if run_id is not None:
        artifact["run_id"] = run_id
    return artifact


class ExternalizationStage:
    """Durable SQLite facade for Mode 7 (Externalization)."""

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

    def _save_bundle(self, namespace: str, bundle: dict[str, Any]) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO stage_playbook_release_bundles VALUES (?, ?, ?, ?, ?, ?)",
            (
                bundle["bundle_id"],
                namespace,
                bundle["source_kind"],
                bundle["source_id"],
                bundle["artifact_hash"],
                canonical_json(bundle),
            ),
        )

    def _load_playbook(self, namespace: str, playbook_id: str, revision: int | None = None) -> dict[str, Any]:
        meta = self.conn.execute(
            "SELECT revision FROM stage_playbooks WHERE namespace = ? AND playbook_id = ?",
            (namespace, playbook_id),
        ).fetchone()
        if meta is None:
            raise StageError("not_found", f"playbook not found: {playbook_id}")
        target_rev = int(meta[0]) if revision is None else revision
        row = self.conn.execute(
            "SELECT content_json FROM stage_playbook_revisions WHERE playbook_id = ? AND revision = ?",
            (playbook_id, target_rev),
        ).fetchone()
        if row is None:
            raise StageError("not_found", f"playbook revision {target_rev} not found: {playbook_id}")
        loaded: dict[str, Any] = json.loads(row[0])
        return loaded

    def promote_problem(
        self,
        namespace: str,
        problem_state: Mapping[str, Any],
        request_key: str,
        *,
        title: str,
        prerequisites: Sequence[str],
        environment: str,
        steps: Sequence[Mapping[str, Any]],
        verification: str,
        source_rationale: str,
        artifact_kind: str = "playbook",
        builder: Callable[[], Any] | None = None,
        apply_pii_scrub: bool = False,
        site_zip: str | None = None,
        public_garden: bool = False,
        publication_authorized: bool | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        """Promote a verified Problem-Solving session into a reusable playbook with release bundle."""
        require_publication_forbidden(publication_authorized)
        if not isinstance(problem_state, Mapping):
            raise StageError("unverified_problem", "problem_state must be a mapping")
        data = problem_state.get("data", {})
        verified = bool(
            (isinstance(data, Mapping) and (data.get("verified") is True or data.get("blocker_resolved") is True))
            or problem_state.get("verified") is True
            or problem_state.get("blocker_resolved") is True
        )
        if problem_state.get("mode") != "Problem-Solving" or problem_state.get("status") != "completed" or not verified:
            raise StageError(
                "unverified_problem",
                "complete a typed, verified Problem-Solving session before promotion",
            )
        return self.promote_work(
            namespace,
            source_mode="Problem-Solving",
            source_id=require_text(problem_state.get("session_id"), "problem_state.session_id", limit=256),
            source_revision=int(problem_state.get("revision", 1)),
            request_key=request_key,
            title=title,
            prerequisites=prerequisites,
            environment=environment,
            steps=steps,
            verification=verification,
            source_rationale=source_rationale,
            artifact_kind=artifact_kind,
            builder=builder,
            apply_pii_scrub=apply_pii_scrub,
            site_zip=site_zip,
            public_garden=public_garden,
            publication_authorized=publication_authorized,
            principal_id=principal_id,
        )

    def promote_work(
        self,
        namespace: str,
        *,
        source_mode: str,
        source_id: str,
        source_revision: int,
        request_key: str,
        title: str,
        prerequisites: Sequence[str],
        environment: str,
        steps: Sequence[Mapping[str, Any]],
        verification: str,
        source_rationale: str,
        artifact_kind: str = "playbook",
        builder: Callable[[], Any] | None = None,
        apply_pii_scrub: bool = False,
        site_zip: str | None = None,
        public_garden: bool = False,
        publication_authorized: bool | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        """Promote a verified work artifact into a durable playbook with reproducible release bundle."""
        require_publication_forbidden(publication_authorized)
        ns = require_text(namespace, "namespace", limit=256)
        req_key = require_text(request_key, "request_key", limit=256)
        owner = require_text(principal_id, "principal_id", limit=256)
        if source_mode not in PROMOTABLE_MODES:
            raise StageError(
                "invalid_source_mode",
                f"source_mode must be one of: {', '.join(sorted(PROMOTABLE_MODES))}",
            )
        if artifact_kind not in ARTIFACT_KINDS:
            raise StageError(
                "invalid_artifact_kind",
                f"artifact_kind must be one of: {', '.join(sorted(ARTIFACT_KINDS))}",
            )
        if type(source_revision) is not int or source_revision < 1:
            raise StageError("invalid_revision", "source_revision must be a positive integer")
        clean_title = require_text(title, "title", limit=1000)
        clean_prereqs = _validate_strings(prerequisites, "prerequisites")
        clean_env = require_text(environment, "environment", limit=2000)
        clean_steps = _validate_steps(steps)
        clean_verif = require_text(verification, "verification")
        clean_rationale = require_text(source_rationale, "source_rationale")
        clean_source_id = require_text(source_id, "source_id", limit=256)

        payload_core: dict[str, Any] = {
            "source_mode": source_mode,
            "source_id": clean_source_id,
            "source_revision": source_revision,
            "artifact_kind": artifact_kind,
            "title": clean_title,
            "prerequisites": clean_prereqs,
            "environment": clean_env,
            "steps": clean_steps,
            "verification": clean_verif,
            "source_rationale": clean_rationale,
        }
        req_hash = sha256_json(
            {
                **payload_core,
                "apply_pii_scrub": apply_pii_scrub,
                "site_zip": site_zip,
                "public_garden": public_garden,
            }
        )
        prior = self.conn.execute(
            "SELECT playbook_id, request_hash FROM stage_playbooks "
            "WHERE namespace = ? AND owner = ? AND request_key = ?",
            (ns, owner, req_key),
        ).fetchone()
        if prior is not None:
            if prior[1] != req_hash:
                raise StageError("idempotency_conflict", "request_key was already used with a different payload")
            cached = self._load_playbook(ns, str(prior[0]))
            cached["publication_authorized"] = False
            cached["idempotent"] = True
            return cached

        playbook_id = "playbook:" + sha256_json([ns, owner, req_key])[:32]
        bundle = build_release_bundle(
            source_kind=artifact_kind,
            source_id=playbook_id,
            source_revision=1,
            payload=payload_core,
            builder=builder,
            apply_pii_scrub=apply_pii_scrub,
            site_zip=site_zip,
            public_garden=public_garden,
            publication_authorized=publication_authorized,
        )
        state: dict[str, Any] = {
            "contract": PLAYBOOK_CONTRACT,
            "playbook_id": playbook_id,
            "namespace": ns,
            "owner": owner,
            "revision": 1,
            **bundle["payload"],
            "release_bundle": bundle,
            "artifact_hash": bundle["artifact_hash"],
            "build_hashes": bundle["build_hashes"],
            "reproducible_build_verified": bundle["reproducible_build_verified"],
            "pii_scrubbed": bundle["pii_scrubbed"],
            "publication_authorized": False,
            "promoted_at_ms": self.now(),
        }
        if "site_zip" in bundle:
            state["site_zip"] = bundle["site_zip"]
        if bundle.get("public_garden") is True:
            state["public_garden"] = True
        state["artifact"] = build_externalization_exit_artifact(bundle, playbook_id=playbook_id)

        self.conn.execute(
            "INSERT INTO stage_playbooks VALUES (?, ?, ?, ?, ?, ?)",
            (playbook_id, ns, owner, req_key, req_hash, 1),
        )
        self.conn.execute(
            "INSERT INTO stage_playbook_revisions VALUES (?, ?, ?)",
            (playbook_id, 1, canonical_json(state)),
        )
        self._save_bundle(ns, bundle)
        result = dict(state)
        result["idempotent"] = False
        return result

    def record_run(
        self,
        namespace: str,
        playbook_id: str,
        request_key: str,
        *,
        step_results: Sequence[Mapping[str, Any]],
        playbook_revision: int | None = None,
        builder: Callable[[], Any] | None = None,
        apply_pii_scrub: bool = False,
        site_zip: str | None = None,
        public_garden: bool = False,
        publication_authorized: bool | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        """Record a guided playbook run with reproducible ``release_bundle`` and ``artifact_hash``."""
        require_publication_forbidden(publication_authorized)
        ns = require_text(namespace, "namespace", limit=256)
        pid = require_text(playbook_id, "playbook_id", limit=256)
        req_key = require_text(request_key, "request_key", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        playbook = self._load_playbook(ns, pid, playbook_revision)
        if playbook["owner"] != actor:
            raise StageError("forbidden", "only the playbook owner may record runs")
        if not isinstance(step_results, Sequence) or isinstance(step_results, (str, bytes)) or not step_results:
            raise StageError("invalid_run", "step_results must be a nonempty list")

        normalized_results: list[dict[str, Any]] = []
        valid_step_ids = {step["id"] for step in playbook["steps"]}
        for idx, raw in enumerate(step_results):
            if not isinstance(raw, Mapping):
                raise StageError("invalid_run", f"step_results[{idx}] must be an object")
            step_id = require_text(raw.get("step_id"), f"step_results[{idx}].step_id", limit=256)
            if step_id not in valid_step_ids:
                raise StageError("invalid_run", f"unknown playbook step_id: {step_id}")
            status = require_text(raw.get("status"), f"step_results[{idx}].status", limit=64)
            if status not in {"passed", "failed", "skipped"}:
                raise StageError("invalid_run", f"invalid step status: {status}")
            output = require_text(raw.get("output"), f"step_results[{idx}].output")
            normalized_results.append({"step_id": step_id, "status": status, "output": output})

        req_hash = sha256_json(
            {
                "playbook_id": pid,
                "playbook_revision": playbook["revision"],
                "step_results": normalized_results,
                "apply_pii_scrub": apply_pii_scrub,
                "site_zip": site_zip,
                "public_garden": public_garden,
            }
        )
        prior = self.conn.execute(
            """
            SELECT request_hash, state_json FROM stage_playbook_runs
            WHERE namespace = ? AND owner = ? AND request_key = ?
            """,
            (ns, actor, req_key),
        ).fetchone()
        if prior is not None:
            if prior[0] != req_hash:
                raise StageError("idempotency_conflict", "request_key was already used with a different payload")
            cached: dict[str, Any] = json.loads(prior[1])
            cached["publication_authorized"] = False
            cached["idempotent"] = True
            return cached

        run_id = "playbook-run:" + sha256_json([ns, actor, req_key])[:32]
        run_payload = {
            "run_id": run_id,
            "playbook_id": pid,
            "playbook_revision": playbook["revision"],
            "step_results": normalized_results,
            "all_passed": all(item["status"] == "passed" for item in normalized_results),
        }
        bundle = build_release_bundle(
            source_kind="playbook_run",
            source_id=run_id,
            source_revision=1,
            payload=run_payload,
            builder=builder,
            apply_pii_scrub=apply_pii_scrub,
            site_zip=site_zip,
            public_garden=public_garden,
            publication_authorized=publication_authorized,
        )
        state: dict[str, Any] = {
            "contract": PLAYBOOK_RUN_CONTRACT,
            "run_id": run_id,
            "namespace": ns,
            "owner": actor,
            "revision": 1,
            **bundle["payload"],
            "release_bundle": bundle,
            "artifact_hash": bundle["artifact_hash"],
            "build_hashes": bundle["build_hashes"],
            "reproducible_build_verified": bundle["reproducible_build_verified"],
            "pii_scrubbed": bundle["pii_scrubbed"],
            "publication_authorized": False,
            "recorded_at_ms": self.now(),
        }
        if "site_zip" in bundle:
            state["site_zip"] = bundle["site_zip"]
        if bundle.get("public_garden") is True:
            state["public_garden"] = True
        state["artifact"] = build_externalization_exit_artifact(bundle, playbook_id=pid, run_id=run_id)

        self.conn.execute(
            "INSERT INTO stage_playbook_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, ns, actor, pid, req_key, req_hash, 1, canonical_json(state)),
        )
        self._save_bundle(ns, bundle)
        result = dict(state)
        result["idempotent"] = False
        return result

    def inspect_playbook(
        self,
        namespace: str,
        playbook_id: str,
        *,
        revision: int | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        ns = require_text(namespace, "namespace", limit=256)
        pid = require_text(playbook_id, "playbook_id", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        state = self._load_playbook(ns, pid, revision)
        if state["owner"] != actor:
            raise StageError("forbidden", "only the playbook owner may inspect this playbook")
        state["publication_authorized"] = False
        return state

    def inspect_run(self, namespace: str, run_id: str, *, principal_id: str) -> dict[str, Any]:
        ns = require_text(namespace, "namespace", limit=256)
        rid = require_text(run_id, "run_id", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        row = self.conn.execute(
            "SELECT state_json FROM stage_playbook_runs WHERE namespace = ? AND run_id = ?",
            (ns, rid),
        ).fetchone()
        if row is None:
            raise StageError("not_found", f"playbook run not found: {rid}")
        state: dict[str, Any] = json.loads(row[0])
        if state["owner"] != actor:
            raise StageError("forbidden", "only the run owner may inspect this run")
        state["publication_authorized"] = False
        return state

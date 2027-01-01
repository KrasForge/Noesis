"""Deep Research stage facade (Mode 3) — pure-packaged adaptation of intake_research_*.

Implements NOESIS-3205 REQ-020:
- Enforces concurrent active research project limit (``INTAKE_ACTIVE_RESEARCH_LIMIT=3``);
  attempting to open a 4th active project is rejected without mutating state.
- Computes independent origin counts via ``noesis.origins.canonical`` so high-confidence claims
  without ``>=2`` independent origins fail ``validate_exit_artifact``.
- Tracks counter-evidence searches so missing counter-evidence search fails
  ``validate_exit_artifact``.
- Isolates all DuckDB tables under ``<data_dir>/enclaves/<namespace>/stages.duckdb`` and routes
  all responses through ``noesis.mcp.spill.spill`` (2048-byte inline ceiling).
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from ..control import Control, IntakeLedger, validate_exit_artifact
from ..errors import NoesisError
from ..origins import canonical as origins_canonical
from ._store import (
    DEFAULT_NAMESPACE,
    StageStore,
    canonical_json,
    clean_bounded_list,
    clean_text,
    clean_url,
    digest,
)

ENV_ACTIVE_RESEARCH_LIMIT = "INTAKE_ACTIVE_RESEARCH_LIMIT"
DEFAULT_ACTIVE_RESEARCH_LIMIT = 3
PROJECT_STATUSES = frozenset({"active", "paused", "complete", "archived"})
CLAIM_CONFIDENCES = frozenset({"low", "medium", "high"})
CLAIM_VERDICTS = frozenset({"SUPPORTED", "CONTESTED", "REFUTED", "ABSTAIN"})

DEEP_RESEARCH_DDL = """
CREATE TABLE IF NOT EXISTS intake_research_projects(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    project_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    title TEXT NOT NULL,
    intent TEXT NOT NULL,
    status TEXT NOT NULL,
    budget_json TEXT NOT NULL,
    spent_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, project_id)
);
CREATE TABLE IF NOT EXISTS intake_research_sources(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    project_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    url TEXT NOT NULL,
    canonical_host TEXT NOT NULL,
    publisher TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    origin_group TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, project_id, source_id)
);
CREATE TABLE IF NOT EXISTS intake_research_claims(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    project_id TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    claim_text TEXT NOT NULL,
    confidence TEXT NOT NULL,
    verdict TEXT NOT NULL,
    source_ids_json TEXT NOT NULL,
    hosts_json TEXT NOT NULL,
    effective_origins INTEGER NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, project_id, claim_id)
);
CREATE TABLE IF NOT EXISTS intake_research_counter_searches(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    project_id TEXT NOT NULL,
    search_id TEXT NOT NULL,
    query TEXT NOT NULL,
    findings_summary TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, project_id, search_id)
);
CREATE TABLE IF NOT EXISTS intake_research_bundles(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    project_id TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    bundle_json TEXT NOT NULL,
    bundle_sha256 TEXT NOT NULL,
    valid BOOLEAN NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, project_id, bundle_id)
);
"""


def resolve_active_research_limit(explicit: int | None = None) -> int:
    """Resolve ``INTAKE_ACTIVE_RESEARCH_LIMIT`` (default 3, bounded 1..100)."""
    if explicit is None:
        raw = os.environ.get(ENV_ACTIVE_RESEARCH_LIMIT, str(DEFAULT_ACTIVE_RESEARCH_LIMIT)).strip()
        try:
            limit = int(raw or str(DEFAULT_ACTIVE_RESEARCH_LIMIT))
        except ValueError as exc:
            raise NoesisError("invalid_config", f"{ENV_ACTIVE_RESEARCH_LIMIT} must be an integer") from exc
    else:
        if isinstance(explicit, bool) or not isinstance(explicit, int):
            raise NoesisError("invalid_config", "active_research_limit must be an integer")
        limit = explicit
    if not 1 <= limit <= 100:
        raise NoesisError("invalid_config", "active_research_limit must be between 1 and 100")
    return limit


def _origin_group_for_source(url: str, publisher: str, explicit_group: str | None) -> tuple[str, str]:
    host = origins_canonical.host(url)
    if explicit_group and explicit_group.strip():
        return host, f"group:{explicit_group.strip().lower()}"
    if publisher.strip() and not origins_canonical.is_anonymous_publisher(publisher):
        org = origins_canonical.organisation(publisher)
        if org:
            return host, f"org:{org}"
    return host, f"host:{host}"


def _count_independent_origins(sources: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    groups: set[str] = set()
    hosts: set[str] = set()
    for src in sources:
        host = str(src.get("canonical_host") or "")
        group = str(src.get("origin_group") or "")
        if host:
            hosts.add(host)
        if group:
            groups.add(group)
    return {
        "effective_origins": len(groups),
        "origin_groups": sorted(groups),
        "hosts": sorted(hosts),
    }


def _default_abstain_ledger(override: Mapping[str, Any] | None = None) -> dict[str, list[Any]]:
    base: dict[str, list[Any]] = {"contradictions": [], "missing": [], "undecided": []}
    if not isinstance(override, Mapping):
        return base
    for key in ("contradictions", "missing", "undecided"):
        val = override.get(key)
        if isinstance(val, list):
            base[key] = list(val)
    return base


class DeepResearchStage(StageStore):
    """Mode 3 (Deep Research) packaged stage facade backed by per-enclave DuckDB."""

    def __init__(
        self,
        data_dir: Path | str,
        namespace: str | None = DEFAULT_NAMESPACE,
        *,
        control: Control | None = None,
        ledger: IntakeLedger | None = None,
        artifacts_dir: Path | None = None,
        active_research_limit: int | None = None,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self.active_research_limit = resolve_active_research_limit(active_research_limit)
        super().__init__(
            data_dir,
            namespace,
            control=control,
            ledger=ledger,
            artifacts_dir=artifacts_dir,
            ddl=DEEP_RESEARCH_DDL,
            clock_ms=clock_ms,
        )

    def _active_count(self, owner: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) FROM intake_research_projects "
            "WHERE namespace = ? AND owner = ? AND status = 'active'",
            [self.namespace, owner],
        ).fetchone()
        return int(row[0]) if row is not None else 0

    def _fetch_project(self, owner: str, project_id: str) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT project_id, session_id, title, intent, status, budget_json, spent_json, "
            "created_at_ms, updated_at_ms FROM intake_research_projects "
            "WHERE namespace = ? AND owner = ? AND project_id = ?",
            [self.namespace, owner, project_id],
        ).fetchone()
        if row is None:
            raise NoesisError("project_not_found", f"research project {project_id!r} not found")
        return {
            "project_id": str(row[0]),
            "session_id": str(row[1]),
            "title": str(row[2]),
            "intent": str(row[3]),
            "status": str(row[4]),
            "budget": json.loads(str(row[5])),
            "spent": json.loads(str(row[6])),
            "created_at_ms": int(row[7]),
            "updated_at_ms": int(row[8]),
        }

    def _project_claims(self, owner: str, project_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT claim_id, claim_text, confidence, verdict, source_ids_json, hosts_json, effective_origins "
            "FROM intake_research_claims WHERE namespace = ? AND owner = ? AND project_id = ? "
            "ORDER BY created_at_ms, claim_id",
            [self.namespace, owner, project_id],
        ).fetchall()
        return [
            {
                "claim_id": str(r[0]),
                "text": str(r[1]),
                "confidence": str(r[2]),
                "verdict": str(r[3]),
                "source_ids": json.loads(str(r[4])),
                "hosts": json.loads(str(r[5])),
                "effective_origins": int(r[6]),
                "independent_hosts": int(r[6]),
            }
            for r in rows
        ]

    def _project_counter_queries(self, owner: str, project_id: str) -> list[str]:
        rows = self.conn.execute(
            "SELECT query FROM intake_research_counter_searches "
            "WHERE namespace = ? AND owner = ? AND project_id = ? "
            "ORDER BY created_at_ms, search_id",
            [self.namespace, owner, project_id],
        ).fetchall()
        return [str(r[0]) for r in rows]

    def _build_bundle(
        self,
        owner: str,
        project_id: str,
        *,
        abstain_ledger: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
        claims = self._project_claims(owner, project_id)
        counter_queries = self._project_counter_queries(owner, project_id)
        ledger_obj = _default_abstain_ledger(abstain_ledger)
        bundle_body: dict[str, Any] = {
            "schema": "noesis-evidence-bundle-v1",
            "project_id": project_id,
            "namespace": self.namespace,
            "claims": claims,
            "counter_queries": counter_queries,
            "abstain_ledger": ledger_obj,
        }
        bundle_sha = digest(bundle_body)
        bundle = {**bundle_body, "bundle_sha256": bundle_sha}
        artifact: dict[str, Any] = {
            "project_id": project_id,
            "evidence_bundle": bundle,
            "counter_search_logged": len(counter_queries) > 0,
            "counter_queries": counter_queries,
            "abstain_ledger_intact": True,
        }
        unmet = validate_exit_artifact("deep_research", artifact)
        return bundle, artifact, unmet

    def start_research_topic(
        self,
        owner: str,
        session_id: str,
        command_key: str,
        *,
        title: str,
        intent: str,
        budget: Mapping[str, Any] | None = None,
        expected_revision: int | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        """Open a new active research project, rejecting when active count >= limit (default 3)."""
        owner_clean = clean_text(owner, field="owner", max_len=128)
        session_clean = clean_text(session_id, field="session_id", max_len=128)
        key_clean = clean_text(command_key, field="command_key", max_len=128)
        title_clean = clean_text(title, field="title", max_len=300)
        intent_clean = clean_text(intent, field="intent", max_len=1000)
        budget_dict = dict(budget) if isinstance(budget, Mapping) else {}
        payload_hash = digest(
            {
                "action": "start_research_topic",
                "session_id": session_clean,
                "title": title_clean,
                "intent": intent_clean,
                "budget": budget_dict,
            }
        )
        with self._lock:
            cached = self.load_command(
                stage="deep_research", owner=owner_clean, command_key=key_clean, payload_hash=payload_hash
            )
            if cached is not None:
                return self.respond(cached)

            active_count = self._active_count(owner_clean)
            if active_count >= self.active_research_limit:
                raise NoesisError(
                    "active_research_limit_exceeded",
                    f"active research limit of {self.active_research_limit} reached for owner {owner_clean!r}",
                )

            project_id = "project:" + digest([self.namespace, owner_clean, key_clean])[:24]
            at_ms = self.now_ms()
            new_active_count = active_count + 1
            exit_fields: dict[str, Any] = {
                "project_id": project_id,
                "active_research_count": new_active_count,
                "active_research_limit": self.active_research_limit,
                "counter_search_logged": False,
                "counter_queries": [],
                "abstain_ledger_intact": True,
            }
            updated_session = self.roll_artifacts(
                session_clean,
                exit_fields,
                expected_revision=expected_revision,
                note=f"start research project {project_id}",
                actor=actor,
            )

            self.conn.execute(
                "INSERT INTO intake_research_projects("
                "namespace, owner, project_id, session_id, title, intent, status, "
                "budget_json, spent_json, created_at_ms, updated_at_ms"
                ") VALUES (?, ?, ?, ?, ?, ?, 'active', ?, '{}', ?, ?)",
                [
                    self.namespace,
                    owner_clean,
                    project_id,
                    session_clean,
                    title_clean,
                    intent_clean,
                    canonical_json(budget_dict),
                    at_ms,
                    at_ms,
                ],
            )
            response: dict[str, Any] = {
                "status": "ok",
                "project_id": project_id,
                "session_id": session_clean,
                "project_status": "active",
                "active_research_count": new_active_count,
                "active_research_limit": self.active_research_limit,
                "session_revision": int(updated_session["revision"]) if updated_session is not None else None,
            }
            self.save_command(
                stage="deep_research",
                owner=owner_clean,
                command_key=key_clean,
                action="start_research_topic",
                payload_hash=payload_hash,
                response=response,
            )
        return self.respond(response)

    def set_project_status(self, owner: str, project_id: str, status: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        proj_clean = clean_text(project_id, field="project_id", max_len=128)
        status_clean = clean_text(status, field="status", max_len=32).lower()
        if status_clean not in PROJECT_STATUSES:
            raise NoesisError("invalid_status", f"status {status!r} must be one of {sorted(PROJECT_STATUSES)}")
        with self._lock:
            project = self._fetch_project(owner_clean, proj_clean)
            if status_clean == "active" and project["status"] != "active":
                active_count = self._active_count(owner_clean)
                if active_count >= self.active_research_limit:
                    raise NoesisError(
                        "active_research_limit_exceeded",
                        f"active research limit of {self.active_research_limit} reached for owner {owner_clean!r}",
                    )
            at_ms = self.now_ms()
            self.conn.execute(
                "UPDATE intake_research_projects SET status = ?, updated_at_ms = ? "
                "WHERE namespace = ? AND owner = ? AND project_id = ?",
                [status_clean, at_ms, self.namespace, owner_clean, proj_clean],
            )
            active_now = self._active_count(owner_clean)
        return self.respond(
            {
                "status": "ok",
                "project_id": proj_clean,
                "project_status": status_clean,
                "active_research_count": active_now,
                "active_research_limit": self.active_research_limit,
            }
        )

    def list_projects(self, owner: str, *, status: str | None = None, limit: int = 50) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        where = ["namespace = ?", "owner = ?"]
        params: list[Any] = [self.namespace, owner_clean]
        if status is not None:
            status_clean = clean_text(status, field="status", max_len=32).lower()
            if status_clean not in PROJECT_STATUSES:
                raise NoesisError("invalid_status", f"status {status!r} must be one of {sorted(PROJECT_STATUSES)}")
            where.append("status = ?")
            params.append(status_clean)
        params.append(min(max(int(limit), 1), 200))
        with self._lock:
            rows = self.conn.execute(
                "SELECT project_id, session_id, title, status, updated_at_ms "
                f"FROM intake_research_projects WHERE {' AND '.join(where)} "
                "ORDER BY created_at_ms, project_id LIMIT ?",
                params,
            ).fetchall()
        projects = [
            {
                "project_id": str(r[0]),
                "session_id": str(r[1]),
                "title": str(r[2]),
                "status": str(r[3]),
                "updated_at_ms": int(r[4]),
            }
            for r in rows
        ]
        return self.respond({"status": "ok", "count": len(projects), "projects": projects})

    def inspect_project(self, owner: str, project_id: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        proj_clean = clean_text(project_id, field="project_id", max_len=128)
        with self._lock:
            project = self._fetch_project(owner_clean, proj_clean)
            src_row = self.conn.execute(
                "SELECT COUNT(*) FROM intake_research_sources WHERE namespace = ? AND owner = ? AND project_id = ?",
                [self.namespace, owner_clean, proj_clean],
            ).fetchone()
            claim_row = self.conn.execute(
                "SELECT COUNT(*) FROM intake_research_claims WHERE namespace = ? AND owner = ? AND project_id = ?",
                [self.namespace, owner_clean, proj_clean],
            ).fetchone()
            cs_row = self.conn.execute(
                "SELECT COUNT(*) FROM intake_research_counter_searches "
                "WHERE namespace = ? AND owner = ? AND project_id = ?",
                [self.namespace, owner_clean, proj_clean],
            ).fetchone()
        return self.respond(
            {
                "status": "ok",
                "project": project,
                "source_count": int(src_row[0]) if src_row is not None else 0,
                "claim_count": int(claim_row[0]) if claim_row is not None else 0,
                "counter_search_count": int(cs_row[0]) if cs_row is not None else 0,
            }
        )

    def add_source(
        self,
        owner: str,
        project_id: str,
        *,
        url: str,
        title: str,
        content: str = "",
        publisher: str = "",
        origin_group: str | None = None,
        source_id: str | None = None,
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        proj_clean = clean_text(project_id, field="project_id", max_len=128)
        url_clean = clean_url(url)
        title_clean = clean_text(title, field="title", max_len=400)
        content_clean = clean_text(content, field="content", max_len=100_000, required=False)
        pub_clean = clean_text(publisher, field="publisher", max_len=200, required=False)
        canonical_host, resolved_group = _origin_group_for_source(url_clean, pub_clean, origin_group)
        src_id = (
            clean_text(source_id, field="source_id", max_len=128)
            if source_id is not None
            else "rsrc:" + digest([self.namespace, owner_clean, proj_clean, url_clean])[:20]
        )
        content_hash = digest([url_clean, title_clean, content_clean, pub_clean, resolved_group])
        at_ms = self.now_ms()
        with self._lock:
            self._fetch_project(owner_clean, proj_clean)
            existing = self.conn.execute(
                "SELECT source_id FROM intake_research_sources "
                "WHERE namespace = ? AND owner = ? AND project_id = ? AND source_id = ?",
                [self.namespace, owner_clean, proj_clean, src_id],
            ).fetchone()
            if existing is None:
                self.conn.execute(
                    "INSERT INTO intake_research_sources("
                    "namespace, owner, project_id, source_id, url, canonical_host, publisher, "
                    "title, content, content_hash, origin_group, created_at_ms"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        self.namespace,
                        owner_clean,
                        proj_clean,
                        src_id,
                        url_clean,
                        canonical_host,
                        pub_clean,
                        title_clean,
                        content_clean,
                        content_hash,
                        resolved_group,
                        at_ms,
                    ],
                )
            else:
                self.conn.execute(
                    "UPDATE intake_research_sources SET url = ?, canonical_host = ?, publisher = ?, title = ?, "
                    "content = ?, content_hash = ?, origin_group = ? "
                    "WHERE namespace = ? AND owner = ? AND project_id = ? AND source_id = ?",
                    [
                        url_clean,
                        canonical_host,
                        pub_clean,
                        title_clean,
                        content_clean,
                        content_hash,
                        resolved_group,
                        self.namespace,
                        owner_clean,
                        proj_clean,
                        src_id,
                    ],
                )
        return self.respond(
            {
                "status": "ok",
                "project_id": proj_clean,
                "source_id": src_id,
                "canonical_host": canonical_host,
                "origin_group": resolved_group,
            }
        )

    def record_claim(
        self,
        owner: str,
        project_id: str,
        *,
        text: str,
        source_ids: Sequence[str],
        confidence: str = "medium",
        verdict: str = "SUPPORTED",
        claim_id: str | None = None,
        expected_revision: int | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        proj_clean = clean_text(project_id, field="project_id", max_len=128)
        text_clean = clean_text(text, field="text", max_len=2000)
        conf_clean = clean_text(confidence, field="confidence", max_len=16).lower()
        if conf_clean not in CLAIM_CONFIDENCES:
            raise NoesisError(
                "invalid_confidence",
                f"confidence {confidence!r} must be one of {sorted(CLAIM_CONFIDENCES)}",
            )
        verdict_clean = clean_text(verdict, field="verdict", max_len=16).upper()
        if verdict_clean not in CLAIM_VERDICTS:
            raise NoesisError("invalid_verdict", f"verdict {verdict!r} must be one of {sorted(CLAIM_VERDICTS)}")
        src_ids = [
            clean_text(sid, field="source_id", max_len=128)
            for sid in clean_bounded_list(source_ids, field="source_ids", max_items=100)
        ]
        cid = (
            clean_text(claim_id, field="claim_id", max_len=128)
            if claim_id is not None
            else "claim:" + digest([self.namespace, owner_clean, proj_clean, text_clean])[:20]
        )
        at_ms = self.now_ms()
        with self._lock:
            project = self._fetch_project(owner_clean, proj_clean)
            matched_sources: list[dict[str, Any]] = []
            for sid in src_ids:
                srow = self.conn.execute(
                    "SELECT canonical_host, origin_group FROM intake_research_sources "
                    "WHERE namespace = ? AND owner = ? AND project_id = ? AND source_id = ?",
                    [self.namespace, owner_clean, proj_clean, sid],
                ).fetchone()
                if srow is None:
                    raise NoesisError("source_not_found", f"source {sid!r} not found in project {proj_clean!r}")
                matched_sources.append({"canonical_host": str(srow[0]), "origin_group": str(srow[1])})
            origin_info = _count_independent_origins(matched_sources)
            eff = int(origin_info["effective_origins"])
            hosts = list(origin_info["hosts"])

            existing = self.conn.execute(
                "SELECT claim_id FROM intake_research_claims "
                "WHERE namespace = ? AND owner = ? AND project_id = ? AND claim_id = ?",
                [self.namespace, owner_clean, proj_clean, cid],
            ).fetchone()
            if existing is None:
                self.conn.execute(
                    "INSERT INTO intake_research_claims("
                    "namespace, owner, project_id, claim_id, claim_text, confidence, verdict, "
                    "source_ids_json, hosts_json, effective_origins, created_at_ms"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        self.namespace,
                        owner_clean,
                        proj_clean,
                        cid,
                        text_clean,
                        conf_clean,
                        verdict_clean,
                        canonical_json(src_ids),
                        canonical_json(hosts),
                        eff,
                        at_ms,
                    ],
                )
            else:
                self.conn.execute(
                    "UPDATE intake_research_claims SET claim_text = ?, confidence = ?, verdict = ?, "
                    "source_ids_json = ?, hosts_json = ?, effective_origins = ? "
                    "WHERE namespace = ? AND owner = ? AND project_id = ? AND claim_id = ?",
                    [
                        text_clean,
                        conf_clean,
                        verdict_clean,
                        canonical_json(src_ids),
                        canonical_json(hosts),
                        eff,
                        self.namespace,
                        owner_clean,
                        proj_clean,
                        cid,
                    ],
                )
            _, artifact, unmet = self._build_bundle(owner_clean, proj_clean)
            updated_session = self.roll_artifacts(
                project["session_id"],
                artifact,
                expected_revision=expected_revision,
                note=f"record claim {cid}",
                actor=actor,
            )
        is_high = conf_clean == "high" or verdict_clean == "SUPPORTED"
        return self.respond(
            {
                "status": "ok",
                "project_id": proj_clean,
                "claim_id": cid,
                "confidence": conf_clean,
                "verdict": verdict_clean,
                "effective_origins": eff,
                "meets_independence_gate": (not is_high) or eff >= 2,
                "exit_gate_passed": len(unmet) == 0,
                "unmet_checks": unmet,
                "session_revision": int(updated_session["revision"]) if updated_session is not None else None,
            }
        )

    def log_counter_search(
        self,
        owner: str,
        project_id: str,
        *,
        query: str,
        findings_summary: str = "",
        expected_revision: int | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        proj_clean = clean_text(project_id, field="project_id", max_len=128)
        query_clean = clean_text(query, field="query", max_len=500)
        summary_clean = clean_text(findings_summary, field="findings_summary", max_len=2000, required=False)
        at_ms = self.now_ms()
        search_id = "csearch:" + digest([self.namespace, owner_clean, proj_clean, query_clean, at_ms])[:20]
        with self._lock:
            project = self._fetch_project(owner_clean, proj_clean)
            self.conn.execute(
                "INSERT INTO intake_research_counter_searches("
                "namespace, owner, project_id, search_id, query, findings_summary, created_at_ms"
                ") VALUES (?, ?, ?, ?, ?, ?, ?)",
                [self.namespace, owner_clean, proj_clean, search_id, query_clean, summary_clean, at_ms],
            )
            _, artifact, unmet = self._build_bundle(owner_clean, proj_clean)
            updated_session = self.roll_artifacts(
                project["session_id"],
                artifact,
                expected_revision=expected_revision,
                note=f"log counter search {search_id}",
                actor=actor,
            )
        return self.respond(
            {
                "status": "ok",
                "project_id": proj_clean,
                "search_id": search_id,
                "counter_search_logged": True,
                "exit_gate_passed": len(unmet) == 0,
                "unmet_checks": unmet,
                "session_revision": int(updated_session["revision"]) if updated_session is not None else None,
            }
        )

    def save_bundle(
        self,
        owner: str,
        project_id: str,
        *,
        abstain_ledger: Mapping[str, Any] | None = None,
        expected_revision: int | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        proj_clean = clean_text(project_id, field="project_id", max_len=128)
        at_ms = self.now_ms()
        with self._lock:
            project = self._fetch_project(owner_clean, proj_clean)
            bundle, artifact, unmet = self._build_bundle(owner_clean, proj_clean, abstain_ledger=abstain_ledger)
            bundle_sha = str(bundle["bundle_sha256"])
            bundle_id = "bundle:" + bundle_sha[:20]
            self.conn.execute(
                "INSERT INTO intake_research_bundles("
                "namespace, owner, project_id, bundle_id, bundle_json, bundle_sha256, valid, created_at_ms"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    self.namespace,
                    owner_clean,
                    proj_clean,
                    bundle_id,
                    canonical_json(bundle),
                    bundle_sha,
                    len(unmet) == 0,
                    at_ms,
                ],
            )
            updated_session = self.roll_artifacts(
                project["session_id"],
                artifact,
                expected_revision=expected_revision,
                note=f"save research bundle {bundle_id}",
                actor=actor,
            )
        return self.respond(
            {
                "status": "ok",
                "project_id": proj_clean,
                "bundle_id": bundle_id,
                "bundle_sha256": bundle_sha,
                "claim_count": len(bundle["claims"]),
                "counter_search_logged": artifact["counter_search_logged"],
                "exit_gate_passed": len(unmet) == 0,
                "unmet_checks": unmet,
                "session_revision": int(updated_session["revision"]) if updated_session is not None else None,
            }
        )

    def assess_progress(self, owner: str, project_id: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        proj_clean = clean_text(project_id, field="project_id", max_len=128)
        with self._lock:
            project = self._fetch_project(owner_clean, proj_clean)
            bundle, artifact, unmet = self._build_bundle(owner_clean, proj_clean)
            src_row = self.conn.execute(
                "SELECT COUNT(*) FROM intake_research_sources WHERE namespace = ? AND owner = ? AND project_id = ?",
                [self.namespace, owner_clean, proj_clean],
            ).fetchone()
        return self.respond(
            {
                "status": "ok",
                "project_id": proj_clean,
                "project_status": project["status"],
                "source_count": int(src_row[0]) if src_row is not None else 0,
                "claim_count": len(bundle["claims"]),
                "counter_search_logged": bool(artifact["counter_search_logged"]),
                "exit_gate_passed": len(unmet) == 0,
                "unmet_checks": unmet,
            }
        )

    def export_bundle(self, owner: str, project_id: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        proj_clean = clean_text(project_id, field="project_id", max_len=128)
        with self._lock:
            self._fetch_project(owner_clean, proj_clean)
            row = self.conn.execute(
                "SELECT bundle_json FROM intake_research_bundles "
                "WHERE namespace = ? AND owner = ? AND project_id = ? "
                "ORDER BY created_at_ms DESC LIMIT 1",
                [self.namespace, owner_clean, proj_clean],
            ).fetchone()
            if row is not None:
                bundle = json.loads(str(row[0]))
            else:
                bundle, _, _ = self._build_bundle(owner_clean, proj_clean)
        return self.respond(
            {
                "status": "ok",
                "project_id": proj_clean,
                "bundle_sha256": bundle.get("bundle_sha256"),
                "bundle": bundle,
            }
        )


__all__ = [
    "CLAIM_CONFIDENCES",
    "CLAIM_VERDICTS",
    "DEEP_RESEARCH_DDL",
    "DEFAULT_ACTIVE_RESEARCH_LIMIT",
    "DeepResearchStage",
    "ENV_ACTIVE_RESEARCH_LIMIT",
    "PROJECT_STATUSES",
    "resolve_active_research_limit",
]

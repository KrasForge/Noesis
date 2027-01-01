"""Exploration stage facade (Mode 2) — pure-packaged adaptation of intake_exploration.

Implements NOESIS-3205 REQ-019:
- When capture or link tools execute, updates ``concept_map`` (``from_visit_id`` graph),
  ``pack_gap_report``, and ``open_questions`` in ``intake_sessions.artifacts``.
- Validates ``from_visit_id`` against earlier visits in the same enclave/session.
- Isolates all DuckDB tables under ``<data_dir>/enclaves/<namespace>/stages.duckdb`` and routes
  all responses through ``noesis.mcp.spill.spill`` (2048-byte inline ceiling).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..control import Control, IntakeLedger, validate_exit_artifact
from ..errors import NoesisError
from ._store import (
    DEFAULT_NAMESPACE,
    StageStore,
    canonical_json,
    clean_bounded_list,
    clean_text,
    clean_url,
    digest,
)

SUGGESTION_DECISIONS = frozenset({"accept", "dismiss", "defer"})

_COMMON_TERMS = frozenset(
    {
        "about",
        "after",
        "also",
        "article",
        "based",
        "before",
        "between",
        "could",
        "from",
        "have",
        "into",
        "more",
        "other",
        "over",
        "page",
        "source",
        "such",
        "that",
        "their",
        "them",
        "then",
        "there",
        "these",
        "they",
        "this",
        "through",
        "using",
        "when",
        "where",
        "which",
        "while",
        "with",
        "would",
    }
)
_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_-]{3,31}")

EXPLORATION_DDL = """
CREATE TABLE IF NOT EXISTS intake_exploration_sources(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    source_id TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    acquisition TEXT NOT NULL,
    extractor TEXT,
    content_hash TEXT NOT NULL,
    version BIGINT NOT NULL,
    first_seen_ms BIGINT NOT NULL,
    last_seen_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, source_id)
);
CREATE TABLE IF NOT EXISTS intake_exploration_source_revisions(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    source_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    acquisition TEXT NOT NULL,
    extractor TEXT,
    recorded_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, source_id, version)
);
CREATE TABLE IF NOT EXISTS intake_exploration_annotations(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    source_id TEXT NOT NULL,
    annotation_id TEXT NOT NULL,
    source_version BIGINT NOT NULL,
    body TEXT NOT NULL,
    locator_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, annotation_id)
);
CREATE TABLE IF NOT EXISTS intake_exploration_visits(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    session_id TEXT NOT NULL,
    visit_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    from_visit_id TEXT,
    kind TEXT NOT NULL,
    feed_item_id TEXT,
    terms_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, session_id, visit_id)
);
CREATE TABLE IF NOT EXISTS intake_exploration_suggestions(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    session_id TEXT NOT NULL,
    suggestion_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    candidate_source_id TEXT NOT NULL,
    score DOUBLE NOT NULL,
    decision TEXT,
    decided_at_ms BIGINT,
    PRIMARY KEY(namespace, owner, session_id, suggestion_id)
);
"""


def _extract_terms(text: str, *, limit: int = 12) -> list[str]:
    counts: dict[str, int] = {}
    for token in _WORD_RE.findall(text.lower()):
        if token in _COMMON_TERMS or token.isdigit():
            continue
        counts[token] = counts.get(token, 0) + 1
    ranked = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    return [term for term, _ in ranked[:limit]]


def _build_concept_map(visits: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    roots: list[str] = []
    for visit in visits:
        vid = str(visit["visit_id"])
        parent = visit.get("from_visit_id")
        nodes.append(
            {
                "visit_id": vid,
                "source_id": str(visit["source_id"]),
                "title": str(visit["title"]),
                "url": str(visit["url"]),
                "kind": str(visit["kind"]),
                "from_visit_id": str(parent) if parent is not None else None,
                "terms": list(visit.get("terms") or []),
            }
        )
        if parent is not None:
            edges.append(
                {
                    "from_visit_id": str(parent),
                    "to_visit_id": vid,
                    "kind": str(visit["kind"]),
                }
            )
        else:
            roots.append(vid)
    return {
        "nodes": nodes,
        "edges": edges,
        "roots": roots,
        "node_count": len(nodes),
        "edge_count": len(edges),
    }


def _build_pack_gap_report(
    visits: Sequence[Mapping[str, Any]],
    *,
    covered_packs: Sequence[str] = (),
) -> dict[str, Any]:
    observed_terms: set[str] = set()
    observed_domains: set[str] = set()
    for visit in visits:
        for term in visit.get("terms") or []:
            observed_terms.add(str(term).lower())
        parsed = urlsplit(str(visit.get("url") or ""))
        if parsed.hostname:
            observed_domains.add(parsed.hostname.lower())
    packs = sorted({str(p).strip().lower() for p in covered_packs if str(p).strip()})
    covered_tokens = {tok for pack in packs for tok in _WORD_RE.findall(pack)}
    uncovered_terms = sorted(term for term in observed_terms if term not in covered_tokens)[:20]
    uncovered_domains = sorted(observed_domains)[:20]
    gap_count = len(uncovered_terms)
    return {
        "covered_packs": packs,
        "observed_term_count": len(observed_terms),
        "uncovered_terms": uncovered_terms,
        "uncovered_domains": uncovered_domains,
        "gap_count": gap_count,
        "status": "gaps_found" if gap_count > 0 else "covered",
    }


def _build_open_questions(
    visits: Sequence[Mapping[str, Any]],
    *,
    pack_gap_report: Mapping[str, Any],
    existing_questions: Sequence[str] = (),
    explicit_questions: Sequence[str] = (),
) -> list[str]:
    questions: list[str] = []
    seen: set[str] = set()
    for raw in [*existing_questions, *explicit_questions]:
        q = str(raw).strip()
        if q and q not in seen:
            seen.add(q)
            questions.append(q)
    if not questions:
        uncovered = pack_gap_report.get("uncovered_terms")
        if isinstance(uncovered, list) and uncovered:
            for term in uncovered[:3]:
                q = f"Which authoritative source pack covers '{term}'?"
                if q not in seen:
                    seen.add(q)
                    questions.append(q)
        elif visits:
            latest_title = str(visits[-1].get("title") or "latest source")
            questions.append(f"What primary evidence corroborates '{latest_title}'?")
    return questions


class ExplorationStage(StageStore):
    """Mode 2 (Exploration) packaged stage facade backed by per-enclave DuckDB."""

    def __init__(
        self,
        data_dir: Path | str,
        namespace: str | None = DEFAULT_NAMESPACE,
        *,
        control: Control | None = None,
        ledger: IntakeLedger | None = None,
        artifacts_dir: Path | None = None,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        super().__init__(
            data_dir,
            namespace,
            control=control,
            ledger=ledger,
            artifacts_dir=artifacts_dir,
            ddl=EXPLORATION_DDL,
            clock_ms=clock_ms,
        )

    def _upsert_source(
        self,
        owner: str,
        *,
        url: str,
        title: str,
        content: str,
        acquisition: str,
        extractor: str | None,
        at_ms: int,
    ) -> tuple[str, int]:
        source_id = "src:" + digest([self.namespace, owner, url])[:24]
        content_hash = digest([url, title, content, acquisition, extractor])
        existing = self.conn.execute(
            "SELECT version, content_hash FROM intake_exploration_sources "
            "WHERE namespace = ? AND owner = ? AND source_id = ?",
            [self.namespace, owner, source_id],
        ).fetchone()
        if existing is None:
            version = 1
            self.conn.execute(
                "INSERT INTO intake_exploration_sources("
                "namespace, owner, source_id, url, title, content, acquisition, extractor, "
                "content_hash, version, first_seen_ms, last_seen_ms"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    self.namespace,
                    owner,
                    source_id,
                    url,
                    title,
                    content,
                    acquisition,
                    extractor,
                    content_hash,
                    version,
                    at_ms,
                    at_ms,
                ],
            )
            self.conn.execute(
                "INSERT INTO intake_exploration_source_revisions("
                "namespace, owner, source_id, version, url, title, content, acquisition, extractor, recorded_at_ms"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [self.namespace, owner, source_id, version, url, title, content, acquisition, extractor, at_ms],
            )
        elif str(existing[1]) != content_hash:
            version = int(existing[0]) + 1
            self.conn.execute(
                "UPDATE intake_exploration_sources SET url = ?, title = ?, content = ?, acquisition = ?, "
                "extractor = ?, content_hash = ?, version = ?, last_seen_ms = ? "
                "WHERE namespace = ? AND owner = ? AND source_id = ?",
                [
                    url,
                    title,
                    content,
                    acquisition,
                    extractor,
                    content_hash,
                    version,
                    at_ms,
                    self.namespace,
                    owner,
                    source_id,
                ],
            )
            self.conn.execute(
                "INSERT INTO intake_exploration_source_revisions("
                "namespace, owner, source_id, version, url, title, content, acquisition, extractor, recorded_at_ms"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [self.namespace, owner, source_id, version, url, title, content, acquisition, extractor, at_ms],
            )
        else:
            version = int(existing[0])
            self.conn.execute(
                "UPDATE intake_exploration_sources SET last_seen_ms = ? "
                "WHERE namespace = ? AND owner = ? AND source_id = ?",
                [at_ms, self.namespace, owner, source_id],
            )
        return source_id, version

    def _require_visit(self, owner: str, session_id: str, from_visit_id: str | None) -> str | None:
        if from_visit_id is None:
            return None
        clean_id = clean_text(from_visit_id, field="from_visit_id", max_len=128)
        row = self.conn.execute(
            "SELECT visit_id FROM intake_exploration_visits "
            "WHERE namespace = ? AND owner = ? AND session_id = ? AND visit_id = ?",
            [self.namespace, owner, session_id, clean_id],
        ).fetchone()
        if row is None:
            raise NoesisError(
                "from_visit_not_found",
                f"from_visit_id {clean_id!r} must name an earlier visit in session {session_id!r}",
            )
        return clean_id

    def _session_visits(self, owner: str, session_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT visit_id, source_id, url, title, from_visit_id, kind, feed_item_id, terms_json, created_at_ms "
            "FROM intake_exploration_visits WHERE namespace = ? AND owner = ? AND session_id = ? "
            "ORDER BY created_at_ms, visit_id",
            [self.namespace, owner, session_id],
        ).fetchall()
        return [
            {
                "visit_id": str(r[0]),
                "source_id": str(r[1]),
                "url": str(r[2]),
                "title": str(r[3]),
                "from_visit_id": str(r[4]) if r[4] is not None else None,
                "kind": str(r[5]),
                "feed_item_id": str(r[6]) if r[6] is not None else None,
                "terms": json.loads(str(r[7])),
                "created_at_ms": int(r[8]),
            }
            for r in rows
        ]

    def _record_visit_and_roll(
        self,
        *,
        owner: str,
        session_id: str,
        command_key: str,
        action: str,
        payload_hash: str,
        source_id: str,
        source_version: int,
        url: str,
        title: str,
        content: str,
        from_visit_id: str | None,
        kind: str,
        feed_item_id: str | None,
        expected_revision: int | None,
        covered_packs: Sequence[str],
        open_questions: Sequence[str],
        at_ms: int,
        actor: str,
    ) -> dict[str, Any]:
        visit_id = "visit:" + digest([self.namespace, owner, session_id, command_key, source_id])[:24]
        terms = _extract_terms(f"{title} {content}")
        prior_visits = self._session_visits(owner, session_id)
        candidate_visit = {
            "visit_id": visit_id,
            "source_id": source_id,
            "url": url,
            "title": title,
            "from_visit_id": from_visit_id,
            "kind": kind,
            "feed_item_id": feed_item_id,
            "terms": terms,
            "created_at_ms": at_ms,
        }
        all_visits = [*prior_visits, candidate_visit]

        session_before = self.get_session(session_id)
        existing_questions: list[str] = []
        existing_packs: list[str] = list(covered_packs)
        if session_before is not None:
            raw_q = session_before.get("artifacts", {}).get("open_questions")
            if isinstance(raw_q, list):
                existing_questions = [str(item) for item in raw_q]
            session_packs = session_before.get("decimal_packs")
            if isinstance(session_packs, list):
                existing_packs.extend(str(p) for p in session_packs)

        concept_map = _build_concept_map(all_visits)
        pack_gap_report = _build_pack_gap_report(all_visits, covered_packs=existing_packs)
        merged_questions = _build_open_questions(
            all_visits,
            pack_gap_report=pack_gap_report,
            existing_questions=existing_questions,
            explicit_questions=open_questions,
        )

        exit_fields: dict[str, Any] = {
            "concept_map": concept_map,
            "pack_gap_report": pack_gap_report,
            "open_questions": merged_questions,
        }
        updated_session = self.roll_artifacts(
            session_id,
            exit_fields,
            expected_revision=expected_revision,
            note=f"exploration {kind} {visit_id}",
            actor=actor,
        )

        self.conn.execute(
            "INSERT INTO intake_exploration_visits("
            "namespace, owner, session_id, visit_id, source_id, url, title, "
            "from_visit_id, kind, feed_item_id, terms_json, created_at_ms"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                self.namespace,
                owner,
                session_id,
                visit_id,
                source_id,
                url,
                title,
                from_visit_id,
                kind,
                feed_item_id,
                canonical_json(terms),
                at_ms,
            ],
        )

        effective_artifacts = dict(updated_session["artifacts"]) if updated_session is not None else exit_fields
        unmet = validate_exit_artifact("exploration", effective_artifacts)
        response: dict[str, Any] = {
            "status": "ok",
            "session_id": session_id,
            "visit_id": visit_id,
            "from_visit_id": from_visit_id,
            "source_id": source_id,
            "source_version": source_version,
            "kind": kind,
            "node_count": concept_map["node_count"],
            "edge_count": concept_map["edge_count"],
            "gap_count": pack_gap_report["gap_count"],
            "open_question_count": len(merged_questions),
            "exit_gate_passed": len(unmet) == 0,
            "unmet_checks": unmet,
            "session_revision": int(updated_session["revision"]) if updated_session is not None else None,
        }
        self.save_command(
            stage="exploration",
            owner=owner,
            command_key=command_key,
            action=action,
            payload_hash=payload_hash,
            response=response,
        )
        return response

    def capture(
        self,
        owner: str,
        session_id: str,
        command_key: str,
        *,
        url: str,
        title: str,
        content: str,
        acquisition: str = "manual",
        extractor: str | None = None,
        from_visit_id: str | None = None,
        expected_revision: int | None = None,
        covered_packs: Sequence[str] = (),
        open_questions: Sequence[str] = (),
        actor: str = "local",
    ) -> dict[str, Any]:
        """Capture a page into the enclave trail and roll concept_map/pack_gap_report/open_questions."""
        owner_clean = clean_text(owner, field="owner", max_len=128)
        session_clean = clean_text(session_id, field="session_id", max_len=128)
        key_clean = clean_text(command_key, field="command_key", max_len=128)
        url_clean = clean_url(url)
        title_clean = clean_text(title, field="title", max_len=400)
        content_clean = clean_text(content, field="content", max_len=100_000, required=False)
        acq_clean = clean_text(acquisition, field="acquisition", max_len=64)
        ext_clean = clean_text(extractor, field="extractor", max_len=64) if extractor is not None else None
        packs = [str(p) for p in clean_bounded_list(covered_packs, field="covered_packs", max_items=50)]
        questions = [str(q) for q in clean_bounded_list(open_questions, field="open_questions", max_items=50)]
        payload_hash = digest(
            {
                "action": "capture",
                "session_id": session_clean,
                "url": url_clean,
                "title": title_clean,
                "content": content_clean,
                "acquisition": acq_clean,
                "extractor": ext_clean,
                "from_visit_id": from_visit_id,
                "covered_packs": packs,
                "open_questions": questions,
            }
        )
        with self._lock:
            cached = self.load_command(
                stage="exploration", owner=owner_clean, command_key=key_clean, payload_hash=payload_hash
            )
            if cached is not None:
                return self.respond(cached)
            parent = self._require_visit(owner_clean, session_clean, from_visit_id)
            at_ms = self.now_ms()
            source_id, version = self._upsert_source(
                owner_clean,
                url=url_clean,
                title=title_clean,
                content=content_clean,
                acquisition=acq_clean,
                extractor=ext_clean,
                at_ms=at_ms,
            )
            response = self._record_visit_and_roll(
                owner=owner_clean,
                session_id=session_clean,
                command_key=key_clean,
                action="capture",
                payload_hash=payload_hash,
                source_id=source_id,
                source_version=version,
                url=url_clean,
                title=title_clean,
                content=content_clean,
                from_visit_id=parent,
                kind="capture",
                feed_item_id=None,
                expected_revision=expected_revision,
                covered_packs=packs,
                open_questions=questions,
                at_ms=at_ms,
                actor=actor,
            )
        return self.respond(response)

    def link_feed_item(
        self,
        owner: str,
        session_id: str,
        command_key: str,
        *,
        feed_item_id: str,
        url: str,
        title: str,
        content: str = "",
        from_visit_id: str | None = None,
        expected_revision: int | None = None,
        covered_packs: Sequence[str] = (),
        open_questions: Sequence[str] = (),
        actor: str = "local",
    ) -> dict[str, Any]:
        """Link an inbox feed item into the exploration visit graph and roll exit artifacts."""
        owner_clean = clean_text(owner, field="owner", max_len=128)
        session_clean = clean_text(session_id, field="session_id", max_len=128)
        key_clean = clean_text(command_key, field="command_key", max_len=128)
        feed_clean = clean_text(feed_item_id, field="feed_item_id", max_len=128)
        url_clean = clean_url(url)
        title_clean = clean_text(title, field="title", max_len=400)
        content_clean = clean_text(content, field="content", max_len=100_000, required=False)
        packs = [str(p) for p in clean_bounded_list(covered_packs, field="covered_packs", max_items=50)]
        questions = [str(q) for q in clean_bounded_list(open_questions, field="open_questions", max_items=50)]
        payload_hash = digest(
            {
                "action": "link_feed_item",
                "session_id": session_clean,
                "feed_item_id": feed_clean,
                "url": url_clean,
                "title": title_clean,
                "content": content_clean,
                "from_visit_id": from_visit_id,
                "covered_packs": packs,
                "open_questions": questions,
            }
        )
        with self._lock:
            cached = self.load_command(
                stage="exploration", owner=owner_clean, command_key=key_clean, payload_hash=payload_hash
            )
            if cached is not None:
                return self.respond(cached)
            parent = self._require_visit(owner_clean, session_clean, from_visit_id)
            at_ms = self.now_ms()
            source_id, version = self._upsert_source(
                owner_clean,
                url=url_clean,
                title=title_clean,
                content=content_clean,
                acquisition="feed_item",
                extractor=None,
                at_ms=at_ms,
            )
            response = self._record_visit_and_roll(
                owner=owner_clean,
                session_id=session_clean,
                command_key=key_clean,
                action="link_feed_item",
                payload_hash=payload_hash,
                source_id=source_id,
                source_version=version,
                url=url_clean,
                title=title_clean,
                content=content_clean,
                from_visit_id=parent,
                kind="feed_link",
                feed_item_id=feed_clean,
                expected_revision=expected_revision,
                covered_packs=packs,
                open_questions=questions,
                at_ms=at_ms,
                actor=actor,
            )
        return self.respond(response)

    def inspect_source(self, owner: str, source_id: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        src_clean = clean_text(source_id, field="source_id", max_len=128)
        with self._lock:
            row = self.conn.execute(
                "SELECT source_id, url, title, content, acquisition, extractor, content_hash, version, "
                "first_seen_ms, last_seen_ms FROM intake_exploration_sources "
                "WHERE namespace = ? AND owner = ? AND source_id = ?",
                [self.namespace, owner_clean, src_clean],
            ).fetchone()
            if row is None:
                raise NoesisError("source_not_found", f"exploration source {src_clean!r} not found")
            ann_rows = self.conn.execute(
                "SELECT annotation_id, source_version, body, locator_json, created_at_ms "
                "FROM intake_exploration_annotations WHERE namespace = ? AND owner = ? AND source_id = ? "
                "ORDER BY created_at_ms, annotation_id",
                [self.namespace, owner_clean, src_clean],
            ).fetchall()
        source = {
            "source_id": str(row[0]),
            "url": str(row[1]),
            "title": str(row[2]),
            "content": str(row[3]),
            "acquisition": str(row[4]),
            "extractor": str(row[5]) if row[5] is not None else None,
            "content_hash": str(row[6]),
            "version": int(row[7]),
            "first_seen_ms": int(row[8]),
            "last_seen_ms": int(row[9]),
        }
        annotations = [
            {
                "annotation_id": str(r[0]),
                "source_version": int(r[1]),
                "body": str(r[2]),
                "locator": json.loads(str(r[3])),
                "created_at_ms": int(r[4]),
            }
            for r in ann_rows
        ]
        return self.respond({"status": "ok", "source": source, "annotations": annotations})

    def annotate_source(
        self,
        owner: str,
        source_id: str,
        body: str,
        *,
        locator: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        src_clean = clean_text(source_id, field="source_id", max_len=128)
        body_clean = clean_text(body, field="body", max_len=4000)
        loc_dict = dict(locator) if isinstance(locator, Mapping) else {}
        at_ms = self.now_ms()
        with self._lock:
            row = self.conn.execute(
                "SELECT version FROM intake_exploration_sources WHERE namespace = ? AND owner = ? AND source_id = ?",
                [self.namespace, owner_clean, src_clean],
            ).fetchone()
            if row is None:
                raise NoesisError("source_not_found", f"exploration source {src_clean!r} not found")
            version = int(row[0])
            ann_id = "eann:" + digest([self.namespace, owner_clean, src_clean, body_clean, at_ms])[:24]
            self.conn.execute(
                "INSERT INTO intake_exploration_annotations("
                "namespace, owner, source_id, annotation_id, source_version, body, locator_json, created_at_ms"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [self.namespace, owner_clean, src_clean, ann_id, version, body_clean, canonical_json(loc_dict), at_ms],
            )
        return self.respond(
            {"status": "ok", "annotation_id": ann_id, "source_id": src_clean, "source_version": version}
        )

    def suggest_related_sources(
        self,
        owner: str,
        session_id: str,
        source_id: str,
        *,
        limit: int = 10,
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        session_clean = clean_text(session_id, field="session_id", max_len=128)
        src_clean = clean_text(source_id, field="source_id", max_len=128)
        bounded = min(max(int(limit), 1), 50)
        with self._lock:
            base = self.conn.execute(
                "SELECT title, content FROM intake_exploration_sources "
                "WHERE namespace = ? AND owner = ? AND source_id = ?",
                [self.namespace, owner_clean, src_clean],
            ).fetchone()
            if base is None:
                raise NoesisError("source_not_found", f"exploration source {src_clean!r} not found")
            base_terms = set(_extract_terms(f"{base[0]} {base[1]}", limit=24))
            candidates = self.conn.execute(
                "SELECT source_id, title, content FROM intake_exploration_sources "
                "WHERE namespace = ? AND owner = ? AND source_id <> ?",
                [self.namespace, owner_clean, src_clean],
            ).fetchall()
            scored: list[tuple[float, str, str]] = []
            for cid, ctitle, ccontent in candidates:
                c_terms = set(_extract_terms(f"{ctitle} {ccontent}", limit=24))
                union = base_terms | c_terms
                score = len(base_terms & c_terms) / len(union) if union else 0.0
                if score > 0.0:
                    scored.append((round(score, 4), str(cid), str(ctitle)))
            scored.sort(key=lambda item: (-item[0], item[1]))
            suggestions: list[dict[str, Any]] = []
            for score, cid, ctitle in scored[:bounded]:
                sid = "sug:" + digest([self.namespace, owner_clean, session_clean, src_clean, cid])[:20]
                existing = self.conn.execute(
                    "SELECT decision FROM intake_exploration_suggestions "
                    "WHERE namespace = ? AND owner = ? AND session_id = ? AND suggestion_id = ?",
                    [self.namespace, owner_clean, session_clean, sid],
                ).fetchone()
                if existing is None:
                    self.conn.execute(
                        "INSERT INTO intake_exploration_suggestions("
                        "namespace, owner, session_id, suggestion_id, source_id, "
                        "candidate_source_id, score, decision, decided_at_ms"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
                        [self.namespace, owner_clean, session_clean, sid, src_clean, cid, score],
                    )
                suggestions.append(
                    {
                        "suggestion_id": sid,
                        "candidate_source_id": cid,
                        "title": ctitle,
                        "score": score,
                        "decision": str(existing[0]) if existing and existing[0] is not None else None,
                    }
                )
        return self.respond({"status": "ok", "count": len(suggestions), "suggestions": suggestions})

    def decide_related_source(
        self,
        owner: str,
        session_id: str,
        suggestion_id: str,
        decision: str,
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        session_clean = clean_text(session_id, field="session_id", max_len=128)
        sug_clean = clean_text(suggestion_id, field="suggestion_id", max_len=128)
        if decision not in SUGGESTION_DECISIONS:
            raise NoesisError(
                "invalid_decision",
                f"decision {decision!r} must be one of {sorted(SUGGESTION_DECISIONS)}",
            )
        at_ms = self.now_ms()
        with self._lock:
            row = self.conn.execute(
                "SELECT suggestion_id FROM intake_exploration_suggestions "
                "WHERE namespace = ? AND owner = ? AND session_id = ? AND suggestion_id = ?",
                [self.namespace, owner_clean, session_clean, sug_clean],
            ).fetchone()
            if row is None:
                raise NoesisError("suggestion_not_found", f"suggestion {sug_clean!r} not found")
            self.conn.execute(
                "UPDATE intake_exploration_suggestions SET decision = ?, decided_at_ms = ? "
                "WHERE namespace = ? AND owner = ? AND session_id = ? AND suggestion_id = ?",
                [decision, at_ms, self.namespace, owner_clean, session_clean, sug_clean],
            )
        return self.respond(
            {"status": "ok", "suggestion_id": sug_clean, "decision": decision, "decided_at_ms": at_ms}
        )

    def get_concept_map(self, owner: str, session_id: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        session_clean = clean_text(session_id, field="session_id", max_len=128)
        with self._lock:
            visits = self._session_visits(owner_clean, session_clean)
        graph = _build_concept_map(visits)
        return self.respond({"status": "ok", "session_id": session_clean, "concept_map": graph})


__all__ = [
    "EXPLORATION_DDL",
    "ExplorationStage",
    "SUGGESTION_DECISIONS",
]

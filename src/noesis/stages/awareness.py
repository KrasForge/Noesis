"""Awareness stage facade (Mode 1) — pure-packaged adaptation of intake_inbox & intake_decisions.

Implements NOESIS-3205 REQ-018:
- When triage or promote tools execute, sets ``watermark_advanced=True``.
- Allows ``0..3`` promoted items on escalate (rejects a 4th distinct item).
- Asserts ``uncited_summaries == 0`` before persisting mutations or rolling artifacts.
- Isolates all DuckDB tables under ``<data_dir>/enclaves/<namespace>/stages.duckdb`` and routes
  all responses through ``noesis.mcp.spill.spill`` (2048-byte inline ceiling).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from ..control import Control, IntakeLedger, normalize_mode, validate_exit_artifact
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

AWARENESS_DECISIONS = frozenset({"watch", "escalate", "schedule", "discard", "archive", "flag"})
SUBSCRIPTION_KINDS = frozenset({"rss", "atom", "newsletter", "web", "manual"})
MAX_PROMOTED_ITEMS = 3
MAX_BATCH_DECISIONS = 100

AWARENESS_DDL = """
CREATE TABLE IF NOT EXISTS intake_inbox_subscriptions(
    subscription_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    url TEXT NOT NULL,
    name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE(namespace, owner, url)
);
CREATE TABLE IF NOT EXISTS intake_inbox_items(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    item_id TEXT NOT NULL,
    source_ids_json TEXT NOT NULL,
    original_url TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    summary TEXT NOT NULL,
    cited BOOLEAN NOT NULL,
    published_at_ms BIGINT,
    first_seen_ms BIGINT NOT NULL,
    last_seen_ms BIGINT NOT NULL,
    source_version BIGINT NOT NULL,
    content_hash TEXT NOT NULL,
    read_at_ms BIGINT,
    decision TEXT,
    decided_at_ms BIGINT,
    PRIMARY KEY(namespace, owner, item_id)
);
CREATE TABLE IF NOT EXISTS intake_inbox_item_revisions(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    item_id TEXT NOT NULL,
    source_version BIGINT NOT NULL,
    original_url TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    summary TEXT NOT NULL,
    cited BOOLEAN NOT NULL,
    content_hash TEXT NOT NULL,
    recorded_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, item_id, source_version)
);
CREATE TABLE IF NOT EXISTS intake_inbox_annotations(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    item_id TEXT NOT NULL,
    annotation_id TEXT NOT NULL,
    source_version BIGINT NOT NULL,
    body TEXT NOT NULL,
    locator_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, annotation_id)
);
CREATE TABLE IF NOT EXISTS intake_inbox_signal_rules(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    name TEXT NOT NULL,
    terms_json TEXT NOT NULL,
    enabled BOOLEAN NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, rule_id)
);
CREATE TABLE IF NOT EXISTS intake_awareness_watermarks(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    session_id TEXT NOT NULL,
    cursor TEXT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, session_id)
);
CREATE TABLE IF NOT EXISTS intake_awareness_promotions(
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    session_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    target_mode TEXT NOT NULL,
    target_session_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, owner, session_id, item_id)
);
"""


def awareness_questions(*, compare_novelty: bool = False) -> dict[str, dict[str, Any]]:
    """Return structured triage questions adapted from ``src/kb/intake_decisions.py``."""
    questions: dict[str, dict[str, Any]] = {
        "decision": {
            "prompt": "Which bounded Awareness triage decision fits this feed item?",
            "choices": sorted(AWARENESS_DECISIONS),
            "required": True,
        },
        "has_citation": {
            "prompt": "Is every summary claim linked to an explicit source URL and excerpt?",
            "choices": ["yes", "no"],
            "required": True,
        },
    }
    if compare_novelty:
        questions["novelty"] = {
            "prompt": "Does this item add material signal relative to existing inbox items?",
            "choices": ["new", "incremental", "duplicate"],
            "required": False,
        }
    return questions


def _item_from_row(row: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "namespace": str(row[0]),
        "owner": str(row[1]),
        "item_id": str(row[2]),
        "source_ids": json.loads(str(row[3])),
        "original_url": str(row[4]),
        "title": str(row[5]),
        "content": str(row[6]),
        "summary": str(row[7]),
        "cited": bool(row[8]),
        "published_at_ms": int(row[9]) if row[9] is not None else None,
        "first_seen_ms": int(row[10]),
        "last_seen_ms": int(row[11]),
        "source_version": int(row[12]),
        "content_hash": str(row[13]),
        "read_at_ms": int(row[14]) if row[14] is not None else None,
        "decision": str(row[15]) if row[15] is not None else None,
        "decided_at_ms": int(row[16]) if row[16] is not None else None,
    }


def _count_uncited_summaries(items: Sequence[Mapping[str, Any]]) -> int:
    """Count items whose summary lacks an explicit citation."""
    uncited = 0
    for item in items:
        summary = str(item.get("summary") or "").strip()
        url = str(item.get("original_url") or "").strip()
        cited = bool(item.get("cited", True))
        if summary and (not cited or not url):
            uncited += 1
        elif not cited:
            uncited += 1
    return uncited


class AwarenessStage(StageStore):
    """Mode 1 (Awareness) packaged stage facade backed by per-enclave DuckDB."""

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
            ddl=AWARENESS_DDL,
            clock_ms=clock_ms,
        )

    def _fetch_item(self, owner: str, item_id: str) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT namespace, owner, item_id, source_ids_json, original_url, title, content, "
            "summary, cited, published_at_ms, first_seen_ms, last_seen_ms, source_version, "
            "content_hash, read_at_ms, decision, decided_at_ms "
            "FROM intake_inbox_items WHERE namespace = ? AND owner = ? AND item_id = ?",
            [self.namespace, owner, item_id],
        ).fetchone()
        if row is None:
            raise NoesisError("item_not_found", f"feed item {item_id!r} not found in enclave {self.namespace!r}")
        return _item_from_row(row)

    def _promoted_rows(self, owner: str, session_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT item_id, target_mode, target_session_id, reason, created_at_ms "
            "FROM intake_awareness_promotions WHERE namespace = ? AND owner = ? AND session_id = ? "
            "ORDER BY created_at_ms, item_id",
            [self.namespace, owner, session_id],
        ).fetchall()
        return [
            {
                "item_id": str(r[0]),
                "target_mode": str(r[1]),
                "target_session_id": str(r[2]),
                "reason": str(r[3]),
                "created_at_ms": int(r[4]),
            }
            for r in rows
        ]

    def _advance_watermark(self, owner: str, session_id: str, cursor: str, at_ms: int) -> str:
        existing = self.conn.execute(
            "SELECT cursor FROM intake_awareness_watermarks WHERE namespace = ? AND owner = ? AND session_id = ?",
            [self.namespace, owner, session_id],
        ).fetchone()
        if existing is None:
            self.conn.execute(
                "INSERT INTO intake_awareness_watermarks(namespace, owner, session_id, cursor, updated_at_ms) "
                "VALUES (?, ?, ?, ?, ?)",
                [self.namespace, owner, session_id, cursor, at_ms],
            )
        else:
            self.conn.execute(
                "UPDATE intake_awareness_watermarks SET cursor = ?, updated_at_ms = ? "
                "WHERE namespace = ? AND owner = ? AND session_id = ?",
                [cursor, at_ms, self.namespace, owner, session_id],
            )
        return cursor

    def subscribe(
        self,
        owner: str,
        source_kind: str,
        url: str,
        name: str,
        *,
        enabled: bool = True,
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        kind_clean = clean_text(source_kind, field="source_kind", max_len=32).lower()
        if kind_clean not in SUBSCRIPTION_KINDS:
            raise NoesisError("invalid_source_kind", f"unsupported subscription kind {source_kind!r}")
        url_clean = clean_url(url)
        name_clean = clean_text(name, field="name", max_len=200)
        at_ms = self.now_ms()
        sub_id = "sub:" + digest([self.namespace, owner_clean, url_clean])[:24]
        with self._lock:
            existing = self.conn.execute(
                "SELECT subscription_id FROM intake_inbox_subscriptions WHERE namespace = ? AND owner = ? AND url = ?",
                [self.namespace, owner_clean, url_clean],
            ).fetchone()
            if existing is None:
                self.conn.execute(
                    "INSERT INTO intake_inbox_subscriptions("
                    "subscription_id, namespace, owner, source_kind, url, name, enabled, created_at_ms, updated_at_ms"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        sub_id,
                        self.namespace,
                        owner_clean,
                        kind_clean,
                        url_clean,
                        name_clean,
                        bool(enabled),
                        at_ms,
                        at_ms,
                    ],
                )
            else:
                sub_id = str(existing[0])
                self.conn.execute(
                    "UPDATE intake_inbox_subscriptions SET source_kind = ?, name = ?, enabled = ?, updated_at_ms = ? "
                    "WHERE subscription_id = ?",
                    [kind_clean, name_clean, bool(enabled), at_ms, sub_id],
                )
        return self.respond(
            {
                "status": "ok",
                "subscription_id": sub_id,
                "owner": owner_clean,
                "source_kind": kind_clean,
                "url": url_clean,
                "name": name_clean,
                "enabled": bool(enabled),
            }
        )

    def list_subscriptions(self, owner: str, *, limit: int = 50) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        bounded = min(max(int(limit), 1), 200)
        with self._lock:
            rows = self.conn.execute(
                "SELECT subscription_id, source_kind, url, name, enabled, created_at_ms, updated_at_ms "
                "FROM intake_inbox_subscriptions WHERE namespace = ? AND owner = ? ORDER BY subscription_id LIMIT ?",
                [self.namespace, owner_clean, bounded],
            ).fetchall()
        subs = [
            {
                "subscription_id": str(r[0]),
                "source_kind": str(r[1]),
                "url": str(r[2]),
                "name": str(r[3]),
                "enabled": bool(r[4]),
                "created_at_ms": int(r[5]),
                "updated_at_ms": int(r[6]),
            }
            for r in rows
        ]
        return self.respond({"status": "ok", "count": len(subs), "subscriptions": subs})

    def ingest_item(
        self,
        owner: str,
        *,
        original_url: str,
        title: str,
        content: str,
        item_id: str | None = None,
        summary: str = "",
        source_ids: Sequence[str] | None = None,
        cited: bool = True,
        published_at_ms: int | None = None,
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        url_clean = clean_url(original_url, field="original_url")
        title_clean = clean_text(title, field="title", max_len=400)
        content_clean = clean_text(content, field="content", max_len=100_000, required=False)
        summary_clean = clean_text(summary, field="summary", max_len=2000, required=False)
        src_ids = [
            clean_text(s, field="source_id", max_len=128)
            for s in clean_bounded_list(source_ids, field="source_ids", max_items=20)
        ]
        resolved_id = (
            clean_text(item_id, field="item_id", max_len=128)
            if item_id is not None
            else "item:" + digest([self.namespace, owner_clean, url_clean])[:24]
        )
        content_hash = digest([url_clean, title_clean, content_clean, summary_clean, bool(cited)])
        at_ms = self.now_ms()
        with self._lock:
            existing = self.conn.execute(
                "SELECT source_version, content_hash FROM intake_inbox_items "
                "WHERE namespace = ? AND owner = ? AND item_id = ?",
                [self.namespace, owner_clean, resolved_id],
            ).fetchone()
            if existing is None:
                version = 1
                self.conn.execute(
                    "INSERT INTO intake_inbox_items("
                    "namespace, owner, item_id, source_ids_json, original_url, title, content, summary, cited, "
                    "published_at_ms, first_seen_ms, last_seen_ms, source_version, content_hash, "
                    "read_at_ms, decision, decided_at_ms"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)",
                    [
                        self.namespace,
                        owner_clean,
                        resolved_id,
                        canonical_json(src_ids),
                        url_clean,
                        title_clean,
                        content_clean,
                        summary_clean,
                        bool(cited),
                        published_at_ms,
                        at_ms,
                        at_ms,
                        version,
                        content_hash,
                    ],
                )
                self.conn.execute(
                    "INSERT INTO intake_inbox_item_revisions("
                    "namespace, owner, item_id, source_version, original_url, title, content, summary, cited, "
                    "content_hash, recorded_at_ms"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        self.namespace,
                        owner_clean,
                        resolved_id,
                        version,
                        url_clean,
                        title_clean,
                        content_clean,
                        summary_clean,
                        bool(cited),
                        content_hash,
                        at_ms,
                    ],
                )
            elif str(existing[1]) != content_hash:
                version = int(existing[0]) + 1
                self.conn.execute(
                    "UPDATE intake_inbox_items SET source_ids_json = ?, original_url = ?, title = ?, content = ?, "
                    "summary = ?, cited = ?, published_at_ms = ?, last_seen_ms = ?, source_version = ?, "
                    "content_hash = ? WHERE namespace = ? AND owner = ? AND item_id = ?",
                    [
                        canonical_json(src_ids),
                        url_clean,
                        title_clean,
                        content_clean,
                        summary_clean,
                        bool(cited),
                        published_at_ms,
                        at_ms,
                        version,
                        content_hash,
                        self.namespace,
                        owner_clean,
                        resolved_id,
                    ],
                )
                self.conn.execute(
                    "INSERT INTO intake_inbox_item_revisions("
                    "namespace, owner, item_id, source_version, original_url, title, content, summary, cited, "
                    "content_hash, recorded_at_ms"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        self.namespace,
                        owner_clean,
                        resolved_id,
                        version,
                        url_clean,
                        title_clean,
                        content_clean,
                        summary_clean,
                        bool(cited),
                        content_hash,
                        at_ms,
                    ],
                )
            else:
                version = int(existing[0])
                self.conn.execute(
                    "UPDATE intake_inbox_items SET last_seen_ms = ? WHERE namespace = ? AND owner = ? AND item_id = ?",
                    [at_ms, self.namespace, owner_clean, resolved_id],
                )
        return self.respond(
            {
                "status": "ok",
                "item_id": resolved_id,
                "source_version": version,
                "content_hash": content_hash,
                "cited": bool(cited),
            }
        )

    def inspect_item(self, owner: str, item_id: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        item_clean = clean_text(item_id, field="item_id", max_len=128)
        with self._lock:
            item = self._fetch_item(owner_clean, item_clean)
            ann_rows = self.conn.execute(
                "SELECT annotation_id, source_version, body, locator_json, created_at_ms "
                "FROM intake_inbox_annotations WHERE namespace = ? AND owner = ? AND item_id = ? "
                "ORDER BY created_at_ms, annotation_id",
                [self.namespace, owner_clean, item_clean],
            ).fetchall()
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
        return self.respond({"status": "ok", "item": item, "annotations": annotations})

    def list_items(
        self,
        owner: str,
        *,
        decision: str | None = None,
        unread_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        where = ["namespace = ?", "owner = ?"]
        params: list[Any] = [self.namespace, owner_clean]
        if decision is not None:
            if decision not in AWARENESS_DECISIONS:
                raise NoesisError(
                    "invalid_decision",
                    f"decision {decision!r} must be one of {sorted(AWARENESS_DECISIONS)}",
                )
            where.append("decision = ?")
            params.append(decision)
        if unread_only:
            where.append("read_at_ms IS NULL")
        bounded_limit = min(max(int(limit), 1), 200)
        bounded_offset = max(int(offset), 0)
        params.extend([bounded_limit, bounded_offset])
        with self._lock:
            rows = self.conn.execute(
                "SELECT namespace, owner, item_id, source_ids_json, original_url, title, content, "
                "summary, cited, published_at_ms, first_seen_ms, last_seen_ms, source_version, "
                "content_hash, read_at_ms, decision, decided_at_ms "
                f"FROM intake_inbox_items WHERE {' AND '.join(where)} "
                "ORDER BY coalesce(published_at_ms, first_seen_ms) DESC, item_id LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        items = [_item_from_row(r) for r in rows]
        return self.respond({"status": "ok", "count": len(items), "items": items})

    def mark_read(self, owner: str, item_id: str, *, read: bool = True) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        item_clean = clean_text(item_id, field="item_id", max_len=128)
        at_ms = self.now_ms() if read else None
        with self._lock:
            self._fetch_item(owner_clean, item_clean)
            self.conn.execute(
                "UPDATE intake_inbox_items SET read_at_ms = ? WHERE namespace = ? AND owner = ? AND item_id = ?",
                [at_ms, self.namespace, owner_clean, item_clean],
            )
        return self.respond({"status": "ok", "item_id": item_clean, "read": bool(read), "read_at_ms": at_ms})

    def annotate_item(
        self,
        owner: str,
        item_id: str,
        body: str,
        *,
        locator: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        item_clean = clean_text(item_id, field="item_id", max_len=128)
        body_clean = clean_text(body, field="body", max_len=4000)
        at_ms = self.now_ms()
        loc_dict = dict(locator) if isinstance(locator, Mapping) else {}
        with self._lock:
            item = self._fetch_item(owner_clean, item_clean)
            ann_id = "ann:" + digest([self.namespace, owner_clean, item_clean, body_clean, at_ms])[:24]
            self.conn.execute(
                "INSERT INTO intake_inbox_annotations("
                "namespace, owner, item_id, annotation_id, source_version, body, locator_json, created_at_ms"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    self.namespace,
                    owner_clean,
                    item_clean,
                    ann_id,
                    int(item["source_version"]),
                    body_clean,
                    canonical_json(loc_dict),
                    at_ms,
                ],
            )
        return self.respond(
            {
                "status": "ok",
                "annotation_id": ann_id,
                "item_id": item_clean,
                "source_version": int(item["source_version"]),
            }
        )

    def save_signal_rule(
        self,
        owner: str,
        rule_id: str,
        name: str,
        terms: Sequence[str],
        *,
        enabled: bool = True,
    ) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        rule_clean = clean_text(rule_id, field="rule_id", max_len=128)
        name_clean = clean_text(name, field="name", max_len=200)
        cleaned_terms = [
            clean_text(t, field="term", max_len=128).lower()
            for t in clean_bounded_list(terms, field="terms", max_items=50)
        ]
        if not cleaned_terms:
            raise NoesisError("invalid_field", "terms must contain at least one term")
        at_ms = self.now_ms()
        with self._lock:
            existing = self.conn.execute(
                "SELECT rule_id FROM intake_inbox_signal_rules WHERE namespace = ? AND owner = ? AND rule_id = ?",
                [self.namespace, owner_clean, rule_clean],
            ).fetchone()
            if existing is None:
                self.conn.execute(
                    "INSERT INTO intake_inbox_signal_rules("
                    "namespace, owner, rule_id, name, terms_json, enabled, created_at_ms, updated_at_ms"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        self.namespace,
                        owner_clean,
                        rule_clean,
                        name_clean,
                        canonical_json(cleaned_terms),
                        bool(enabled),
                        at_ms,
                        at_ms,
                    ],
                )
            else:
                self.conn.execute(
                    "UPDATE intake_inbox_signal_rules SET name = ?, terms_json = ?, enabled = ?, updated_at_ms = ? "
                    "WHERE namespace = ? AND owner = ? AND rule_id = ?",
                    [
                        name_clean,
                        canonical_json(cleaned_terms),
                        bool(enabled),
                        at_ms,
                        self.namespace,
                        owner_clean,
                        rule_clean,
                    ],
                )
        return self.respond({"status": "ok", "rule_id": rule_clean, "terms": cleaned_terms, "enabled": bool(enabled)})

    def list_signal_rules(self, owner: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        with self._lock:
            rows = self.conn.execute(
                "SELECT rule_id, name, terms_json, enabled FROM intake_inbox_signal_rules "
                "WHERE namespace = ? AND owner = ? ORDER BY rule_id",
                [self.namespace, owner_clean],
            ).fetchall()
        rules = [
            {"rule_id": str(r[0]), "name": str(r[1]), "terms": json.loads(str(r[2])), "enabled": bool(r[3])}
            for r in rows
        ]
        return self.respond({"status": "ok", "count": len(rules), "rules": rules})

    def preview_signal_rule(self, owner: str, rule_id: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        rule_clean = clean_text(rule_id, field="rule_id", max_len=128)
        with self._lock:
            row = self.conn.execute(
                "SELECT terms_json FROM intake_inbox_signal_rules WHERE namespace = ? AND owner = ? AND rule_id = ?",
                [self.namespace, owner_clean, rule_clean],
            ).fetchone()
            if row is None:
                raise NoesisError("rule_not_found", f"signal rule {rule_clean!r} not found")
            terms = [str(t).lower() for t in json.loads(str(row[0]))]
            item_rows = self.conn.execute(
                "SELECT item_id, title, content FROM intake_inbox_items WHERE namespace = ? AND owner = ?",
                [self.namespace, owner_clean],
            ).fetchall()
        matched = [str(r[0]) for r in item_rows if any(term in (f"{r[1]} {r[2]}").lower() for term in terms)]
        return self.respond({"status": "ok", "rule_id": rule_clean, "count": len(matched), "matched_item_ids": matched})

    def decide_item(self, owner: str, item_id: str, decision: str) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        item_clean = clean_text(item_id, field="item_id", max_len=128)
        if decision not in AWARENESS_DECISIONS:
            raise NoesisError("invalid_decision", f"decision {decision!r} must be one of {sorted(AWARENESS_DECISIONS)}")
        at_ms = self.now_ms()
        with self._lock:
            self._fetch_item(owner_clean, item_clean)
            self.conn.execute(
                "UPDATE intake_inbox_items SET decision = ?, decided_at_ms = ? "
                "WHERE namespace = ? AND owner = ? AND item_id = ?",
                [decision, at_ms, self.namespace, owner_clean, item_clean],
            )
        return self.respond({"status": "ok", "item_id": item_clean, "decision": decision, "decided_at_ms": at_ms})

    def suggest_awareness_item(self, owner: str, item_id: str, *, compare_novelty: bool = False) -> dict[str, Any]:
        owner_clean = clean_text(owner, field="owner", max_len=128)
        item_clean = clean_text(item_id, field="item_id", max_len=128)
        with self._lock:
            item = self._fetch_item(owner_clean, item_clean)
        excerpt = (item["summary"] or item["content"])[:240]
        if not item["cited"] or not item["original_url"]:
            raise NoesisError("uncited_summary_forbidden", f"item {item_clean!r} lacks citation metadata")
        suggestion = "escalate" if len(item["content"]) >= 400 else "watch"
        return self.respond(
            {
                "status": "ok",
                "item_id": item_clean,
                "suggested_decision": suggestion,
                "citation_url": item["original_url"],
                "excerpt": excerpt,
                "uncited_summaries": 0,
                "questions": awareness_questions(compare_novelty=compare_novelty),
            }
        )

    def triage_awareness(
        self,
        owner: str,
        session_id: str,
        item_id: str,
        command_key: str,
        *,
        decision: str,
        expected_revision: int | None = None,
        watermark_cursor: str | None = None,
        summary: str | None = None,
        cited: bool | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        """Commit one awareness triage decision, advancing watermark and asserting uncited_summaries==0."""
        summaries: dict[str, Mapping[str, Any]] | None = None
        if summary is not None or cited is not None:
            summaries = {item_id: {"summary": summary or "", "cited": True if cited is None else bool(cited)}}
        return self.triage_awareness_batch(
            owner,
            session_id,
            {item_id: decision},
            command_key,
            expected_revision=expected_revision,
            watermark_cursor=watermark_cursor,
            summaries=summaries,
            actor=actor,
        )

    def triage_awareness_batch(
        self,
        owner: str,
        session_id: str,
        decisions: Mapping[str, str],
        command_key: str,
        *,
        expected_revision: int | None = None,
        watermark_cursor: str | None = None,
        summaries: Mapping[str, Mapping[str, Any]] | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        """Commit 1..100 awareness decisions atomically, rolling exit-gate fields into artifacts."""
        owner_clean = clean_text(owner, field="owner", max_len=128)
        session_clean = clean_text(session_id, field="session_id", max_len=128)
        key_clean = clean_text(command_key, field="command_key", max_len=128)
        if (
            not isinstance(decisions, Mapping)
            or not 1 <= len(decisions) <= MAX_BATCH_DECISIONS
            or any(
                not isinstance(k, str) or not k.strip() or v not in AWARENESS_DECISIONS
                for k, v in decisions.items()
            )
        ):
            raise NoesisError("invalid_decision", "provide 1-100 valid awareness decisions")
        clean_decisions = {k.strip(): v for k, v in sorted(decisions.items())}
        summary_overrides = dict(summaries) if isinstance(summaries, Mapping) else {}
        payload_hash = digest(
            {
                "session_id": session_clean,
                "decisions": clean_decisions,
                "watermark_cursor": watermark_cursor,
                "summaries": {k: dict(v) for k, v in sorted(summary_overrides.items())},
            }
        )

        with self._lock:
            cached = self.load_command(
                stage="awareness", owner=owner_clean, command_key=key_clean, payload_hash=payload_hash
            )
            if cached is not None:
                return self.respond(cached)

            items_checked: list[dict[str, Any]] = []
            for item_id in clean_decisions:
                item = self._fetch_item(owner_clean, item_id)
                override = summary_overrides.get(item_id)
                if override is not None:
                    item = {
                        **item,
                        "summary": str(override.get("summary", item["summary"])),
                        "cited": bool(override.get("cited", item["cited"])),
                        "original_url": str(
                            override.get("citation_url", override.get("original_url", item["original_url"]))
                        ),
                    }
                items_checked.append(item)

            uncited_count = _count_uncited_summaries(items_checked)
            if uncited_count > 0:
                raise NoesisError(
                    "uncited_summary_forbidden",
                    f"awareness triage requires uncited_summaries==0 (found {uncited_count})",
                )

            at_ms = self.now_ms()
            cursor = (
                clean_text(watermark_cursor, field="watermark_cursor", max_len=256)
                if watermark_cursor is not None
                else f"wm:{at_ms}:{digest([session_clean, clean_decisions, key_clean])[:12]}"
            )

            existing_promoted = self._promoted_rows(owner_clean, session_clean)
            promoted_ids = [row["item_id"] for row in existing_promoted]
            if len(promoted_ids) > MAX_PROMOTED_ITEMS:
                raise NoesisError(
                    "promotion_limit_exceeded",
                    f"awareness escalation allows 0..{MAX_PROMOTED_ITEMS} promoted items",
                )

            session_before = self.get_session(session_clean)
            prior_decisions: dict[str, str] = {}
            if session_before is not None:
                raw_decisions = session_before.get("artifacts", {}).get("decisions")
                if isinstance(raw_decisions, Mapping):
                    prior_decisions = {str(k): str(v) for k, v in raw_decisions.items()}
            merged_decisions = {**prior_decisions, **clean_decisions}

            exit_fields: dict[str, Any] = {
                "watermark_advanced": True,
                "watermark_cursor": cursor,
                "promoted_items": promoted_ids,
                "uncited_summaries": 0,
                "decisions": merged_decisions,
            }
            updated_session = self.roll_artifacts(
                session_clean,
                exit_fields,
                expected_revision=expected_revision,
                note=f"awareness triage ({len(clean_decisions)} item(s))",
                actor=actor,
            )

            for item_id, dec in clean_decisions.items():
                self.conn.execute(
                    "UPDATE intake_inbox_items SET decision = ?, decided_at_ms = ? "
                    "WHERE namespace = ? AND owner = ? AND item_id = ?",
                    [dec, at_ms, self.namespace, owner_clean, item_id],
                )
            self._advance_watermark(owner_clean, session_clean, cursor, at_ms)

            effective_artifacts = (
                dict(updated_session["artifacts"]) if updated_session is not None else exit_fields
            )
            unmet = validate_exit_artifact("awareness", effective_artifacts)
            response: dict[str, Any] = {
                "status": "ok",
                "session_id": session_clean,
                "watermark_advanced": True,
                "watermark_cursor": cursor,
                "uncited_summaries": 0,
                "decided_count": len(clean_decisions),
                "promoted_count": len(promoted_ids),
                "promoted_items": promoted_ids,
                "exit_gate_passed": len(unmet) == 0,
                "unmet_checks": unmet,
                "session_revision": int(updated_session["revision"]) if updated_session is not None else None,
            }
            self.save_command(
                stage="awareness",
                owner=owner_clean,
                command_key=key_clean,
                action="triage_awareness_batch",
                payload_hash=payload_hash,
                response=response,
            )
        return self.respond(response)

    def promote_awareness_item(
        self,
        owner: str,
        session_id: str,
        item_id: str,
        command_key: str,
        *,
        target_mode: str,
        intent: str,
        reason: str = "",
        expected_revision: int | None = None,
        watermark_cursor: str | None = None,
        summary: str | None = None,
        cited: bool | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        """Promote an escalated awareness item (max 3 per session), advancing watermark."""
        owner_clean = clean_text(owner, field="owner", max_len=128)
        session_clean = clean_text(session_id, field="session_id", max_len=128)
        item_clean = clean_text(item_id, field="item_id", max_len=128)
        key_clean = clean_text(command_key, field="command_key", max_len=128)
        target_slug = normalize_mode(target_mode)
        intent_clean = clean_text(intent, field="intent", max_len=500)
        reason_clean = clean_text(reason, field="reason", max_len=500, required=False)
        payload_hash = digest(
            {
                "session_id": session_clean,
                "item_id": item_clean,
                "target_mode": target_slug,
                "intent": intent_clean,
                "reason": reason_clean,
                "watermark_cursor": watermark_cursor,
                "summary": summary,
                "cited": cited,
            }
        )

        with self._lock:
            cached = self.load_command(
                stage="awareness", owner=owner_clean, command_key=key_clean, payload_hash=payload_hash
            )
            if cached is not None:
                return self.respond(cached)

            item = self._fetch_item(owner_clean, item_clean)
            if item["decision"] != "escalate":
                raise NoesisError(
                    "not_escalated",
                    f"item {item_clean!r} must be triaged as 'escalate' before promotion",
                )
            effective_item = {
                **item,
                "summary": item["summary"] if summary is None else summary,
                "cited": item["cited"] if cited is None else bool(cited),
            }
            uncited_count = _count_uncited_summaries([effective_item])
            if uncited_count > 0:
                raise NoesisError(
                    "uncited_summary_forbidden",
                    f"awareness promote requires uncited_summaries==0 (found {uncited_count})",
                )

            existing_promoted = self._promoted_rows(owner_clean, session_clean)
            already = next((row for row in existing_promoted if row["item_id"] == item_clean), None)
            if already is None and len(existing_promoted) >= MAX_PROMOTED_ITEMS:
                raise NoesisError(
                    "promotion_limit_exceeded",
                    f"awareness escalation allows 0..{MAX_PROMOTED_ITEMS} promoted items",
                )

            at_ms = self.now_ms()
            cursor = (
                clean_text(watermark_cursor, field="watermark_cursor", max_len=256)
                if watermark_cursor is not None
                else f"wm:{at_ms}:{digest([session_clean, item_clean, key_clean])[:12]}"
            )
            if already is not None:
                target_session_id = already["target_session_id"]
                promoted_ids = [row["item_id"] for row in existing_promoted]
            else:
                if self.ledger is not None:
                    self.get_session(session_clean)
                    child = self.ledger.start(
                        target_slug,
                        intent=intent_clean,
                        origin_session_id=session_clean,
                        owner=owner_clean,
                        namespace=self.namespace,
                        request_key=f"promote:{key_clean}",
                        references=[{"item_id": item_clean, "url": item["original_url"], "title": item["title"]}],
                    )
                    target_session_id = str(child["session_id"])
                else:
                    target_session_id = (
                        "intake_" + digest([self.namespace, session_clean, item_clean, target_slug])[:16]
                    )
                promoted_ids = [row["item_id"] for row in existing_promoted] + [item_clean]

            exit_fields: dict[str, Any] = {
                "watermark_advanced": True,
                "watermark_cursor": cursor,
                "promoted_items": promoted_ids,
                "uncited_summaries": 0,
            }
            updated_session = self.roll_artifacts(
                session_clean,
                exit_fields,
                expected_revision=expected_revision,
                note=f"awareness promote {item_clean} -> {target_slug}",
                actor=actor,
            )

            if already is None:
                self.conn.execute(
                    "INSERT INTO intake_awareness_promotions("
                    "namespace, owner, session_id, item_id, target_mode, target_session_id, reason, created_at_ms"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        self.namespace,
                        owner_clean,
                        session_clean,
                        item_clean,
                        target_slug,
                        target_session_id,
                        reason_clean,
                        at_ms,
                    ],
                )
            self._advance_watermark(owner_clean, session_clean, cursor, at_ms)

            effective_artifacts = (
                dict(updated_session["artifacts"]) if updated_session is not None else exit_fields
            )
            unmet = validate_exit_artifact("awareness", effective_artifacts)
            response: dict[str, Any] = {
                "status": "ok",
                "session_id": session_clean,
                "item_id": item_clean,
                "target_mode": target_slug,
                "target_session_id": target_session_id,
                "watermark_advanced": True,
                "watermark_cursor": cursor,
                "uncited_summaries": 0,
                "promoted_count": len(promoted_ids),
                "promoted_items": promoted_ids,
                "exit_gate_passed": len(unmet) == 0,
                "unmet_checks": unmet,
                "session_revision": int(updated_session["revision"]) if updated_session is not None else None,
            }
            self.save_command(
                stage="awareness",
                owner=owner_clean,
                command_key=key_clean,
                action="promote_awareness_item",
                payload_hash=payload_hash,
                response=response,
            )
        return self.respond(response)


__all__ = [
    "AWARENESS_DDL",
    "AWARENESS_DECISIONS",
    "AwarenessStage",
    "MAX_PROMOTED_ITEMS",
    "SUBSCRIPTION_KINDS",
    "awareness_questions",
]

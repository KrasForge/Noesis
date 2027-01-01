"""Packaged Mode 8 (Internalization) stage facade (NOESIS-3205, REQ-025).

Adapts ``src/kb/intake_practice.py``, ``src/kb/intake_practice_drafts.py``, and
``src/kb/intake_skills.py`` into a pure-packaged SQLite-backed module under
``noesis.stages``.

Guarantees (REQ-025):
- While a practice review is in ``active`` or ``attempted`` phase, the canonical
  ``answer`` and ``answer_status`` fields are masked until the caller completes
  the ``attempt -> reveal -> assess`` sequence.
- Every exported ``fsrs_card`` carries a non-empty ``source_id`` or
  ``bundle_sha256`` back-pointer; export and verification reject cards lacking both.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from itertools import pairwise
from typing import Any

from ..errors import NoesisError
from ._common import (
    READ_SCOPES,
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

STAGE_MODE = "internalization"
MODE_NUMBER = 8
EXPORT_CONTRACT = "noesis-practice-export-v1"
SKILL_CONTRACT = "noesis-intake-skill-v1"
PRACTICE_DRAFT_CONTRACT = "noesis-practice-draft-v1"
DEFAULT_INTERVALS_DAYS: tuple[int, ...] = (1, 3, 7, 14, 30)
CARD_KINDS: frozenset[str] = frozenset({"recall", "applied", "procedure"})
MASKED_REVIEW_STATUSES: frozenset[str] = frozenset({"active", "attempted"})
REVEALED_REVIEW_STATUSES: frozenset[str] = frozenset({"revealed", "assessed"})
ANSWER_MASK_FIELDS: tuple[str, ...] = ("answer", "answer_status")
MS_PER_DAY = 86_400_000

INTERNALIZATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS practice_packs (
  pack_id TEXT PRIMARY KEY,
  namespace TEXT NOT NULL,
  owner TEXT NOT NULL,
  request_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  UNIQUE (namespace, owner, request_key)
);
CREATE TABLE IF NOT EXISTS practice_pack_revisions (
  pack_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_json TEXT NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (pack_id, revision)
);
CREATE TABLE IF NOT EXISTS practice_pack_commands (
  pack_id TEXT NOT NULL,
  command_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (pack_id, command_key)
);
CREATE TABLE IF NOT EXISTS practice_reviews (
  review_id TEXT PRIMARY KEY,
  namespace TEXT NOT NULL,
  owner TEXT NOT NULL,
  pack_id TEXT NOT NULL,
  card_id TEXT NOT NULL,
  request_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  status TEXT NOT NULL,
  content_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  UNIQUE (namespace, owner, request_key)
);
CREATE TABLE IF NOT EXISTS practice_review_revisions (
  review_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_json TEXT NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (review_id, revision)
);
CREATE TABLE IF NOT EXISTS practice_review_commands (
  review_id TEXT NOT NULL,
  command_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (review_id, command_key)
);
CREATE TABLE IF NOT EXISTS practice_progress (
  namespace TEXT NOT NULL,
  owner TEXT NOT NULL,
  pack_id TEXT NOT NULL,
  card_id TEXT NOT NULL,
  pack_revision INTEGER NOT NULL,
  due_at_ms INTEGER NOT NULL,
  stage INTEGER NOT NULL,
  stability REAL NOT NULL,
  difficulty REAL NOT NULL,
  self_reported_unassisted_passes INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (namespace, owner, pack_id, card_id)
);
CREATE TABLE IF NOT EXISTS intake_skills (
  skill_id TEXT PRIMARY KEY,
  namespace TEXT NOT NULL,
  owner TEXT NOT NULL,
  request_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  UNIQUE (namespace, owner, request_key)
);
CREATE TABLE IF NOT EXISTS intake_skill_revisions (
  skill_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_json TEXT NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY (skill_id, revision)
);
CREATE TABLE IF NOT EXISTS intake_skill_assessments (
  assessment_id TEXT PRIMARY KEY,
  skill_id TEXT NOT NULL,
  namespace TEXT NOT NULL,
  owner TEXT NOT NULL,
  command_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  passed INTEGER NOT NULL,
  basis TEXT NOT NULL,
  notes TEXT NOT NULL,
  recorded_at_ms INTEGER NOT NULL,
  UNIQUE (skill_id, command_key)
);
"""


def init_internalization_schema(conn: sqlite3.Connection) -> None:
    """Create SQLite tables for practice packs, reviews, progress, and skills."""
    conn.executescript(INTERNALIZATION_SCHEMA)


def _extract_back_pointers(card: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """Extract non-empty ``(source_id, bundle_sha256)`` from a card or its references."""
    raw_source = card.get("source_id")
    raw_bundle = card.get("bundle_sha256")
    source_id = raw_source.strip() if isinstance(raw_source, str) and raw_source.strip() else None
    bundle_sha256 = raw_bundle.strip() if isinstance(raw_bundle, str) and raw_bundle.strip() else None
    refs = card.get("references")
    if isinstance(refs, Sequence) and not isinstance(refs, str | bytes):
        for ref in refs:
            if not isinstance(ref, Mapping):
                continue
            if source_id is None:
                rs = ref.get("source_id")
                if isinstance(rs, str) and rs.strip():
                    source_id = rs.strip()
            if bundle_sha256 is None:
                rb = ref.get("bundle_sha256")
                if isinstance(rb, str) and rb.strip():
                    bundle_sha256 = rb.strip()
            if source_id is not None and bundle_sha256 is not None:
                break
    return source_id, bundle_sha256


def _has_back_pointer(card: Mapping[str, Any]) -> bool:
    """Return True when ``card`` carries a non-empty ``source_id`` or ``bundle_sha256``."""
    source_id, bundle_sha256 = _extract_back_pointers(card)
    return source_id is not None or bundle_sha256 is not None


def _normalise_intervals(values: Sequence[int] | None) -> list[int]:
    if values is None:
        return list(DEFAULT_INTERVALS_DAYS)
    if not isinstance(values, Sequence) or isinstance(values, str | bytes) or not values:
        raise NoesisError("invalid_input", "intervals_days must be a non-empty list of positive ints")
    cleaned: list[int] = []
    for item in values:
        cleaned.append(require_positive_int(item, "interval_day"))
    for left, right in pairwise(cleaned):
        if right < left:
            raise NoesisError("invalid_input", "intervals_days must be non-decreasing")
    return cleaned


def _normalise_references(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise NoesisError("invalid_input", "references must be a list of objects")
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise NoesisError("invalid_input", "each reference must be an object")
        out.append(dict(bounded_json(dict(item), limit=20_000)))
    return out


def _normalise_cards(values: Any) -> list[dict[str, Any]]:
    if not isinstance(values, list) or not values:
        raise NoesisError("invalid_input", "cards must be a non-empty list")
    if len(values) > 500:
        raise NoesisError("invalid_input", "pack exceeds 500 cards")
    seen: set[str] = set()
    normalised: list[dict[str, Any]] = []
    for raw in values:
        if not isinstance(raw, Mapping):
            raise NoesisError("invalid_input", "each card must be an object")
        card_id = require_text(raw.get("id"), "card.id", limit=128)
        if card_id in seen:
            raise NoesisError("invalid_input", f"duplicate card id: {card_id}")
        seen.add(card_id)
        kind = raw.get("kind", "recall")
        if kind not in CARD_KINDS:
            raise NoesisError("invalid_input", f"unsupported card kind: {kind!r}")
        prompt = require_text(raw.get("prompt"), "card.prompt", limit=5000)
        answer = require_text(raw.get("answer"), "card.answer", limit=10_000)
        answer_status = require_text(raw.get("answer_status", "authored"), "card.answer_status", limit=64)
        mastery_criterion = require_text(
            raw.get("mastery_criterion", "unaided accurate recall"),
            "card.mastery_criterion",
            limit=1000,
        )
        references = _normalise_references(raw.get("references"))
        card: dict[str, Any] = {
            "id": card_id,
            "kind": kind,
            "prompt": prompt,
            "answer": answer,
            "answer_status": answer_status,
            "mastery_criterion": mastery_criterion,
            "references": references,
        }
        source_id, bundle_sha256 = _extract_back_pointers({**raw, "references": references})
        if source_id is not None:
            card["source_id"] = source_id
        if bundle_sha256 is not None:
            card["bundle_sha256"] = bundle_sha256
        normalised.append(card)
    return normalised


def _build_fsrs_card(
    card: Mapping[str, Any],
    *,
    pack_id: str,
    pack_revision: int,
    progress: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an exported FSRS card, enforcing ``source_id`` or ``bundle_sha256``."""
    source_id, bundle_sha256 = _extract_back_pointers(card)
    if source_id is None and bundle_sha256 is None:
        raise NoesisError(
            "missing_back_pointer",
            f"fsrs_card {card.get('id')!r} must carry source_id or bundle_sha256",
        )
    exported: dict[str, Any] = {
        "card_id": card["id"],
        "pack_id": pack_id,
        "pack_revision": pack_revision,
        "kind": card["kind"],
        "front": card["prompt"],
        "back": card["answer"],
        "answer_status": card["answer_status"],
        "mastery_criterion": card["mastery_criterion"],
        "references": list(card.get("references", [])),
        "stage": int(progress["stage"]) if progress is not None else 0,
        "due_at_ms": int(progress["due_at_ms"]) if progress is not None else 0,
        "stability": float(progress["stability"]) if progress is not None else 0.0,
        "difficulty": float(progress["difficulty"]) if progress is not None else 5.0,
        "self_reported_unassisted_passes": (
            int(progress["self_reported_unassisted_passes"]) if progress is not None else 0
        ),
    }
    if source_id is not None:
        exported["source_id"] = source_id
    if bundle_sha256 is not None:
        exported["bundle_sha256"] = bundle_sha256
    return exported


def _mask_review_payload(
    review: Mapping[str, Any],
    card: Mapping[str, Any],
) -> dict[str, Any]:
    """Return the public review projection, masking the answer until reveal->assess."""
    result: dict[str, Any] = {
        **review,
        "prompt": card["prompt"],
        "kind": card["kind"],
        "references": list(card["references"]),
        "mastery_criterion": card["mastery_criterion"],
    }
    for field in ANSWER_MASK_FIELDS:
        result.pop(field, None)
    status = review.get("status")
    if status in REVEALED_REVIEW_STATUSES:
        result["answer"] = card["answer"]
        result["answer_status"] = card["answer_status"]
        result["answer_masked"] = False
    else:
        result["answer_masked"] = True
    return result


def verify_practice_export(bundle: Any) -> dict[str, Any]:
    """Verify integrity, revision chains, and FSRS back-pointers of a practice export."""
    if not isinstance(bundle, dict):
        return {"valid": False, "reason": "bundle must be an object"}
    if bundle.get("contract") != EXPORT_CONTRACT:
        return {"valid": False, "reason": "unsupported export contract"}
    supplied = bundle.get("sha256")
    payload = {key: value for key, value in bundle.items() if key not in {"sha256", "exported_at_ms"}}
    try:
        bounded_json(bundle, limit=20_000_000)
        actual = digest(payload)
    except (NoesisError, TypeError, ValueError):
        return {"valid": False, "reason": "invalid export data"}
    if not isinstance(supplied, str) or actual != supplied:
        return {"valid": False, "reason": "digest mismatch"}
    revisions = payload.get("pack_revisions")
    if (
        not isinstance(revisions, list)
        or not revisions
        or [item.get("revision") for item in revisions if isinstance(item, dict)] != list(range(1, len(revisions) + 1))
        or payload.get("current_revision") != len(revisions)
    ):
        return {"valid": False, "reason": "pack revision chain is incomplete"}
    reviews = payload.get("reviews")
    if not isinstance(reviews, list) or any(
        not isinstance(entry, dict)
        or not isinstance(entry.get("revisions"), list)
        or [item.get("revision") for item in entry["revisions"] if isinstance(item, dict)]
        != list(range(1, len(entry["revisions"]) + 1))
        for entry in reviews
    ):
        return {"valid": False, "reason": "review revision chain is incomplete"}
    fsrs_cards = payload.get("fsrs_cards")
    if not isinstance(fsrs_cards, list) or not fsrs_cards:
        return {"valid": False, "reason": "fsrs_cards must be a non-empty list"}
    for idx, card in enumerate(fsrs_cards):
        if not isinstance(card, Mapping) or not _has_back_pointer(card):
            return {
                "valid": False,
                "reason": f"fsrs_card[{idx}] missing source_id or bundle_sha256 back-pointer",
            }
    return {
        "valid": True,
        "pack_revision_count": len(revisions),
        "review_count": len(reviews),
        "fsrs_card_count": len(fsrs_cards),
    }


def _next_fsrs_schedule(
    prior: Mapping[str, Any] | None,
    intervals_days: Sequence[int],
    *,
    passed: bool,
    assisted: bool,
    at_ms: int,
) -> dict[str, Any]:
    prior_stage = int(prior["stage"]) if prior is not None else 0
    prior_passes = int(prior["self_reported_unassisted_passes"]) if prior is not None else 0
    prior_stability = float(prior["stability"]) if prior is not None else 0.0
    prior_difficulty = float(prior["difficulty"]) if prior is not None else 5.0

    if passed and not assisted:
        next_stage = min(prior_stage + 1, len(intervals_days) - 1)
        next_passes = prior_passes + 1
        interval_days = intervals_days[next_stage]
        next_stability = round(max(float(interval_days), prior_stability * 1.5), 2)
        next_difficulty = round(max(1.0, prior_difficulty - 0.3), 2)
    elif passed and assisted:
        next_stage = prior_stage
        next_passes = prior_passes
        interval_days = intervals_days[0]
        next_stability = round(max(float(interval_days), prior_stability), 2)
        next_difficulty = round(prior_difficulty, 2)
    else:
        next_stage = 0
        next_passes = prior_passes
        interval_days = intervals_days[0]
        next_stability = round(max(1.0, prior_stability * 0.5), 2)
        next_difficulty = round(min(10.0, prior_difficulty + 0.5), 2)

    return {
        "stage": next_stage,
        "due_at_ms": at_ms + interval_days * MS_PER_DAY,
        "stability": next_stability,
        "difficulty": next_difficulty,
        "self_reported_unassisted_passes": next_passes,
    }


class PracticeStore:
    """Owner-scoped, versioned retrieval practice store backed by SQLite."""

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
            init_internalization_schema(conn)

    def _clock(self) -> int:
        return now_ms(self._now)

    def _load_pack(self, namespace: str, pack_id: str, revision: int | None = None) -> dict[str, Any]:
        if revision is None:
            row = self.conn.execute(
                "SELECT content_json FROM practice_packs WHERE namespace=? AND pack_id=?",
                (namespace, pack_id),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT r.content_json FROM practice_pack_revisions r "
                "JOIN practice_packs p ON p.pack_id=r.pack_id "
                "WHERE p.namespace=? AND r.pack_id=? AND r.revision=?",
                (namespace, pack_id, revision),
            ).fetchone()
        if row is None:
            raise NoesisError("not_found", f"practice pack {pack_id!r} not found")
        parsed: dict[str, Any] = json.loads(str(row[0]))
        return parsed

    def _load_review(self, namespace: str, review_id: str, revision: int | None = None) -> dict[str, Any]:
        if revision is None:
            row = self.conn.execute(
                "SELECT content_json FROM practice_reviews WHERE namespace=? AND review_id=?",
                (namespace, review_id),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT r.content_json FROM practice_review_revisions r "
                "JOIN practice_reviews v ON v.review_id=r.review_id "
                "WHERE v.namespace=? AND r.review_id=? AND r.revision=?",
                (namespace, review_id, revision),
            ).fetchone()
        if row is None:
            raise NoesisError("not_found", f"practice review {review_id!r} not found")
        parsed: dict[str, Any] = json.loads(str(row[0]))
        return parsed

    def create_pack(
        self,
        namespace: str,
        request_key: str,
        title: str,
        cards: list[dict[str, Any]],
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        intervals_days: Sequence[int] | None = None,
    ) -> dict[str, Any]:
        """Create an owner-scoped, idempotent practice pack."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        require_scopes(scopes, WRITE_SCOPES, "intake write scope is required")
        key = require_text(request_key, "request_key", limit=256)
        clean_title = require_text(title, "title", limit=300)
        clean_cards = _normalise_cards(cards)
        clean_intervals = _normalise_intervals(intervals_days)
        req_hash = digest([clean_title, clean_cards, clean_intervals])
        pack_id = "practice-pack:" + digest([ns, principal, key])[:32]

        prior = self.conn.execute(
            "SELECT request_hash, content_json FROM practice_packs WHERE pack_id=?",
            (pack_id,),
        ).fetchone()
        if prior is not None:
            if str(prior[0]) != req_hash:
                raise NoesisError("idempotency_conflict", "request_key identifies another practice pack")
            existing: dict[str, Any] = json.loads(str(prior[1]))
            check_access(existing, principal, scopes, write=True)
            return {**existing, "idempotent": True}

        ts = self._clock()
        pack: dict[str, Any] = {
            "pack_id": pack_id,
            "namespace": ns,
            "owner": principal,
            "title": clean_title,
            "revision": 1,
            "intervals_days": clean_intervals,
            "cards": clean_cards,
            "created_at_ms": ts,
            "updated_at_ms": ts,
        }
        encoded = json.dumps(pack, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.conn.execute("SAVEPOINT practice_create_pack")
        try:
            self.conn.execute(
                "INSERT INTO practice_packs "
                "(pack_id, namespace, owner, request_key, request_hash, revision, content_json, "
                "created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (pack_id, ns, principal, key, req_hash, 1, encoded, ts, ts),
            )
            self.conn.execute(
                "INSERT INTO practice_pack_revisions (pack_id, revision, content_json, recorded_at_ms) "
                "VALUES (?, ?, ?, ?)",
                (pack_id, 1, encoded, ts),
            )
            self.conn.execute("RELEASE SAVEPOINT practice_create_pack")
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT practice_create_pack")
            self.conn.execute("RELEASE SAVEPOINT practice_create_pack")
            raise
        return {**pack, "idempotent": False}

    def inspect_pack(
        self,
        namespace: str,
        pack_id: str,
        *,
        revision: int | None = None,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Inspect a practice pack at the latest or specified revision."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        pack = self._load_pack(ns, pack_id, revision)
        check_access(pack, principal, scopes, write=False)
        return pack

    def revise_pack(
        self,
        namespace: str,
        pack_id: str,
        command_key: str,
        expected_revision: int,
        cards: list[dict[str, Any]],
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        title: str | None = None,
        intervals_days: Sequence[int] | None = None,
        reason: str = "revision",
    ) -> dict[str, Any]:
        """Append a new CAS-protected revision to an existing practice pack."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        key = require_text(command_key, "command_key", limit=256)
        exp_rev = require_positive_int(expected_revision, "expected_revision")
        clean_cards = _normalise_cards(cards)
        clean_reason = require_text(reason, "reason", limit=500)
        clean_title = require_text(title, "title", limit=300) if title is not None else None
        clean_intervals = _normalise_intervals(intervals_days) if intervals_days is not None else None
        req_hash = digest([clean_title, clean_cards, clean_intervals, clean_reason])

        self.conn.execute("SAVEPOINT practice_revise_pack")
        try:
            current = self._load_pack(ns, pack_id)
            check_access(current, principal, scopes, write=True)
            replay = self.conn.execute(
                "SELECT request_hash, revision FROM practice_pack_commands WHERE pack_id=? AND command_key=?",
                (pack_id, key),
            ).fetchone()
            if replay is not None:
                if str(replay[0]) != req_hash:
                    raise NoesisError("idempotency_conflict", "command_key identifies another pack revision")
                prior = self._load_pack(ns, pack_id, int(replay[1]))
                self.conn.execute("RELEASE SAVEPOINT practice_revise_pack")
                return {**prior, "idempotent": True}
            if int(current["revision"]) != exp_rev:
                raise NoesisError("revision_conflict", "practice pack changed; inspect before retry")
            ts = self._clock()
            next_rev = exp_rev + 1
            updated: dict[str, Any] = {
                **current,
                "title": clean_title if clean_title is not None else current["title"],
                "intervals_days": clean_intervals if clean_intervals is not None else current["intervals_days"],
                "cards": clean_cards,
                "revision": next_rev,
                "revision_reason": clean_reason,
                "updated_at_ms": ts,
            }
            encoded = json.dumps(updated, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            self.conn.execute(
                "UPDATE practice_packs SET revision=?, content_json=?, updated_at_ms=? WHERE pack_id=?",
                (next_rev, encoded, ts, pack_id),
            )
            self.conn.execute(
                "INSERT INTO practice_pack_revisions (pack_id, revision, content_json, recorded_at_ms) "
                "VALUES (?, ?, ?, ?)",
                (pack_id, next_rev, encoded, ts),
            )
            self.conn.execute(
                "INSERT INTO practice_pack_commands (pack_id, command_key, request_hash, revision, recorded_at_ms) "
                "VALUES (?, ?, ?, ?, ?)",
                (pack_id, key, req_hash, next_rev, ts),
            )
            self.conn.execute("RELEASE SAVEPOINT practice_revise_pack")
            return {**updated, "idempotent": False}
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT practice_revise_pack")
            self.conn.execute("RELEASE SAVEPOINT practice_revise_pack")
            raise

    def due(
        self,
        namespace: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
        as_of_ms: int | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List practice cards currently due for review."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        require_scopes(scopes, READ_SCOPES, "intake read scope is required")
        cutoff = self._clock() if as_of_ms is None else as_of_ms
        max_items = min(max(1, limit), 500)
        rows = self.conn.execute(
            "SELECT pack_id, card_id, pack_revision, due_at_ms, stage, stability, difficulty, "
            "self_reported_unassisted_passes FROM practice_progress "
            "WHERE namespace=? AND owner=? AND due_at_ms<=? ORDER BY due_at_ms, pack_id, card_id LIMIT ?",
            (ns, principal, cutoff, max_items),
        ).fetchall()
        items = [
            {
                "pack_id": str(row[0]),
                "card_id": str(row[1]),
                "pack_revision": int(row[2]),
                "due_at_ms": int(row[3]),
                "stage": int(row[4]),
                "stability": float(row[5]),
                "difficulty": float(row[6]),
                "self_reported_unassisted_passes": int(row[7]),
            }
            for row in rows
        ]
        return {"namespace": ns, "as_of_ms": cutoff, "due": items, "count": len(items)}

    def start_review(
        self,
        namespace: str,
        pack_id: str,
        card_id: str,
        request_key: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Start a practice review in ``active`` phase with the answer masked."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        key = require_text(request_key, "request_key", limit=256)
        clean_card_id = require_text(card_id, "card_id", limit=128)
        review_id = "practice-review:" + digest([ns, principal, key])[:32]
        req_hash = digest([pack_id, clean_card_id])

        prior = self.conn.execute(
            "SELECT request_hash, content_json FROM practice_reviews WHERE review_id=?",
            (review_id,),
        ).fetchone()
        if prior is not None:
            if str(prior[0]) != req_hash:
                raise NoesisError("idempotency_conflict", "request_key identifies another review")
            existing: dict[str, Any] = json.loads(str(prior[1]))
            check_access(existing, principal, scopes, write=True)
            pack = self._load_pack(ns, existing["pack_id"], int(existing["pack_revision"]))
            card = next(item for item in pack["cards"] if item["id"] == existing["card_id"])
            return {**_mask_review_payload(existing, card), "idempotent": True}

        pack = self._load_pack(ns, pack_id)
        check_access(pack, principal, scopes, write=True)
        card_match = next((item for item in pack["cards"] if item["id"] == clean_card_id), None)
        if card_match is None:
            raise NoesisError("not_found", f"card {clean_card_id!r} not found in pack {pack_id!r}")

        ts = self._clock()
        review: dict[str, Any] = {
            "review_id": review_id,
            "namespace": ns,
            "owner": principal,
            "pack_id": pack_id,
            "pack_revision": int(pack["revision"]),
            "card_id": clean_card_id,
            "revision": 1,
            "status": "active",
            "attempt": None,
            "assistance": None,
            "assessment": None,
            "created_at_ms": ts,
            "updated_at_ms": ts,
        }
        encoded = json.dumps(review, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.conn.execute("SAVEPOINT practice_start_review")
        try:
            self.conn.execute(
                "INSERT INTO practice_reviews "
                "(review_id, namespace, owner, pack_id, card_id, request_key, request_hash, "
                "revision, status, content_json, created_at_ms, updated_at_ms) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (review_id, ns, principal, pack_id, clean_card_id, key, req_hash, 1, "active", encoded, ts, ts),
            )
            self.conn.execute(
                "INSERT INTO practice_review_revisions (review_id, revision, content_json, recorded_at_ms) "
                "VALUES (?, ?, ?, ?)",
                (review_id, 1, encoded, ts),
            )
            self.conn.execute("RELEASE SAVEPOINT practice_start_review")
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT practice_start_review")
            self.conn.execute("RELEASE SAVEPOINT practice_start_review")
            raise
        return {**_mask_review_payload(review, card_match), "idempotent": False}

    def inspect_review(
        self,
        namespace: str,
        review_id: str,
        *,
        revision: int | None = None,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Inspect a practice review, masking the answer until reveal->assess."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        review = self._load_review(ns, review_id, revision)
        check_access(review, principal, scopes, write=False)
        pack = self._load_pack(ns, review["pack_id"], int(review["pack_revision"]))
        card = next(item for item in pack["cards"] if item["id"] == review["card_id"])
        return _mask_review_payload(review, card)

    def command_review(
        self,
        namespace: str,
        review_id: str,
        command_key: str,
        expected_revision: int,
        action: str,
        payload: dict[str, Any] | None,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Advance a practice review through ``attempt -> reveal -> assess``."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        key = require_text(command_key, "command_key", limit=256)
        exp_rev = require_positive_int(expected_revision, "expected_revision")
        if action not in {"attempt", "reveal", "assess"}:
            raise NoesisError("invalid_action", "action must be attempt, reveal, or assess")
        clean_payload = bounded_json(payload or {}, limit=20_000)
        if not isinstance(clean_payload, dict):
            raise NoesisError("invalid_input", "payload must be an object")
        req_hash = digest([action, clean_payload])

        self.conn.execute("SAVEPOINT practice_command_review")
        try:
            review = self._load_review(ns, review_id)
            check_access(review, principal, scopes, write=True)
            pack = self._load_pack(ns, review["pack_id"], int(review["pack_revision"]))
            card = next(item for item in pack["cards"] if item["id"] == review["card_id"])

            replay = self.conn.execute(
                "SELECT request_hash, revision FROM practice_review_commands WHERE review_id=? AND command_key=?",
                (review_id, key),
            ).fetchone()
            if replay is not None:
                if str(replay[0]) != req_hash:
                    raise NoesisError("idempotency_conflict", "command_key identifies another review command")
                prior = self._load_review(ns, review_id, int(replay[1]))
                self.conn.execute("RELEASE SAVEPOINT practice_command_review")
                return {**_mask_review_payload(prior, card), "idempotent": True}

            if int(review["revision"]) != exp_rev:
                raise NoesisError("revision_conflict", "review changed; inspect before retry")

            ts = self._clock()
            updated = dict(review)
            if action == "attempt":
                if review["status"] != "active" or set(clean_payload) != {"answer", "assisted"}:
                    raise NoesisError("invalid_status", "record one attempt answer before reveal")
                if type(clean_payload["assisted"]) is not bool:
                    raise NoesisError("invalid_input", "assisted must be a boolean")
                updated["attempt"] = require_text(clean_payload["answer"], "attempt", limit=5000)
                updated["assistance"] = "reported_assisted" if clean_payload["assisted"] else "reported_unaided"
                updated["status"] = "attempted"
            elif action == "reveal":
                if review["status"] != "attempted" or clean_payload:
                    raise NoesisError("invalid_status", "reveal follows a recorded attempt with empty payload")
                updated["status"] = "revealed"
            else:
                if review["status"] != "revealed" or set(clean_payload) != {"passed", "notes"}:
                    raise NoesisError("invalid_status", "assess requires a revealed review")
                if type(clean_payload["passed"]) is not bool:
                    raise NoesisError("invalid_input", "passed must be a boolean")
                notes = require_text(clean_payload["notes"], "notes", limit=2000)
                updated["assessment"] = {
                    "passed": clean_payload["passed"],
                    "notes": notes,
                    "basis": "self_reported",
                    "at_ms": ts,
                }
                updated["status"] = "assessed"
                prog_row = self.conn.execute(
                    "SELECT stage, due_at_ms, stability, difficulty, self_reported_unassisted_passes "
                    "FROM practice_progress WHERE namespace=? AND owner=? AND pack_id=? AND card_id=?",
                    (ns, principal, review["pack_id"], review["card_id"]),
                ).fetchone()
                prior_prog: dict[str, Any] | None = (
                    {
                        "stage": prog_row[0],
                        "due_at_ms": prog_row[1],
                        "stability": prog_row[2],
                        "difficulty": prog_row[3],
                        "self_reported_unassisted_passes": prog_row[4],
                    }
                    if prog_row is not None
                    else None
                )
                assisted = review["assistance"] == "reported_assisted"
                sched = _next_fsrs_schedule(
                    prior_prog,
                    pack["intervals_days"],
                    passed=clean_payload["passed"],
                    assisted=assisted,
                    at_ms=ts,
                )
                updated["fsrs"] = sched
                self.conn.execute(
                    "INSERT INTO practice_progress "
                    "(namespace, owner, pack_id, card_id, pack_revision, due_at_ms, stage, stability, "
                    "difficulty, self_reported_unassisted_passes, updated_at_ms) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(namespace, owner, pack_id, card_id) DO UPDATE SET "
                    "pack_revision=excluded.pack_revision, due_at_ms=excluded.due_at_ms, "
                    "stage=excluded.stage, stability=excluded.stability, difficulty=excluded.difficulty, "
                    "self_reported_unassisted_passes=excluded.self_reported_unassisted_passes, "
                    "updated_at_ms=excluded.updated_at_ms",
                    (
                        ns,
                        principal,
                        review["pack_id"],
                        review["card_id"],
                        int(review["pack_revision"]),
                        sched["due_at_ms"],
                        sched["stage"],
                        sched["stability"],
                        sched["difficulty"],
                        sched["self_reported_unassisted_passes"],
                        ts,
                    ),
                )

            next_rev = exp_rev + 1
            updated["revision"] = next_rev
            updated["updated_at_ms"] = ts
            encoded = json.dumps(updated, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            self.conn.execute(
                "UPDATE practice_reviews SET revision=?, status=?, content_json=?, updated_at_ms=? "
                "WHERE review_id=?",
                (next_rev, updated["status"], encoded, ts, review_id),
            )
            self.conn.execute(
                "INSERT INTO practice_review_revisions (review_id, revision, content_json, recorded_at_ms) "
                "VALUES (?, ?, ?, ?)",
                (review_id, next_rev, encoded, ts),
            )
            self.conn.execute(
                "INSERT INTO practice_review_commands "
                "(review_id, command_key, request_hash, revision, recorded_at_ms) VALUES (?, ?, ?, ?, ?)",
                (review_id, key, req_hash, next_rev, ts),
            )
            self.conn.execute("RELEASE SAVEPOINT practice_command_review")
            return {**_mask_review_payload(updated, card), "idempotent": False}
        except Exception:
            self.conn.execute("ROLLBACK TO SAVEPOINT practice_command_review")
            self.conn.execute("RELEASE SAVEPOINT practice_command_review")
            raise

    def _progress_map(self, namespace: str, principal_id: str, pack_id: str) -> dict[str, dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT card_id, pack_revision, due_at_ms, stage, stability, difficulty, "
            "self_reported_unassisted_passes FROM practice_progress "
            "WHERE namespace=? AND owner=? AND pack_id=?",
            (namespace, principal_id, pack_id),
        ).fetchall()
        return {
            str(row[0]): {
                "card_id": str(row[0]),
                "pack_revision": int(row[1]),
                "due_at_ms": int(row[2]),
                "stage": int(row[3]),
                "stability": float(row[4]),
                "difficulty": float(row[5]),
                "self_reported_unassisted_passes": int(row[6]),
            }
            for row in rows
        }

    def export_fsrs_cards(
        self,
        namespace: str,
        pack_id: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> list[dict[str, Any]]:
        """Export FSRS cards requiring ``source_id`` or ``bundle_sha256`` back-pointers."""
        pack = self.inspect_pack(namespace, pack_id, principal_id=principal_id, scopes=scopes)
        progress_by_card = self._progress_map(require_namespace(namespace), require_principal(principal_id), pack_id)
        return [
            _build_fsrs_card(
                card,
                pack_id=pack_id,
                pack_revision=int(pack["revision"]),
                progress=progress_by_card.get(card["id"]),
            )
            for card in pack["cards"]
        ]

    def export_pack(
        self,
        namespace: str,
        pack_id: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Export a signed-digest practice bundle including back-pointer-verified ``fsrs_cards``."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        current = self.inspect_pack(ns, pack_id, principal_id=principal, scopes=scopes)
        revisions: list[dict[str, Any]] = [
            json.loads(str(row[0]))
            for row in self.conn.execute(
                "SELECT content_json FROM practice_pack_revisions WHERE pack_id=? ORDER BY revision",
                (pack_id,),
            ).fetchall()
        ]
        for rev in revisions:
            check_access(rev, principal, scopes, write=False)
        review_rows = self.conn.execute(
            "SELECT review_id FROM practice_reviews "
            "WHERE namespace=? AND owner=? AND json_extract(content_json, '$.pack_id')=? "
            "ORDER BY review_id",
            (ns, principal, pack_id),
        ).fetchall()
        if len(review_rows) > 10_000:
            raise NoesisError("export_too_large", "practice export exceeds 10,000 reviews")
        reviews: list[dict[str, Any]] = []
        for row in review_rows:
            rid = str(row[0])
            rev_values: list[dict[str, Any]] = [
                json.loads(str(r[0]))
                for r in self.conn.execute(
                    "SELECT content_json FROM practice_review_revisions WHERE review_id=? ORDER BY revision",
                    (rid,),
                ).fetchall()
            ]
            for rv in rev_values:
                check_access(rv, principal, scopes, write=False)
            reviews.append({"review_id": rid, "revisions": rev_values})
        progress = list(self._progress_map(ns, principal, pack_id).values())
        progress.sort(key=lambda item: item["card_id"])
        fsrs_cards = self.export_fsrs_cards(ns, pack_id, principal_id=principal, scopes=scopes)
        payload: dict[str, Any] = {
            "contract": EXPORT_CONTRACT,
            "pack_id": pack_id,
            "namespace": ns,
            "current_revision": int(current["revision"]),
            "pack_revisions": revisions,
            "reviews": reviews,
            "progress": progress,
            "fsrs_cards": fsrs_cards,
        }
        return {**payload, "sha256": digest(payload), "exported_at_ms": self._clock()}


class PracticeDraftBuilder:
    """Build draft practice cards from research bundle items, preserving back-pointers."""

    def build(
        self,
        bundle_items: Sequence[Mapping[str, Any]],
        *,
        bundle_sha256: str,
    ) -> dict[str, Any]:
        """Convert research bundle items into validated draft cards linked by back-pointers."""
        clean_sha = require_text(bundle_sha256, "bundle_sha256", limit=128)
        if not bundle_items:
            raise NoesisError("invalid_input", "bundle_items must not be empty")
        cards: list[dict[str, Any]] = []
        for idx, item in enumerate(bundle_items, start=1):
            prompt = require_text(item.get("prompt") or item.get("question"), f"item[{idx}].prompt", limit=5000)
            answer = require_text(item.get("answer") or item.get("claim"), f"item[{idx}].answer", limit=10_000)
            card_id = require_text(item.get("id") or f"draft-{idx}", f"item[{idx}].id", limit=128)
            raw_source = item.get("source_id")
            source_id = raw_source.strip() if isinstance(raw_source, str) and raw_source.strip() else None
            ref: dict[str, Any] = {"bundle_sha256": clean_sha}
            if source_id is not None:
                ref["source_id"] = source_id
            card: dict[str, Any] = {
                "id": card_id,
                "kind": item.get("kind", "recall") if item.get("kind") in CARD_KINDS else "recall",
                "prompt": prompt,
                "answer": answer,
                "mastery_criterion": item.get("mastery_criterion", "unaided accurate recall"),
                "bundle_sha256": clean_sha,
                "references": [ref],
            }
            if source_id is not None:
                card["source_id"] = source_id
            cards.append(card)
        return {
            "contract": PRACTICE_DRAFT_CONTRACT,
            "bundle_sha256": clean_sha,
            "cards": cards,
            "count": len(cards),
        }


class SkillStore:
    """Owner-scoped, versioned skill tracker keeping self-reported and assessed evidence separate."""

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
            init_internalization_schema(conn)

    def _clock(self) -> int:
        return now_ms(self._now)

    def _load(self, namespace: str, skill_id: str, revision: int | None = None) -> dict[str, Any]:
        if revision is None:
            row = self.conn.execute(
                "SELECT content_json FROM intake_skills WHERE namespace=? AND skill_id=?",
                (namespace, skill_id),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT r.content_json FROM intake_skill_revisions r "
                "JOIN intake_skills s ON s.skill_id=r.skill_id "
                "WHERE s.namespace=? AND r.skill_id=? AND r.revision=?",
                (namespace, skill_id, revision),
            ).fetchone()
        if row is None:
            raise NoesisError("not_found", f"skill {skill_id!r} not found")
        parsed: dict[str, Any] = json.loads(str(row[0]))
        return parsed

    def create(
        self,
        namespace: str,
        request_key: str,
        name: str,
        mastery_criteria: str,
        *,
        linked_card_ids: Sequence[str] = (),
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Create a versioned skill record linked to practice cards."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        require_scopes(scopes, WRITE_SCOPES, "intake write scope is required")
        key = require_text(request_key, "request_key", limit=256)
        clean_name = require_text(name, "name", limit=200)
        clean_criteria = require_text(mastery_criteria, "mastery_criteria", limit=2000)
        links = sorted({require_text(cid, "linked_card_id", limit=128) for cid in linked_card_ids})
        req_hash = digest([clean_name, clean_criteria, links])
        skill_id = "skill:" + digest([ns, principal, key])[:32]

        prior = self.conn.execute(
            "SELECT request_hash, content_json FROM intake_skills WHERE skill_id=?",
            (skill_id,),
        ).fetchone()
        if prior is not None:
            if str(prior[0]) != req_hash:
                raise NoesisError("idempotency_conflict", "request_key identifies another skill")
            existing: dict[str, Any] = json.loads(str(prior[1]))
            check_access(existing, principal, scopes, write=True)
            return {**existing, "idempotent": True}

        ts = self._clock()
        skill: dict[str, Any] = {
            "contract": SKILL_CONTRACT,
            "skill_id": skill_id,
            "namespace": ns,
            "owner": principal,
            "name": clean_name,
            "mastery_criteria": clean_criteria,
            "linked_card_ids": links,
            "revision": 1,
            "created_at_ms": ts,
            "updated_at_ms": ts,
        }
        encoded = json.dumps(skill, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.conn.execute(
            "INSERT INTO intake_skills "
            "(skill_id, namespace, owner, request_key, request_hash, revision, content_json, "
            "created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (skill_id, ns, principal, key, req_hash, 1, encoded, ts, ts),
        )
        self.conn.execute(
            "INSERT INTO intake_skill_revisions (skill_id, revision, content_json, recorded_at_ms) VALUES (?, ?, ?, ?)",
            (skill_id, 1, encoded, ts),
        )
        return {**skill, "idempotent": False}

    def record_assessment(
        self,
        namespace: str,
        skill_id: str,
        command_key: str,
        *,
        passed: bool,
        basis: str = "self_reported_unaided_recall",
        notes: str,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Record a dated assessment against a skill, keeping evidence basis explicit."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        skill = self._load(ns, skill_id)
        check_access(skill, principal, scopes, write=True)
        if type(passed) is not bool:
            raise NoesisError("invalid_input", "passed must be a boolean")
        key = require_text(command_key, "command_key", limit=256)
        clean_basis = require_text(basis, "basis", limit=64)
        clean_notes = require_text(notes, "notes", limit=2000)
        req_hash = digest([passed, clean_basis, clean_notes])
        replay = self.conn.execute(
            "SELECT assessment_id, request_hash, recorded_at_ms FROM intake_skill_assessments "
            "WHERE skill_id=? AND command_key=?",
            (skill_id, key),
        ).fetchone()
        if replay is not None:
            if str(replay[1]) != req_hash:
                raise NoesisError("idempotency_conflict", "command_key identifies another assessment")
            return {
                "assessment_id": str(replay[0]),
                "skill_id": skill_id,
                "passed": passed,
                "basis": clean_basis,
                "notes": clean_notes,
                "recorded_at_ms": int(replay[2]),
                "idempotent": True,
            }
        ts = self._clock()
        assessment_id = "skill-assessment:" + digest([skill_id, key])[:24]
        self.conn.execute(
            "INSERT INTO intake_skill_assessments "
            "(assessment_id, skill_id, namespace, owner, command_key, request_hash, passed, basis, notes, "
            "recorded_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (assessment_id, skill_id, ns, principal, key, req_hash, 1 if passed else 0, clean_basis, clean_notes, ts),
        )
        return {
            "assessment_id": assessment_id,
            "skill_id": skill_id,
            "passed": passed,
            "basis": clean_basis,
            "notes": clean_notes,
            "recorded_at_ms": ts,
            "idempotent": False,
        }

    def evidence(
        self,
        namespace: str,
        skill_id: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Return skill assessment evidence grouped by ``basis``."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        skill = self._load(ns, skill_id)
        check_access(skill, principal, scopes, write=False)
        rows = self.conn.execute(
            "SELECT assessment_id, passed, basis, notes, recorded_at_ms FROM intake_skill_assessments "
            "WHERE skill_id=? ORDER BY recorded_at_ms, assessment_id",
            (skill_id,),
        ).fetchall()
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            entry = {
                "assessment_id": str(row[0]),
                "passed": bool(row[1]),
                "basis": str(row[2]),
                "notes": str(row[3]),
                "recorded_at_ms": int(row[4]),
            }
            grouped.setdefault(entry["basis"], []).append(entry)
        return {"skill_id": skill_id, "namespace": ns, "evidence_by_basis": grouped, "total": len(rows)}

    def inspect(
        self,
        namespace: str,
        skill_id: str,
        *,
        revision: int | None = None,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Inspect a skill at latest or specified revision."""
        ns = require_namespace(namespace)
        principal = require_principal(principal_id)
        skill = self._load(ns, skill_id, revision)
        check_access(skill, principal, scopes, write=False)
        return skill


class InternalizationStage:
    """Packaged facade for Mode 8 (Internalization): practice, drafts, skills, and export."""

    mode: str = STAGE_MODE
    mode_number: int = MODE_NUMBER

    def __init__(self, conn: sqlite3.Connection, *, now: Clock | None = None) -> None:
        self.conn = conn
        init_internalization_schema(conn)
        self.practice = PracticeStore(conn, initialize=False, now=now)
        self.drafts = PracticeDraftBuilder()
        self.skills = SkillStore(conn, initialize=False, now=now)

    def exit_gate_artifact(
        self,
        namespace: str,
        pack_id: str,
        *,
        principal_id: str,
        scopes: set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Produce an exit-gate artifact payload compatible with ``IntakeLedger``."""
        bundle = self.practice.export_pack(namespace, pack_id, principal_id=principal_id, scopes=scopes)
        return {
            "mode": STAGE_MODE,
            "pack_id": pack_id,
            "fsrs_cards": bundle["fsrs_cards"],
            "export_sha256": bundle["sha256"],
        }

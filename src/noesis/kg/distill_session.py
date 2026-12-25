"""ADR-0019 Modulo Session Distillation Pipeline (MODULO-205 / SAB-LIFE-02).

Implements ``distill_session_artifacts(session_bundle)`` extracting:
- atomic takeaways
- decision records
- FSRS-5 spaced-repetition review cards
- ADR-009 bitemporal Knowledge Graph edges (``valid_time``, ``tx_time``)

Enforces two non-negotiable invariants fail-closed:
1. **Verbatim Custody & Monotonic TLP Preservation:** Source custody tiers
   (``engagement_airgap``, ``pdk_nda_airgap``, ``personal_vault``, ``internal_eng``) are preserved
   verbatim on every distilled artifact. Any attempted custody-tier change or monotonic TLP
   downgrade fails closed with ``CustodyDowngradeError`` (``tlp_downgrade_refused``). Attempting
   external/cloud LLM egress on ``personal_vault`` / ``engagement_airgap`` / ``pdk_nda_airgap``
   fails closed with ``CustodyEgressDeniedError`` (``CUSTODY_EGRESS_DENIED``).
2. **Exact ``INV-01`` Cryptographic Grounding:** Every extracted claim, takeaway, decision record,
   FSRS review card, and bitemporal KG edge MUST be grounded to an exact SHA-256 commit, trace,
   or document character span (verified via ``check_span`` whenever source document text is present).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from ..errors import NoesisError
from ..kb.text import normalise, sha256
from ..times import now, parse
from ..verifier.spans import check_span
from ..verifier.steganos import TLP_ORDER
from .registry import VALID_STANCES, load_predicates

DISTILL_SESSION_SCHEMA = "noesis.modulo.session-distillation-v1"
FSRS_ALGORITHM = "fsrs-5"

DistillCustodyTier = Literal["engagement_airgap", "pdk_nda_airgap", "personal_vault", "internal_eng"]


@dataclass(frozen=True)
class CustodyTierPolicy:
    tier: DistillCustodyTier
    default_tlp: str
    custody_class: str
    llm_egress: str
    allow_cloud_llm: bool


CUSTODY_TIER_POLICIES: Mapping[str, CustodyTierPolicy] = {
    "engagement_airgap": CustodyTierPolicy(
        tier="engagement_airgap",
        default_tlp="TLP:RED",
        custody_class="engagement_airgap",
        llm_egress="blocked",
        allow_cloud_llm=False,
    ),
    "pdk_nda_airgap": CustodyTierPolicy(
        tier="pdk_nda_airgap",
        default_tlp="TLP:RED",
        custody_class="engagement_airgap",
        llm_egress="blocked",
        allow_cloud_llm=False,
    ),
    "personal_vault": CustodyTierPolicy(
        tier="personal_vault",
        default_tlp="TLP:RED",
        custody_class="owner_private",
        llm_egress="local_weights_only",
        allow_cloud_llm=False,
    ),
    "internal_eng": CustodyTierPolicy(
        tier="internal_eng",
        default_tlp="TLP:AMBER",
        custody_class="topical_corpus",
        llm_egress="zero_retention_api_or_local",
        allow_cloud_llm=True,
    ),
}

DISTILL_CUSTODY_TIERS: tuple[str, ...] = tuple(CUSTODY_TIER_POLICIES.keys())

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_GIT_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_SPAN_ID_RE = re.compile(r"^[0-9a-f]{16}$")

_CLOUD_PROFILE_HINTS: tuple[str, ...] = (
    "cloud",
    "external",
    "remote",
    "openai",
    "anthropic",
    "gemini",
    "claude",
    "gpt",
    "saas",
)


class CustodyDowngradeError(NoesisError):
    """Fail-closed exception raised on any custody tier mutation or monotonic TLP downgrade."""

    def __init__(self, detail: str, *, code: str = "tlp_downgrade_refused") -> None:
        super().__init__(code, detail)


class CustodyEgressDeniedError(NoesisError):
    """Fail-closed exception raised when restricted custody tiers attempt external/cloud LLM egress."""

    def __init__(self, detail: str) -> None:
        super().__init__("CUSTODY_EGRESS_DENIED", detail)


class UngroundedClaimError(NoesisError):
    """Fail-closed exception raised when an artifact lacks exact SHA-256 commit, trace, or document span grounding."""

    def __init__(self, detail: str) -> None:
        super().__init__("ungrounded_claim", detail)


def _canonical_sha256(obj: Mapping[str, Any]) -> str:
    encoded = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _normalize_tier(raw: Any) -> CustodyTierPolicy:
    if not isinstance(raw, str) or raw.strip() not in CUSTODY_TIER_POLICIES:
        raise NoesisError(
            "invalid_custody_tier",
            f"custody_tier {raw!r} must be one of {', '.join(DISTILL_CUSTODY_TIERS)}",
        )
    return CUSTODY_TIER_POLICIES[raw.strip()]


def _normalize_tlp(raw: Any) -> str:
    if not isinstance(raw, str):
        raise NoesisError("invalid_tlp", f"TLP level must be a string, got {type(raw).__name__}")
    upper = raw.strip().upper()
    if upper not in TLP_ORDER:
        raise NoesisError("invalid_tlp", f"unknown TLP level {raw!r}; expected one of {sorted(TLP_ORDER)}")
    return upper


def _is_cloud_model_profile(model_profile: str | None) -> bool:
    if not model_profile:
        return False
    low = model_profile.strip().lower()
    if any(local_kw in low for local_kw in ("local", "offline", "ollama", "llama.cpp", "deterministic")):
        return False
    return any(hint in low for hint in _CLOUD_PROFILE_HINTS)


def _strip_sha256_prefix(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :]
    return cleaned if _SHA256_RE.fullmatch(cleaned) else None


def _build_document_index(raw_docs: Any) -> dict[str, tuple[str, str]]:
    """Return ``{key: (doc_sha256, normalised_body)}`` indexed by both doc_id and doc_sha256."""
    index: dict[str, tuple[str, str]] = {}
    if isinstance(raw_docs, Mapping):
        for key, val in raw_docs.items():
            if isinstance(val, str):
                body = normalise(val)
                digest = sha256(body)
                index[str(key)] = (digest, body)
                index[digest] = (digest, body)
            elif isinstance(val, Mapping) and isinstance(val.get("body"), str):
                body = normalise(val["body"])
                digest = sha256(body)
                declared = _strip_sha256_prefix(val.get("doc_sha256"))
                if declared is not None and declared != digest:
                    raise NoesisError("document_digest_mismatch", f"document {key!r} body does not match doc_sha256")
                index[str(key)] = (digest, body)
                index[digest] = (digest, body)
    elif isinstance(raw_docs, Sequence) and not isinstance(raw_docs, (str, bytes)):
        for entry in raw_docs:
            if not isinstance(entry, Mapping) or not isinstance(entry.get("body"), str):
                continue
            body = normalise(entry["body"])
            digest = sha256(body)
            declared = _strip_sha256_prefix(entry.get("doc_sha256"))
            if declared is not None and declared != digest:
                raise NoesisError("document_digest_mismatch", "document body does not match declared doc_sha256")
            doc_id = str(entry.get("doc_id") or digest)
            index[doc_id] = (digest, body)
            index[digest] = (digest, body)
    return index


def _verify_grounding(
    raw_grounding: Any,
    doc_index: Mapping[str, tuple[str, str]],
    *,
    context_label: str,
) -> dict[str, Any]:
    """Verify exact ``INV-01`` SHA-256 commit, trace, or document character span grounding fail-closed."""
    if not isinstance(raw_grounding, Mapping):
        raise UngroundedClaimError(f"{context_label} is missing required INV-01 grounding object")

    kind_raw = str(raw_grounding.get("kind") or "").strip().lower()
    if not kind_raw:
        if "doc_sha256" in raw_grounding or "start_char" in raw_grounding:
            kind_raw = "document_span"
        elif "commit_sha256" in raw_grounding or "commit_sha" in raw_grounding:
            kind_raw = "git_commit"
        elif "trace_id" in raw_grounding or "trace_sha256" in raw_grounding:
            kind_raw = "trace_span"

    if kind_raw == "document_span":
        doc_sha = _strip_sha256_prefix(raw_grounding.get("doc_sha256") or raw_grounding.get("artifact_sha256"))
        doc_id = str(raw_grounding.get("doc_id") or "")
        start_char = raw_grounding.get("start_char")
        end_char = raw_grounding.get("end_char")
        quote_sha = _strip_sha256_prefix(raw_grounding.get("quote_sha256"))
        quote_raw = raw_grounding.get("quote")

        if doc_sha is None and doc_id in doc_index:
            doc_sha = doc_index[doc_id][0]
        if doc_sha is None:
            raise UngroundedClaimError(f"{context_label}: document_span requires a valid 64-hex doc_sha256")
        if (
            not isinstance(start_char, int)
            or isinstance(start_char, bool)
            or not isinstance(end_char, int)
            or isinstance(end_char, bool)
            or not (0 <= start_char < end_char)
        ):
            raise UngroundedClaimError(f"{context_label}: document_span requires valid 0 <= start_char < end_char")

        # Verify against document body if available (strict INV-01 check_span)
        doc_entry = doc_index.get(doc_sha) or (doc_index.get(doc_id) if doc_id else None)
        if doc_entry is not None:
            indexed_sha, body = doc_entry
            if indexed_sha != doc_sha:
                raise NoesisError("document_digest_mismatch", f"{context_label}: doc_sha256 mismatch")
            computed_quote = body[start_char:end_char] if end_char <= len(body) else None
            effective_quote_sha = quote_sha or (sha256(computed_quote) if computed_quote is not None else None)
            if effective_quote_sha is None:
                raise UngroundedClaimError(f"{context_label}: document_span out of range for document body")
            verified_quote = check_span(body, doc_sha, start_char, end_char, effective_quote_sha)
            if isinstance(quote_raw, str) and quote_raw != verified_quote:
                raise NoesisError("quote_digest_mismatch", f"{context_label}: quote text does not match span slice")
            return {
                "kind": "document_span",
                "doc_id": doc_id or doc_sha[:12],
                "doc_sha256": doc_sha,
                "artifact_sha256": doc_sha,
                "start_char": start_char,
                "end_char": end_char,
                "quote": verified_quote,
                "quote_sha256": effective_quote_sha,
                "inv01_verified": True,
            }

        # Detached span without full body: still requires explicit quote_sha256 and matching quote if given
        if quote_sha is None:
            raise UngroundedClaimError(f"{context_label}: document_span requires quote_sha256")
        if isinstance(quote_raw, str):
            if sha256(quote_raw) != quote_sha:
                raise NoesisError("quote_digest_mismatch", f"{context_label}: quote does not match quote_sha256")
            if len(quote_raw) != (end_char - start_char):
                raise UngroundedClaimError(f"{context_label}: quote length does not match [start_char, end_char)")
        return {
            "kind": "document_span",
            "doc_id": doc_id or doc_sha[:12],
            "doc_sha256": doc_sha,
            "artifact_sha256": doc_sha,
            "start_char": start_char,
            "end_char": end_char,
            "quote": quote_raw if isinstance(quote_raw, str) else None,
            "quote_sha256": quote_sha,
            "inv01_verified": True,
        }

    if kind_raw == "git_commit":
        commit_sha256 = _strip_sha256_prefix(raw_grounding.get("commit_sha256") or raw_grounding.get("artifact_sha256"))
        commit_sha = raw_grounding.get("commit_sha")
        if commit_sha256 is None and isinstance(commit_sha, str):
            commit_sha256 = _strip_sha256_prefix(commit_sha)
        if commit_sha256 is None:
            raise UngroundedClaimError(f"{context_label}: git_commit grounding requires a valid 64-hex commit_sha256")
        if commit_sha is not None:
            cs_clean = str(commit_sha).strip().lower().removeprefix("sha256:")
            if not (_SHA256_RE.fullmatch(cs_clean) or _GIT_SHA1_RE.fullmatch(cs_clean)):
                raise UngroundedClaimError(f"{context_label}: invalid git commit_sha format")
        return {
            "kind": "git_commit",
            "commit_sha256": commit_sha256,
            "artifact_sha256": commit_sha256,
            "commit_sha": str(commit_sha).strip().lower() if commit_sha is not None else commit_sha256,
            "repo": str(raw_grounding["repo"]) if raw_grounding.get("repo") else None,
            "file_path": str(raw_grounding["file_path"]) if raw_grounding.get("file_path") else None,
            "inv01_verified": True,
        }

    if kind_raw == "trace_span":
        trace_id = str(raw_grounding.get("trace_id") or "").strip().lower()
        span_id = str(raw_grounding.get("span_id") or "").strip().lower() or None
        trace_sha = _strip_sha256_prefix(raw_grounding.get("trace_sha256") or raw_grounding.get("artifact_sha256"))
        if not _TRACE_ID_RE.fullmatch(trace_id) or trace_id == "0" * 32:
            raise UngroundedClaimError(f"{context_label}: trace_span requires a valid 32-hex W3C trace_id")
        if span_id is not None and (not _SPAN_ID_RE.fullmatch(span_id) or span_id == "0" * 16):
            raise UngroundedClaimError(f"{context_label}: trace_span span_id must be 16 lowercase hex chars")
        if trace_sha is None:
            raise UngroundedClaimError(f"{context_label}: trace_span requires a valid 64-hex trace_sha256")
        return {
            "kind": "trace_span",
            "trace_id": trace_id,
            "span_id": span_id,
            "trace_sha256": trace_sha,
            "artifact_sha256": trace_sha,
            "inv01_verified": True,
        }

    raise UngroundedClaimError(
        f"{context_label}: unsupported grounding kind {kind_raw!r}; expected document_span, git_commit, or trace_span"
    )


def _check_item_custody(
    item: Mapping[str, Any],
    *,
    bundle_tier: str,
    bundle_tlp: str,
    context_label: str,
) -> str:
    """Enforce that no child artifact silently downgrades custody_tier or TLP into the parent bundle."""
    item_tier_raw = item.get("custody_tier")
    if item_tier_raw is not None:
        item_policy = _normalize_tier(item_tier_raw)
        if item_policy.tier != bundle_tier:
            raise CustodyDowngradeError(
                f"{context_label}: child custody_tier {item_policy.tier!r} does not match session custody_tier {bundle_tier!r}",
                code="custody_downgrade_refused",
            )
    item_tlp_raw = item.get("tlp_level") or item.get("source_tlp")
    effective_tlp = bundle_tlp
    if item_tlp_raw is not None:
        item_tlp = _normalize_tlp(item_tlp_raw)
        if TLP_ORDER[item_tlp] > TLP_ORDER[bundle_tlp]:
            raise CustodyDowngradeError(
                f"{context_label}: child source TLP {item_tlp} exceeds session TLP {bundle_tlp} (monotonic TLP downgrade refused)"
            )
        effective_tlp = bundle_tlp
    return effective_tlp


def _parse_bitemporal_times(
    item: Mapping[str, Any],
    *,
    default_valid_time: str,
    default_tx_time: str,
) -> tuple[str, str | None, str]:
    raw_tx = item.get("tx_time") or item.get("recorded_at")
    raw_valid = item.get("valid_time") or item.get("valid_from")
    raw_valid_to = item.get("valid_to")
    tx_time = parse(str(raw_tx)) if raw_tx else default_tx_time
    valid_time = parse(str(raw_valid)) if raw_valid else default_valid_time
    valid_to = parse(str(raw_valid_to)) if raw_valid_to else None
    if valid_to is not None and valid_time > valid_to:
        raise NoesisError("invalid_time", "valid_time cannot be later than valid_to")
    return valid_time, valid_to, tx_time


def _initial_fsrs_state(due_at: str) -> dict[str, Any]:
    return {
        "algorithm": FSRS_ALGORITHM,
        "state": "new",
        "stability": 0.0,
        "difficulty": 5.0,
        "reps": 0,
        "lapses": 0,
        "due_at": due_at,
    }


def _slug_entity_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", raw.strip().lower()).strip("_")
    return cleaned or "unknown"


def distill_session_artifacts(
    session_bundle: Mapping[str, Any],
    *,
    target_custody_tier: str | None = None,
    target_tlp: str | None = None,
    model_profile: str | None = None,
    allow_cloud_llm: bool = False,
    predicates_path: Path | None = None,
) -> dict[str, Any]:
    """Distill atomic takeaways, decision records, FSRS cards, and ADR-009 bitemporal KG edges.

    Strictly preserves source ``custody_tier`` verbatim, refuses monotonic TLP downgrades and
    disallowed cloud LLM egress fail-closed, and grounds every emitted claim to a verified SHA-256
    commit, trace, or document character span (``INV-01``).
    """
    if not isinstance(session_bundle, Mapping):
        raise NoesisError("invalid_session_bundle", "session_bundle must be a mapping")

    session_id = str(session_bundle.get("session_id") or "").strip()
    if not session_id:
        raise NoesisError("invalid_session_bundle", "session_bundle requires a non-empty session_id")

    tier_policy = _normalize_tier(session_bundle.get("custody_tier"))
    source_tier = tier_policy.tier

    # Fail-closed cloud egress guard (SAB-LIFE-02)
    eff_cloud_flag = bool(allow_cloud_llm or session_bundle.get("allow_cloud_llm", False))
    eff_model_profile = model_profile or (
        str(session_bundle["model_profile"]) if session_bundle.get("model_profile") is not None else None
    )
    if not tier_policy.allow_cloud_llm and (eff_cloud_flag or _is_cloud_model_profile(eff_model_profile)):
        raise CustodyEgressDeniedError(
            f"custody_tier={source_tier!r} forbids external/cloud LLM egress (policy={tier_policy.llm_egress})"
        )

    # Monotonic TLP & verbatim custody tier enforcement
    bundle_source_tlp_raw = session_bundle.get("tlp_level") or session_bundle.get("source_tlp")
    source_tlp = tier_policy.default_tlp
    if bundle_source_tlp_raw is not None:
        declared_tlp = _normalize_tlp(bundle_source_tlp_raw)
        if TLP_ORDER[declared_tlp] < TLP_ORDER[tier_policy.default_tlp]:
            raise CustodyDowngradeError(
                f"custody_tier={source_tier!r} requires at least {tier_policy.default_tlp}, got {declared_tlp}"
            )
        source_tlp = declared_tlp

    requested_target_tier = target_custody_tier or (
        str(session_bundle["target_custody_tier"]).strip()
        if session_bundle.get("target_custody_tier") is not None
        else None
    )
    if requested_target_tier is not None and requested_target_tier != source_tier:
        raise CustodyDowngradeError(
            f"source custody_tier {source_tier!r} must be preserved verbatim; cannot export to {requested_target_tier!r}",
            code="custody_downgrade_refused",
        )

    requested_target_tlp_raw = target_tlp or session_bundle.get("target_tlp") or session_bundle.get("output_tlp")
    effective_tlp = source_tlp
    if requested_target_tlp_raw is not None:
        requested_tlp = _normalize_tlp(requested_target_tlp_raw)
        if TLP_ORDER[requested_tlp] < TLP_ORDER[source_tlp]:
            raise CustodyDowngradeError(
                f"monotonic TLP downgrade refused: cannot downgrade {source_tlp} to {requested_tlp}"
            )
        effective_tlp = requested_tlp

    # Parse session-level bitemporal defaults
    raw_tx_default = (
        session_bundle.get("tx_time") or session_bundle.get("recorded_at") or session_bundle.get("completed_at")
    )
    default_tx_time = parse(str(raw_tx_default)) if raw_tx_default else now()
    raw_valid_default = session_bundle.get("valid_time") or session_bundle.get("valid_from")
    default_valid_time = parse(str(raw_valid_default)) if raw_valid_default else default_tx_time

    doc_index = _build_document_index(session_bundle.get("documents"))
    predicates = load_predicates(predicates_path)

    takeaways: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []
    fsrs_cards: list[dict[str, Any]] = []
    kg_edges: list[dict[str, Any]] = []

    seen_takeaway_ids: set[str] = set()
    seen_decision_ids: set[str] = set()
    seen_card_ids: set[str] = set()
    seen_edge_ids: set[str] = set()

    def _add_takeaway(
        statement: str,
        *,
        category: str,
        grounding: dict[str, Any],
        valid_time: str,
        tx_time: str,
        tags: Sequence[str] = (),
    ) -> dict[str, Any]:
        stmt = statement.strip()
        if not stmt:
            raise NoesisError("invalid_takeaway", "takeaway statement must be non-empty")
        tid = (
            "tk_"
            + _canonical_sha256({"session_id": session_id, "statement": stmt, "ref": grounding["artifact_sha256"]})[:16]
        )
        record = {
            "takeaway_id": tid,
            "session_id": session_id,
            "statement": stmt,
            "category": category,
            "tags": sorted(set(str(t) for t in tags)),
            "custody_tier": source_tier,
            "custody_class": tier_policy.custody_class,
            "tlp_level": effective_tlp,
            "valid_time": valid_time,
            "tx_time": tx_time,
            "grounding": grounding,
        }
        if tid not in seen_takeaway_ids:
            seen_takeaway_ids.add(tid)
            takeaways.append(record)
        return record

    def _add_decision(
        title: str,
        decision_text: str,
        *,
        rationale: str,
        status: str,
        grounding: dict[str, Any],
        valid_time: str,
        tx_time: str,
    ) -> dict[str, Any]:
        clean_title = title.strip()
        clean_dec = decision_text.strip()
        if not clean_title or not clean_dec:
            raise NoesisError("invalid_decision", "decision record requires non-empty title and decision")
        did = "dec_" + _canonical_sha256({"session_id": session_id, "title": clean_title, "decision": clean_dec})[:16]
        record = {
            "decision_id": did,
            "session_id": session_id,
            "title": clean_title,
            "decision": clean_dec,
            "rationale": rationale.strip(),
            "status": status.strip() or "accepted",
            "custody_tier": source_tier,
            "custody_class": tier_policy.custody_class,
            "tlp_level": effective_tlp,
            "valid_time": valid_time,
            "tx_time": tx_time,
            "grounding": grounding,
        }
        if did not in seen_decision_ids:
            seen_decision_ids.add(did)
            decisions.append(record)
        return record

    def _add_card(
        front: str,
        back: str,
        *,
        grounding: dict[str, Any],
        valid_time: str,
        tx_time: str,
        tags: Sequence[str] = (),
    ) -> dict[str, Any]:
        clean_front = front.strip()
        clean_back = back.strip()
        if not clean_front or not clean_back:
            raise NoesisError("invalid_fsrs_card", "FSRS card requires non-empty front and back")
        cid = "card_" + _canonical_sha256({"session_id": session_id, "front": clean_front, "back": clean_back})[:16]
        record = {
            "card_id": cid,
            "session_id": session_id,
            "front": clean_front,
            "back": clean_back,
            "tags": sorted(set(str(t) for t in tags)),
            "custody_tier": source_tier,
            "custody_class": tier_policy.custody_class,
            "tlp_level": effective_tlp,
            "valid_time": valid_time,
            "tx_time": tx_time,
            "fsrs_state": _initial_fsrs_state(tx_time),
            "grounding": grounding,
        }
        if cid not in seen_card_ids:
            seen_card_ids.add(cid)
            fsrs_cards.append(record)
        return record

    def _add_kg_edge(
        *,
        subject_id: str,
        predicate: str,
        object_entity_id: str | None,
        literal_text: str | None,
        literal_num: float | None,
        unit_ucum: str | None,
        stance: str,
        valid_time: str,
        valid_to: str | None,
        tx_time: str,
        grounding: dict[str, Any],
    ) -> dict[str, Any]:
        if predicate not in predicates:
            raise NoesisError("unknown_predicate", f"predicate {predicate!r} is not in closed ADR-009 predicates.toml")
        if stance not in VALID_STANCES:
            raise NoesisError("invalid_assertion", f"stance {stance!r} must be SUPPORTS or REFUTES")
        if literal_num is not None and not (unit_ucum and unit_ucum.strip()):
            raise NoesisError("missing_unit", "unit_ucum is mandatory when literal_num is non-null (INV-05)")
        if object_entity_id is None and literal_text is None and literal_num is None:
            raise NoesisError("invalid_assertion", "KG edge requires object_entity_id, literal_text, or literal_num")
        eid = (
            "edge_"
            + _canonical_sha256(
                {
                    "session_id": session_id,
                    "subject_id": subject_id,
                    "predicate": predicate,
                    "object_entity_id": object_entity_id,
                    "literal_text": literal_text,
                    "literal_num": literal_num,
                    "valid_time": valid_time,
                    "tx_time": tx_time,
                    "ref": grounding["artifact_sha256"],
                }
            )[:20]
        )
        record = {
            "edge_id": eid,
            "assertion_id": eid,
            "session_id": session_id,
            "subject_id": subject_id,
            "predicate": predicate,
            "object_entity_id": object_entity_id,
            "literal_text": literal_text,
            "literal_num": literal_num,
            "unit_ucum": unit_ucum,
            "stance": stance,
            "derivation_kind": "EXTRACTED",
            "origin_cluster_id": f"session:{session_id}",
            "valid_time": valid_time,
            "valid_from": valid_time,
            "valid_to": valid_to,
            "tx_time": tx_time,
            "recorded_at": tx_time,
            "custody_tier": source_tier,
            "custody_class": tier_policy.custody_class,
            "tlp_level": effective_tlp,
            "grounding": grounding,
        }
        if eid not in seen_edge_ids:
            seen_edge_ids.add(eid)
            kg_edges.append(record)
        return record

    # 1. Explicit takeaways
    for i, raw_tk in enumerate(session_bundle.get("takeaways", ())):
        if not isinstance(raw_tk, Mapping):
            raise NoesisError("invalid_takeaway", f"takeaways[{i}] must be a mapping")
        _check_item_custody(raw_tk, bundle_tier=source_tier, bundle_tlp=effective_tlp, context_label=f"takeaways[{i}]")
        grounding = _verify_grounding(raw_tk.get("grounding"), doc_index, context_label=f"takeaways[{i}]")
        valid_time, _, tx_time = _parse_bitemporal_times(
            raw_tk, default_valid_time=default_valid_time, default_tx_time=default_tx_time
        )
        tk = _add_takeaway(
            str(raw_tk.get("statement") or raw_tk.get("text") or ""),
            category=str(raw_tk.get("category") or "insight"),
            grounding=grounding,
            valid_time=valid_time,
            tx_time=tx_time,
            tags=raw_tk.get("tags", ()),
        )
        if raw_tk.get("generate_card", True):
            _add_card(
                f"What verified takeaway from session {session_id} applies to {tk['category']}?",
                tk["statement"],
                grounding=grounding,
                valid_time=valid_time,
                tx_time=tx_time,
                tags=[*tk["tags"], "takeaway"],
            )

    # 2. Explicit decisions
    for i, raw_dec in enumerate(session_bundle.get("decisions", ())):
        if not isinstance(raw_dec, Mapping):
            raise NoesisError("invalid_decision", f"decisions[{i}] must be a mapping")
        _check_item_custody(raw_dec, bundle_tier=source_tier, bundle_tlp=effective_tlp, context_label=f"decisions[{i}]")
        grounding = _verify_grounding(raw_dec.get("grounding"), doc_index, context_label=f"decisions[{i}]")
        valid_time, valid_to, tx_time = _parse_bitemporal_times(
            raw_dec, default_valid_time=default_valid_time, default_tx_time=default_tx_time
        )
        dec = _add_decision(
            str(raw_dec.get("title") or ""),
            str(raw_dec.get("decision") or ""),
            rationale=str(raw_dec.get("rationale") or ""),
            status=str(raw_dec.get("status") or "accepted"),
            grounding=grounding,
            valid_time=valid_time,
            tx_time=tx_time,
        )
        _add_card(
            f"Decision ({dec['title']}): what was decided and why?",
            f"{dec['decision']} Rationale: {dec['rationale']}".strip(),
            grounding=grounding,
            valid_time=valid_time,
            tx_time=tx_time,
            tags=["decision"],
        )
        _add_kg_edge(
            subject_id=f"ent_session_{_slug_entity_id(session_id)}",
            predicate="implements_standard",
            object_entity_id=None,
            literal_text=f"{dec['title']}: {dec['decision']}"[:500],
            literal_num=None,
            unit_ucum=None,
            stance="SUPPORTS",
            valid_time=valid_time,
            valid_to=valid_to,
            tx_time=tx_time,
            grounding=grounding,
        )

    # 3. Explicit FSRS review cards
    for i, raw_card in enumerate(session_bundle.get("review_cards", ())):
        if not isinstance(raw_card, Mapping):
            raise NoesisError("invalid_fsrs_card", f"review_cards[{i}] must be a mapping")
        _check_item_custody(
            raw_card, bundle_tier=source_tier, bundle_tlp=effective_tlp, context_label=f"review_cards[{i}]"
        )
        grounding = _verify_grounding(raw_card.get("grounding"), doc_index, context_label=f"review_cards[{i}]")
        valid_time, _, tx_time = _parse_bitemporal_times(
            raw_card, default_valid_time=default_valid_time, default_tx_time=default_tx_time
        )
        _add_card(
            str(raw_card.get("front") or ""),
            str(raw_card.get("back") or ""),
            grounding=grounding,
            valid_time=valid_time,
            tx_time=tx_time,
            tags=raw_card.get("tags", ()),
        )

    # 4. Explicit ADR-009 bitemporal KG edges
    for i, raw_edge in enumerate(session_bundle.get("kg_edges", ())):
        if not isinstance(raw_edge, Mapping):
            raise NoesisError("invalid_kg_edge", f"kg_edges[{i}] must be a mapping")
        _check_item_custody(raw_edge, bundle_tier=source_tier, bundle_tlp=effective_tlp, context_label=f"kg_edges[{i}]")
        grounding = _verify_grounding(raw_edge.get("grounding"), doc_index, context_label=f"kg_edges[{i}]")
        valid_time, valid_to, tx_time = _parse_bitemporal_times(
            raw_edge, default_valid_time=default_valid_time, default_tx_time=default_tx_time
        )
        lit_num_raw = raw_edge.get("literal_num")
        lit_num = (
            float(lit_num_raw) if isinstance(lit_num_raw, (int, float)) and not isinstance(lit_num_raw, bool) else None
        )
        _add_kg_edge(
            subject_id=str(raw_edge.get("subject_id") or "").strip() or f"ent_session_{_slug_entity_id(session_id)}",
            predicate=str(raw_edge.get("predicate") or "related_to").strip(),
            object_entity_id=str(raw_edge["object_entity_id"]).strip()
            if raw_edge.get("object_entity_id") is not None
            else None,
            literal_text=str(raw_edge["literal_text"]) if raw_edge.get("literal_text") is not None else None,
            literal_num=lit_num,
            unit_ucum=str(raw_edge["unit_ucum"]) if raw_edge.get("unit_ucum") is not None else None,
            stance=str(raw_edge.get("stance") or "SUPPORTS").strip().upper(),
            valid_time=valid_time,
            valid_to=valid_to,
            tx_time=tx_time,
            grounding=grounding,
        )

    # 5. Engineering commits / findings / traces -> auto-distilled takeaways, decisions, cards & KG edges
    for i, raw_commit in enumerate(session_bundle.get("commits", ())):
        if not isinstance(raw_commit, Mapping):
            raise NoesisError("invalid_commit", f"commits[{i}] must be a mapping")
        _check_item_custody(
            raw_commit, bundle_tier=source_tier, bundle_tlp=effective_tlp, context_label=f"commits[{i}]"
        )
        g_input = raw_commit.get("grounding") or {
            "kind": "git_commit",
            "commit_sha256": raw_commit.get("commit_sha256"),
            "commit_sha": raw_commit.get("commit_sha"),
            "repo": raw_commit.get("repo"),
            "file_path": raw_commit.get("file_path"),
        }
        grounding = _verify_grounding(g_input, doc_index, context_label=f"commits[{i}]")
        valid_time, valid_to, tx_time = _parse_bitemporal_times(
            raw_commit, default_valid_time=default_valid_time, default_tx_time=default_tx_time
        )
        summary = str(raw_commit.get("summary") or raw_commit.get("message") or "").strip()
        if not summary:
            raise NoesisError("invalid_commit", f"commits[{i}] requires summary or message")
        _add_takeaway(
            summary,
            category="engineering_commit",
            grounding=grounding,
            valid_time=valid_time,
            tx_time=tx_time,
            tags=["commit"],
        )
        if re.search(r"\b(DECISION|ADR-\d+|decided\s+to)\b", summary, re.IGNORECASE):
            _add_decision(
                str(raw_commit.get("title") or summary[:80]),
                summary,
                rationale=str(raw_commit.get("rationale") or f"Recorded in commit {grounding['commit_sha256'][:12]}."),
                status="accepted",
                grounding=grounding,
                valid_time=valid_time,
                tx_time=tx_time,
            )
        _add_card(
            f"What change was anchored in commit {grounding['commit_sha256'][:12]}?",
            summary,
            grounding=grounding,
            valid_time=valid_time,
            tx_time=tx_time,
            tags=["commit"],
        )
        _add_kg_edge(
            subject_id=str(
                raw_commit.get("subject_id") or f"ent_repo_{_slug_entity_id(str(raw_commit.get('repo') or session_id))}"
            ),
            predicate=str(raw_commit.get("predicate") or "related_to"),
            object_entity_id=str(raw_commit["object_entity_id"]) if raw_commit.get("object_entity_id") else None,
            literal_text=summary[:500] if not raw_commit.get("object_entity_id") else None,
            literal_num=None,
            unit_ucum=None,
            stance="SUPPORTS",
            valid_time=valid_time,
            valid_to=valid_to,
            tx_time=tx_time,
            grounding=grounding,
        )

    for i, raw_finding in enumerate(session_bundle.get("findings", ())):
        if not isinstance(raw_finding, Mapping):
            raise NoesisError("invalid_finding", f"findings[{i}] must be a mapping")
        _check_item_custody(
            raw_finding, bundle_tier=source_tier, bundle_tlp=effective_tlp, context_label=f"findings[{i}]"
        )
        grounding = _verify_grounding(raw_finding.get("grounding"), doc_index, context_label=f"findings[{i}]")
        valid_time, valid_to, tx_time = _parse_bitemporal_times(
            raw_finding, default_valid_time=default_valid_time, default_tx_time=default_tx_time
        )
        claim = str(raw_finding.get("claim") or raw_finding.get("summary") or "").strip()
        if not claim:
            raise NoesisError("invalid_finding", f"findings[{i}] requires claim or summary")
        _add_takeaway(
            claim,
            category=str(raw_finding.get("category") or "finding"),
            grounding=grounding,
            valid_time=valid_time,
            tx_time=tx_time,
            tags=["finding"],
        )
        _add_card(
            f"Finding in {session_id}: {str(raw_finding.get('title') or 'what was verified?')}",
            claim,
            grounding=grounding,
            valid_time=valid_time,
            tx_time=tx_time,
            tags=["finding"],
        )
        _add_kg_edge(
            subject_id=str(raw_finding.get("subject_id") or f"ent_session_{_slug_entity_id(session_id)}"),
            predicate=str(raw_finding.get("predicate") or "known_risk_class"),
            object_entity_id=str(raw_finding["object_entity_id"]) if raw_finding.get("object_entity_id") else None,
            literal_text=claim[:500] if not raw_finding.get("object_entity_id") else None,
            literal_num=None,
            unit_ucum=None,
            stance=str(raw_finding.get("stance") or "SUPPORTS").upper(),
            valid_time=valid_time,
            valid_to=valid_to,
            tx_time=tx_time,
            grounding=grounding,
        )

    payload_without_digest: dict[str, Any] = {
        "schema": DISTILL_SESSION_SCHEMA,
        "session_id": session_id,
        "custody_tier": source_tier,
        "custody_class": tier_policy.custody_class,
        "tlp_level": effective_tlp,
        "llm_egress_policy": tier_policy.llm_egress,
        "valid_time": default_valid_time,
        "tx_time": default_tx_time,
        "grounding_verified": True,
        "takeaway_count": len(takeaways),
        "decision_count": len(decisions),
        "card_count": len(fsrs_cards),
        "edge_count": len(kg_edges),
        "takeaways": takeaways,
        "decisions": decisions,
        "fsrs_cards": fsrs_cards,
        "kg_edges": kg_edges,
    }
    return payload_without_digest | {"bundle_sha256": _canonical_sha256(payload_without_digest)}


__all__ = [
    "CUSTODY_TIER_POLICIES",
    "DISTILL_CUSTODY_TIERS",
    "DISTILL_SESSION_SCHEMA",
    "FSRS_ALGORITHM",
    "CustodyDowngradeError",
    "CustodyEgressDeniedError",
    "CustodyTierPolicy",
    "DistillCustodyTier",
    "UngroundedClaimError",
    "distill_session_artifacts",
]

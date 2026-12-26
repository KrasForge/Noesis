"""Verified ``.laplace`` Postmortem & Crash Signature Knowledge Base Store (ADR-0022 §4 #6 / #3041).

Stores verified Laplace deterministic-replay postmortem metadata and normalized crash signatures
as bitemporal ADR-009 Knowledge Graph assertions strictly isolated by ``custody_tier``
(``d005_software_security`` vs ``engagement_airgap``):

- **LAPLACE-INV-02 Fail-Closed Admission (`ingest_laplace_postmortem`):** ONLY admits verified
  ``laplace.receipt-v1`` receipts with ``outcome == "REPRODUCED"``,
  ``canary_double_run.epochs_diverged == 0``, and identical
  ``run_a_post_state_sha256 == run_b_post_state_sha256`` (plus identical retired-branch/instruction
  counters when present). Any ``NONDETERMINISM_LEAK_FAULT``, divergence, or missing Canary Double-Run
  proof fails closed with ``UnverifiedReplayError`` before touching storage.
- **ANSI / Terminal-Escape Sanitization (`SAB-LAPLACE-04` / `BASANOS-INV-03`):** Recursively strips
  CSI/OSC/DCS/ESC and C0/C1 control bytes from all ``laplace.slice-v1`` frames and metadata while
  preserving exact ``INV-01`` SHA-256 provenance (``target_sha256``, ``schedule_sha256``,
  ``transcript_sha256``, ``laplace_binary_sha256``).
- **Custody-Tier Isolation & Cross-Audit Correlation (`correlate_laplace_crash_signatures`):**
  Computes a canonical normalized ``crash_signature`` (trap signal/assertion + normalized causal
  hop kinds + symbol family) and correlates recurring fault patterns (e.g., pre-``fsync`` superblock
  corruption, DMA ``'X``-leak, ``EINTR`` lock convoy) for ``Basanos`` ``p3`` strictly within the
  allowed custody tier, never crossing ``engagement_airgap`` boundaries and never leaking
  ``engagement_airgap`` records to ``d005_software_security`` or public exports.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import duckdb

from ..errors import NoesisError
from ..times import now, parse
from .registry import (
    SCHEMA_SQL_PATH,
    AssertionInput,
    EntityInput,
    EvidenceSpanInput,
    KbRecord,
    KgStore,
    compute_assertion_id,
    slugify_wiki_title,
)

LAPLACE_RECEIPT_SCHEMA = "laplace.receipt-v1"
LAPLACE_SLICE_SCHEMA = "laplace.slice-v1"
LAPLACE_SCHEDULE_SCHEMA = "laplace.schedule-v1"
LAPLACE_TRANSCRIPT_SCHEMA = "laplace.transcript-v1"
LAPLACE_POSTMORTEM_SCHEMA = "noesis.laplace-postmortem-v1"
LAPLACE_CORRELATION_SCHEMA = "noesis.laplace-crash-correlation-v1"

LaplaceCustodyTier = Literal["d005_software_security", "engagement_airgap"]
VALID_LAPLACE_CUSTODY_TIERS: frozenset[str] = frozenset({"d005_software_security", "engagement_airgap"})
CUSTODY_TIER_TO_CLASS: Mapping[str, str] = {
    "d005_software_security": "topical_corpus",
    "engagement_airgap": "engagement_airgap",
}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_URI_SHA256_RE = re.compile(r"(?:sha256:|artifact://|laplace\.transcript-v1://)([0-9a-fA-F]{64})\b")

# Terminal escape stripping patterns (OSC, DCS/SOS/PM/APC, CSI 7-bit & 8-bit, 2-byte ESC, C0/C1 controls)
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x9d[^\x07\x9c]*(?:\x07|\x9c)")
_ANSI_ST_STRING_RE = re.compile(r"\x1b[PX^_][\s\S]*?(?:\x1b\\|\x07)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_TWO_BYTE_RE = re.compile(r"\x1b[@-Z\\-_]")
_CONTROL_BYTES_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

_HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
_LINE_SUFFIX_RE = re.compile(r":\d+(?::\d+)?$")
_OFFSET_SUFFIX_RE = re.compile(r"\+0x[0-9a-fA-F]+$")
_RUST_HASH_RE = re.compile(r"::h[0-9a-fA-F]{8,}$")
_GCC_CLONE_RE = re.compile(r"\.(?:isra|constprop|part|cold|lto_priv)(?:\.\d+)*$", re.IGNORECASE)
_TEMPLATE_ARGS_RE = re.compile(r"<[^<>]*>")
_VERSION_SUFFIX_RE = re.compile(r"(?:_v\d+|_\d+)$", re.IGNORECASE)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

_LAPLACE_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS laplace_postmortems (
    postmortem_id            VARCHAR PRIMARY KEY,
    custody_tier             VARCHAR NOT NULL CHECK (custody_tier IN ('d005_software_security', 'engagement_airgap')),
    custody_class            VARCHAR NOT NULL,
    audit_id                 VARCHAR,
    engagement_id            VARCHAR,
    target_name              VARCHAR,
    crash_signature          VARCHAR NOT NULL,
    crash_signature_sha256   CHAR(64) NOT NULL,
    trap_signal              VARCHAR NOT NULL,
    causal_hop_kinds_json    VARCHAR NOT NULL,
    symbol_family            VARCHAR NOT NULL,
    feature_tokens_json      VARCHAR NOT NULL,
    receipt_sha256           CHAR(64) NOT NULL,
    target_sha256            CHAR(64) NOT NULL,
    schedule_sha256          CHAR(64) NOT NULL,
    transcript_sha256        CHAR(64) NOT NULL,
    laplace_binary_sha256    CHAR(64) NOT NULL,
    post_state_sha256        CHAR(64) NOT NULL,
    retired_branches         BIGINT,
    minimized_events_count   INTEGER,
    epochs_diverged          INTEGER NOT NULL CHECK (epochs_diverged = 0),
    outcome                  VARCHAR NOT NULL CHECK (outcome = 'REPRODUCED'),
    slice_sha256             CHAR(64) NOT NULL,
    sanitized_slice_json     VARCHAR NOT NULL,
    assertion_ids_json       VARCHAR NOT NULL,
    valid_from               TIMESTAMPTZ NOT NULL,
    valid_to                 TIMESTAMPTZ,
    recorded_at              TIMESTAMPTZ NOT NULL
);
"""


class UnverifiedReplayError(NoesisError):
    """Fail-closed error raised when a ``laplace.receipt-v1`` fails ``LAPLACE-INV-02`` verification."""

    def __init__(self, message: str, *, code: str = "NONDETERMINISM_LEAK_FAULT") -> None:
        super().__init__(code, message)


@dataclass(frozen=True)
class CrashSignatureComponents:
    crash_signature: str
    crash_signature_sha256: str
    trap_signal: str
    causal_hop_kinds: tuple[str, ...]
    symbol_family: str
    feature_tokens: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "crash_signature": self.crash_signature,
            "crash_signature_sha256": self.crash_signature_sha256,
            "trap_signal": self.trap_signal,
            "causal_hop_kinds": list(self.causal_hop_kinds),
            "symbol_family": self.symbol_family,
            "feature_tokens": list(self.feature_tokens),
        }


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _sha256_canonical(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_custody_tier(custody_tier: str) -> LaplaceCustodyTier:
    if not isinstance(custody_tier, str) or custody_tier not in VALID_LAPLACE_CUSTODY_TIERS:
        raise NoesisError(
            "invalid_custody_tier",
            f"custody_tier {custody_tier!r} must be one of {sorted(VALID_LAPLACE_CUSTODY_TIERS)}",
        )
    return custody_tier  # type: ignore[return-value]


def _normalize_sha256(
    value: Any,
    field_name: str,
    *,
    unverified: bool = False,
    error_code: str = "invalid_digest",
) -> str:
    if not isinstance(value, str):
        if unverified:
            raise UnverifiedReplayError(
                f"{field_name} must be a 64-char hex SHA-256 string",
                code=error_code,
            )
        raise NoesisError(error_code, f"{field_name} must be a 64-char hex SHA-256 string")
    raw = value.strip()
    if raw.lower().startswith("sha256:"):
        raw = raw[7:]
    raw = raw.lower()
    if not _SHA256_RE.fullmatch(raw):
        if unverified:
            raise UnverifiedReplayError(
                f"{field_name} must be a 64-char lowercase hex SHA-256 (got {value!r})",
                code=error_code,
            )
        raise NoesisError(error_code, f"{field_name} must be a 64-char lowercase hex SHA-256 (got {value!r})")
    return raw


def _extract_sha256_from_uri(uri: Any) -> str | None:
    if not isinstance(uri, str) or not uri.strip():
        return None
    match = _URI_SHA256_RE.search(uri.strip())
    if match is None:
        return None
    return match.group(1).lower()


def sanitize_ansi_text(text: str) -> tuple[str, int]:
    """Strip ANSI CSI/OSC/DCS/ESC terminal escape sequences and C0/C1 control bytes."""
    orig_bytes = len(text.encode("utf-8"))
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_ST_STRING_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_TWO_BYTE_RE.sub("", cleaned)
    cleaned = _CONTROL_BYTES_RE.sub("", cleaned)
    stripped_bytes = max(0, orig_bytes - len(cleaned.encode("utf-8")))
    return cleaned, stripped_bytes


def _sanitize_recursive(value: Any) -> tuple[Any, int]:
    if isinstance(value, str):
        return sanitize_ansi_text(value)
    if isinstance(value, Mapping):
        total = 0
        out: dict[str, Any] = {}
        for k, v in value.items():
            clean_k, k_stripped = sanitize_ansi_text(str(k))
            clean_v, v_stripped = _sanitize_recursive(v)
            total += k_stripped + v_stripped
            out[clean_k] = clean_v
        return out, total
    if isinstance(value, list):
        total = 0
        out_list: list[Any] = []
        for item in value:
            clean_item, stripped = _sanitize_recursive(item)
            total += stripped
            out_list.append(clean_item)
        return out_list, total
    if isinstance(value, tuple):
        total = 0
        out_items: list[Any] = []
        for item in value:
            clean_item, stripped = _sanitize_recursive(item)
            total += stripped
            out_items.append(clean_item)
        return out_items, total
    return value, 0


def _normalize_identifier_token(text: str) -> str:
    cleaned = _HEX_ADDR_RE.sub("", text)
    cleaned = _LINE_SUFFIX_RE.sub("", cleaned)
    cleaned = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", cleaned)
    cleaned = _NON_ALNUM_RE.sub("_", cleaned.lower()).strip("_")
    return cleaned


def _normalize_symbol_family(raw_symbol: str) -> tuple[str, tuple[str, ...]]:
    text = raw_symbol.strip()
    if not text:
        return "unknown_symbol", ()
    text = _OFFSET_SUFFIX_RE.sub("", text)
    text = _RUST_HASH_RE.sub("", text)
    text = _GCC_CLONE_RE.sub("", text)
    # Iteratively strip template parameter blocks like Foo<Bar<int>>
    prev = None
    while prev != text:
        prev = text
        text = _TEMPLATE_ARGS_RE.sub("", text)
    # Keep all namespace/path tokens for feature matching, and normalize leaf name for family
    parts = [p for p in re.split(r"::|/|\.", text) if p]
    leaf = parts[-1] if parts else text
    leaf_snake = _normalize_identifier_token(leaf)
    leaf_snake = _VERSION_SUFFIX_RE.sub("", leaf_snake).strip("_") or leaf_snake or "unknown_symbol"

    tokens: list[str] = []
    seen: set[str] = set()
    for part in parts:
        part_norm = _VERSION_SUFFIX_RE.sub("", _normalize_identifier_token(part)).strip("_")
        for tok in part_norm.split("_"):
            if tok and len(tok) > 1 and not tok.isdigit() and tok not in seen:
                seen.add(tok)
                tokens.append(tok)
    return leaf_snake, tuple(tokens)


def compute_crash_signature(slice_v1: Mapping[str, Any]) -> CrashSignatureComponents:
    """Compute a canonical, build-invariant normalized crash signature from a sanitized ``laplace.slice-v1``."""
    trap_site = slice_v1.get("trap_site")
    if not isinstance(trap_site, Mapping):
        raise NoesisError("invalid_slice", "laplace.slice-v1 requires a trap_site mapping")

    raw_signal = trap_site.get("signal_or_assertion") or trap_site.get("signal") or trap_site.get("assertion")
    if not isinstance(raw_signal, str) or not raw_signal.strip():
        raise NoesisError("invalid_slice", "laplace.slice-v1 trap_site requires non-empty signal_or_assertion")
    trap_signal = _normalize_identifier_token(raw_signal)
    if not trap_signal:
        raise NoesisError("invalid_slice", "laplace.slice-v1 trap_site.signal_or_assertion normalized to empty")

    raw_symbol = str(trap_site.get("symbol") or trap_site.get("function") or "")
    symbol_family, symbol_tokens = _normalize_symbol_family(raw_symbol)

    raw_chain = slice_v1.get("causal_chain")
    if raw_chain is None:
        raw_chain = slice_v1.get("frames") or []
    if not isinstance(raw_chain, Sequence) or isinstance(raw_chain, (str, bytes)):
        raise NoesisError("invalid_slice", "laplace.slice-v1 causal_chain must be a sequence")

    hop_kinds: list[str] = []
    extra_tokens: set[str] = set(symbol_tokens)
    for tok in trap_signal.split("_"):
        if tok and len(tok) > 1 and not tok.isdigit():
            extra_tokens.add(tok)

    raw_file = trap_site.get("file") or trap_site.get("file:line") or trap_site.get("file_line")
    if isinstance(raw_file, str) and raw_file.strip():
        file_stem = _LINE_SUFFIX_RE.sub("", raw_file.strip()).rsplit("/", 1)[-1].rsplit(".", 1)[0]
        for tok in _normalize_identifier_token(file_stem).split("_"):
            if tok and len(tok) > 1 and not tok.isdigit():
                extra_tokens.add(tok)

    for entry in raw_chain:
        if isinstance(entry, Mapping):
            raw_kind = (
                entry.get("kind") or entry.get("hop_kind") or entry.get("event_kind") or entry.get("fault_kind") or ""
            )
            norm_kind = _normalize_identifier_token(str(raw_kind))
            if norm_kind:
                hop_kinds.append(norm_kind)
                for tok in norm_kind.split("_"):
                    if tok and len(tok) > 1 and not tok.isdigit():
                        extra_tokens.add(tok)
            for secondary_key in ("syscall", "action", "fault_kind", "errno", "signal"):
                sec_val = entry.get(secondary_key)
                if isinstance(sec_val, str) and sec_val.strip():
                    for tok in _normalize_identifier_token(sec_val).split("_"):
                        if tok and len(tok) > 1 and not tok.isdigit():
                            extra_tokens.add(tok)
            hop_sym = entry.get("symbol")
            if isinstance(hop_sym, str) and hop_sym.strip():
                _, hop_sym_toks = _normalize_symbol_family(hop_sym)
                extra_tokens.update(hop_sym_toks)
        elif isinstance(entry, str) and entry.strip():
            norm_kind = _normalize_identifier_token(entry)
            if norm_kind:
                hop_kinds.append(norm_kind)
                for tok in norm_kind.split("_"):
                    if tok and len(tok) > 1 and not tok.isdigit():
                        extra_tokens.add(tok)

    # Collapse consecutive duplicate hop kinds so retry loops normalize identically across iteration counts
    dedup_hops: list[str] = []
    for hk in hop_kinds:
        if not dedup_hops or dedup_hops[-1] != hk:
            dedup_hops.append(hk)

    causal_hops_tuple = tuple(dedup_hops)
    crash_sig = f"{trap_signal}|{','.join(causal_hops_tuple)}|{symbol_family}"
    return CrashSignatureComponents(
        crash_signature=crash_sig,
        crash_signature_sha256=_sha256_text(crash_sig),
        trap_signal=trap_signal,
        causal_hop_kinds=causal_hops_tuple,
        symbol_family=symbol_family,
        feature_tokens=tuple(sorted(extra_tokens)),
    )


def _parse_query_signature(slice_v1_or_signature: Mapping[str, Any] | str) -> CrashSignatureComponents:
    if isinstance(slice_v1_or_signature, str):
        clean_text, _ = sanitize_ansi_text(slice_v1_or_signature.strip())
        if not clean_text:
            raise NoesisError("invalid_query", "slice_v1_or_signature string cannot be empty")
        if "|" in clean_text:
            parts = clean_text.split("|")
            trap_signal = _normalize_identifier_token(parts[0]) or "unknown_signal"
            hop_parts = parts[1].split(",") if len(parts) > 1 and parts[1].strip() else []
            hop_kinds = tuple(_normalize_identifier_token(h) for h in hop_parts if _normalize_identifier_token(h))
            sym_raw = parts[2] if len(parts) > 2 else ""
            symbol_family, sym_tokens = _normalize_symbol_family(sym_raw)
            tokens: set[str] = set(sym_tokens)
            for src in (trap_signal, *hop_kinds):
                for tok in src.split("_"):
                    if tok and len(tok) > 1 and not tok.isdigit():
                        tokens.add(tok)
            canonical = f"{trap_signal}|{','.join(hop_kinds)}|{symbol_family}"
            return CrashSignatureComponents(
                crash_signature=canonical,
                crash_signature_sha256=_sha256_text(canonical),
                trap_signal=trap_signal,
                causal_hop_kinds=hop_kinds,
                symbol_family=symbol_family,
                feature_tokens=tuple(sorted(tokens)),
            )
        norm = _normalize_identifier_token(clean_text)
        tokens_list = tuple(sorted({tok for tok in norm.split("_") if tok and len(tok) > 1 and not tok.isdigit()}))
        return CrashSignatureComponents(
            crash_signature=norm,
            crash_signature_sha256=_sha256_text(norm),
            trap_signal=norm,
            causal_hop_kinds=(),
            symbol_family="",
            feature_tokens=tokens_list,
        )

    if not isinstance(slice_v1_or_signature, Mapping):
        raise NoesisError("invalid_query", "slice_v1_or_signature must be a laplace.slice-v1 mapping or string")

    sanitized_query, _ = _sanitize_recursive(slice_v1_or_signature)
    if "trap_site" in sanitized_query:
        return compute_crash_signature(sanitized_query)
    if isinstance(sanitized_query.get("crash_signature"), str):
        return _parse_query_signature(sanitized_query["crash_signature"])

    trap_raw = str(sanitized_query.get("trap_signal") or "")
    hops_raw = sanitized_query.get("causal_hop_kinds") or ()
    sym_raw = str(sanitized_query.get("symbol_family") or "")
    if not trap_raw and not hops_raw and not sym_raw:
        raise NoesisError(
            "invalid_query",
            "slice_v1_or_signature mapping must contain trap_site, crash_signature, or signature components",
        )
    hops_str = ",".join(str(h) for h in hops_raw) if isinstance(hops_raw, Sequence) else str(hops_raw)
    return _parse_query_signature(f"{trap_raw}|{hops_str}|{sym_raw}")


def _validate_verified_receipt(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Enforce ``LAPLACE-INV-02`` fail-closed Canary Double-Run admission gate."""
    if not isinstance(receipt, Mapping):
        raise UnverifiedReplayError("receipt must be a mapping", code="unverified_replay")

    if receipt.get("schema") != LAPLACE_RECEIPT_SCHEMA:
        raise UnverifiedReplayError(
            f"receipt schema must be {LAPLACE_RECEIPT_SCHEMA!r} (got {receipt.get('schema')!r})",
            code="unverified_replay",
        )

    raw_outcome = receipt.get("outcome")
    if not isinstance(raw_outcome, str) or not raw_outcome.strip():
        raise UnverifiedReplayError("receipt outcome is missing", code="unverified_replay")
    outcome = raw_outcome.strip().upper()
    if outcome == "NONDETERMINISM_LEAK_FAULT":
        raise UnverifiedReplayError(
            "LAPLACE-INV-02 rejected receipt with outcome=NONDETERMINISM_LEAK_FAULT",
            code="NONDETERMINISM_LEAK_FAULT",
        )
    if outcome != "REPRODUCED":
        raise UnverifiedReplayError(
            f"LAPLACE-INV-02 requires outcome='REPRODUCED' (got {raw_outcome!r})",
            code="unverified_replay",
        )

    canary = receipt.get("canary_double_run")
    if not isinstance(canary, Mapping):
        raise UnverifiedReplayError(
            "LAPLACE-INV-02 requires canary_double_run attestation",
            code="NONDETERMINISM_LEAK_FAULT",
        )

    epochs_diverged = canary.get("epochs_diverged")
    if not isinstance(epochs_diverged, int) or isinstance(epochs_diverged, bool):
        raise UnverifiedReplayError(
            "canary_double_run.epochs_diverged must be an integer",
            code="NONDETERMINISM_LEAK_FAULT",
        )
    if epochs_diverged != 0:
        raise UnverifiedReplayError(
            f"LAPLACE-INV-02 rejected canary_double_run with epochs_diverged={epochs_diverged} (NONDETERMINISM_LEAK_FAULT)",
            code="NONDETERMINISM_LEAK_FAULT",
        )

    run_a_state = _normalize_sha256(
        canary.get("run_a_post_state_sha256"),
        "canary_double_run.run_a_post_state_sha256",
        unverified=True,
        error_code="NONDETERMINISM_LEAK_FAULT",
    )
    run_b_state = _normalize_sha256(
        canary.get("run_b_post_state_sha256"),
        "canary_double_run.run_b_post_state_sha256",
        unverified=True,
        error_code="NONDETERMINISM_LEAK_FAULT",
    )
    if run_a_state != run_b_state:
        raise UnverifiedReplayError(
            "LAPLACE-INV-02 rejected canary_double_run post-state SHA-256 mismatch "
            f"(run_a={run_a_state[:12]} != run_b={run_b_state[:12]}; NONDETERMINISM_LEAK_FAULT)",
            code="NONDETERMINISM_LEAK_FAULT",
        )

    retired_branches: int | None = None
    has_a_br = canary.get("run_a_retired_branches") is not None
    has_b_br = canary.get("run_b_retired_branches") is not None
    if has_a_br or has_b_br:
        br_a = canary.get("run_a_retired_branches")
        br_b = canary.get("run_b_retired_branches")
        if (
            not isinstance(br_a, int)
            or isinstance(br_a, bool)
            or not isinstance(br_b, int)
            or isinstance(br_b, bool)
            or br_a < 0
            or br_b < 0
        ):
            raise UnverifiedReplayError(
                "canary_double_run retired branch counts must be non-negative integers",
                code="NONDETERMINISM_LEAK_FAULT",
            )
        if br_a != br_b:
            raise UnverifiedReplayError(
                f"LAPLACE-INV-02 rejected retired branch divergence ({br_a} != {br_b}; NONDETERMINISM_LEAK_FAULT)",
                code="NONDETERMINISM_LEAK_FAULT",
            )
        retired_branches = br_a

    has_a_ins = canary.get("run_a_retired_instructions") is not None
    has_b_ins = canary.get("run_b_retired_instructions") is not None
    if has_a_ins or has_b_ins:
        ins_a = canary.get("run_a_retired_instructions")
        ins_b = canary.get("run_b_retired_instructions")
        if (
            not isinstance(ins_a, int)
            or isinstance(ins_a, bool)
            or not isinstance(ins_b, int)
            or isinstance(ins_b, bool)
            or ins_a != ins_b
        ):
            raise UnverifiedReplayError(
                "LAPLACE-INV-02 rejected retired instruction divergence (NONDETERMINISM_LEAK_FAULT)",
                code="NONDETERMINISM_LEAK_FAULT",
            )

    laplace_binary_sha256 = _normalize_sha256(receipt.get("laplace_binary_sha256"), "laplace_binary_sha256")
    target_sha256 = _normalize_sha256(receipt.get("target_sha256"), "target_sha256")
    schedule_sha256 = _normalize_sha256(receipt.get("schedule_sha256"), "schedule_sha256")

    raw_min_events = receipt.get("minimized_events_count")
    minimized_events_count: int | None = None
    if raw_min_events is not None:
        if not isinstance(raw_min_events, int) or isinstance(raw_min_events, bool) or raw_min_events < 0:
            raise NoesisError("invalid_receipt", "minimized_events_count must be a non-negative integer")
        minimized_events_count = raw_min_events

    canonical_receipt: dict[str, Any] = {
        "schema": LAPLACE_RECEIPT_SCHEMA,
        "laplace_binary_sha256": f"sha256:{laplace_binary_sha256}",
        "target_sha256": f"sha256:{target_sha256}",
        "schedule_sha256": f"sha256:{schedule_sha256}",
        "canary_double_run": {
            "epochs_diverged": 0,
            "run_a_post_state_sha256": f"sha256:{run_a_state}",
            "run_b_post_state_sha256": f"sha256:{run_b_state}",
            **(
                {"run_a_retired_branches": retired_branches, "run_b_retired_branches": retired_branches}
                if retired_branches is not None
                else {}
            ),
        },
        "outcome": "REPRODUCED",
    }
    if minimized_events_count is not None:
        canonical_receipt["minimized_events_count"] = minimized_events_count

    receipt_transcript_sha256: str | None = None
    if receipt.get("transcript_sha256") is not None:
        receipt_transcript_sha256 = _normalize_sha256(receipt.get("transcript_sha256"), "receipt.transcript_sha256")
        canonical_receipt["transcript_sha256"] = f"sha256:{receipt_transcript_sha256}"

    return {
        "laplace_binary_sha256": laplace_binary_sha256,
        "target_sha256": target_sha256,
        "schedule_sha256": schedule_sha256,
        "post_state_sha256": run_a_state,
        "retired_branches": retired_branches,
        "minimized_events_count": minimized_events_count,
        "receipt_transcript_sha256": receipt_transcript_sha256,
        "receipt_sha256": _sha256_canonical(canonical_receipt),
        "canonical_receipt": canonical_receipt,
    }


def _table_exists(conn: duckdb.DuckDBPyConnection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM information_schema.tables WHERE table_schema = 'main' AND table_name = ? LIMIT 1",
        [table_name],
    ).fetchone()
    return row is not None


def _read_kb_metadata(conn: duckdb.DuckDBPyConnection) -> tuple[str | None, str | None, bool | None]:
    if not _table_exists(conn, "kb_metadata"):
        return None, None, None
    row = conn.execute("SELECT kb_id, custody_class, allow_garden_export FROM kb_metadata LIMIT 1").fetchone()
    if row is None:
        return None, None, None
    return (
        str(row[0]) if row[0] is not None else None,
        str(row[1]) if row[1] is not None else None,
        bool(row[2]) if row[2] is not None else None,
    )


def _enforce_kb_custody_compatibility(
    *,
    db_custody_class: str | None,
    allow_garden_export: bool | None,
    requested_tier: LaplaceCustodyTier,
    action: Literal["ingest", "correlate"],
) -> None:
    """Enforce fail-closed custody boundaries between KB custody_class and Laplace custody_tier."""
    if db_custody_class is None:
        return

    if db_custody_class in {"engagement_airgap", "owner_private"} and requested_tier != "engagement_airgap":
        raise NoesisError(
            "custody_isolation_violation",
            f"cannot {action} custody_tier={requested_tier!r} on restricted KB with custody_class={db_custody_class!r}",
        )

    if action == "ingest" and requested_tier == "engagement_airgap":
        if db_custody_class == "public_reference":
            raise NoesisError(
                "custody_isolation_violation",
                "cannot ingest engagement_airgap postmortem into a public_reference KB",
            )
        if allow_garden_export is True:
            raise NoesisError(
                "custody_isolation_violation",
                "cannot ingest engagement_airgap postmortem into a KB with allow_garden_export=True",
            )


def _open_conn_for_laplace(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    *,
    read_only: bool,
) -> tuple[duckdb.DuckDBPyConnection, KgStore | None, duckdb.DuckDBPyConnection | None, KgStore | None]:
    """Return ``(conn, active_store, owned_conn, owned_store)``."""
    if isinstance(kb_or_conn, KgStore):
        if not read_only and kb_or_conn.read_only:
            raise NoesisError("kb_read_only", f"KB {kb_or_conn.db_path} is opened read-only")
        return kb_or_conn._conn, kb_or_conn, None, None
    if isinstance(kb_or_conn, duckdb.DuckDBPyConnection):
        return kb_or_conn, None, None, None
    if isinstance(kb_or_conn, KbRecord):
        owned_store = KgStore(kb_or_conn.db_path, manifest=kb_or_conn.manifest, read_only=read_only)
        return owned_store._conn, owned_store, None, owned_store
    if isinstance(kb_or_conn, (Path, str)):
        owned_conn = duckdb.connect(str(Path(kb_or_conn)), read_only=read_only)
        return owned_conn, None, owned_conn, None
    raise NoesisError(
        "invalid_kb_source",
        f"kb_or_conn must be KgStore, DuckDBPyConnection, KbRecord, or Path (got {type(kb_or_conn).__name__})",
    )


def _ensure_laplace_schema(conn: duckdb.DuckDBPyConnection) -> None:
    if not _table_exists(conn, "kg_assertions"):
        conn.execute(SCHEMA_SQL_PATH.read_text(encoding="utf-8"))
    conn.execute(_LAPLACE_TABLES_SQL)


def _ensure_entity(
    conn: duckdb.DuckDBPyConnection,
    store: KgStore | None,
    *,
    kb_id: str,
    entity: EntityInput,
    recorded_at: str,
) -> None:
    exists = conn.execute("SELECT 1 FROM kg_entities WHERE entity_id = ?", [entity.entity_id]).fetchone()
    if exists is not None:
        return
    if store is not None:
        store.add_entity(entity)
        return
    slug = slugify_wiki_title(entity.wiki_slug or entity.canonical_name)
    conn.execute(
        """INSERT INTO kg_entities
           (entity_id, kb_id, entity_kind, canonical_name, wiki_slug, summary_cited,
            decimal_division, wikidata_qid, lei, ror_id, cpe_or_purl,
            person_research_flag, recorded_at, superseded_by)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
        [
            entity.entity_id,
            kb_id,
            entity.entity_kind,
            entity.canonical_name,
            slug,
            entity.summary_cited,
            entity.decimal_division,
            entity.wikidata_qid,
            entity.lei,
            entity.ror_id,
            entity.cpe_or_purl,
            entity.person_research_flag,
            recorded_at,
        ],
    )


def _ensure_assertion(
    conn: duckdb.DuckDBPyConnection,
    store: KgStore | None,
    *,
    kb_id: str,
    assertion: AssertionInput,
    evidence_spans: Sequence[EvidenceSpanInput],
    recorded_at: str,
    valid_from: str,
    valid_to: str | None,
) -> str:
    assertion_id = assertion.assertion_id or compute_assertion_id(
        kb_id,
        AssertionInput(
            subject_id=assertion.subject_id,
            predicate=assertion.predicate,
            origin_cluster_id=assertion.origin_cluster_id,
            object_entity_id=assertion.object_entity_id,
            literal_num=assertion.literal_num,
            literal_text=assertion.literal_text,
            unit_ucum=assertion.unit_ucum,
            stance=assertion.stance,
            derivation_kind=assertion.derivation_kind,
            valid_from=valid_from,
            valid_to=valid_to,
            recorded_at=recorded_at,
        ),
    )
    exists = conn.execute("SELECT 1 FROM kg_assertions WHERE assertion_id = ?", [assertion_id]).fetchone()
    if exists is not None:
        return assertion_id

    prepared = AssertionInput(
        subject_id=assertion.subject_id,
        predicate=assertion.predicate,
        origin_cluster_id=assertion.origin_cluster_id,
        object_entity_id=assertion.object_entity_id,
        literal_num=assertion.literal_num,
        literal_text=assertion.literal_text,
        unit_ucum=assertion.unit_ucum,
        stance=assertion.stance,
        derivation_kind=assertion.derivation_kind,
        valid_from=valid_from,
        valid_to=valid_to,
        recorded_at=recorded_at,
        assertion_id=assertion_id,
    )
    if store is not None:
        return store.add_assertion(prepared, evidence_spans=evidence_spans)

    conn.execute(
        """INSERT INTO kg_assertions
           (assertion_id, subject_id, predicate, object_entity_id, literal_num, literal_text,
            unit_ucum, ci_lower, ci_upper, sample_size_n, stance, derivation_kind,
            origin_cluster_id, valid_from, valid_to, recorded_at, superseded_at, superseded_by,
            logos_receipt_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)""",
        [
            assertion_id,
            prepared.subject_id,
            prepared.predicate,
            prepared.object_entity_id,
            prepared.literal_num,
            prepared.literal_text,
            prepared.unit_ucum,
            prepared.stance,
            prepared.derivation_kind,
            prepared.origin_cluster_id,
            valid_from,
            valid_to,
            recorded_at,
        ],
    )
    for span in evidence_spans:
        conn.execute(
            """INSERT INTO kg_evidence_spans
               (assertion_id, span_id, artifact_sha256, locator_kind, start_offset, end_offset,
                bbox_json, row_primary_key, quote_sha256)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                assertion_id,
                span.span_id,
                span.artifact_sha256,
                span.locator_kind,
                span.start_offset,
                span.end_offset,
                span.bbox_json,
                span.row_primary_key,
                span.quote_sha256,
            ],
        )
    return assertion_id


def ingest_laplace_postmortem(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    *,
    receipt: Mapping[str, Any],
    slice_v1: Mapping[str, Any],
    custody_tier: LaplaceCustodyTier | str = "d005_software_security",
    transcript_sha256: str | None = None,
    audit_id: str | None = None,
    engagement_id: str | None = None,
    target_name: str | None = None,
    valid_from: str | None = None,
    valid_to: str | None = None,
    recorded_at: str | None = None,
    origin_cluster_id: str | None = None,
    include_sanitized_slice: bool = True,
) -> dict[str, Any]:
    """Ingest a verified ``.laplace`` postmortem and crash signature into a custody-isolated bitemporal KG.

    Enforces ``LAPLACE-INV-02`` fail-closed admission (rejecting ``NONDETERMINISM_LEAK_FAULT``,
    ``epochs_diverged > 0``, or mismatched Canary Double-Run post-state digests with
    ``UnverifiedReplayError``), strips all ANSI/terminal escape bytes from ``slice_v1``,
    preserves exact ``INV-01`` SHA-256 provenance, and isolates stored bitemporal KG assertions
    strictly by ``custody_tier``.
    """
    checked_tier = _validate_custody_tier(custody_tier)
    effective_custody_class = CUSTODY_TIER_TO_CLASS[checked_tier]

    # 1. Fail-closed LAPLACE-INV-02 Canary Double-Run admission check (before touching storage)
    verified = _validate_verified_receipt(receipt)

    # 2. Validate and ANSI-sanitize laplace.slice-v1 and caller metadata
    if not isinstance(slice_v1, Mapping):
        raise NoesisError("invalid_slice", "slice_v1 must be a mapping")
    if "schema" in slice_v1 and slice_v1["schema"] != LAPLACE_SLICE_SCHEMA:
        raise NoesisError(
            "invalid_slice",
            f"slice_v1 schema must be {LAPLACE_SLICE_SCHEMA!r} (got {slice_v1['schema']!r})",
        )

    sanitized_slice, ansi_bytes_stripped = _sanitize_recursive(slice_v1)
    clean_audit_id: str | None = None
    if audit_id is not None:
        clean_audit_id, stripped = sanitize_ansi_text(str(audit_id).strip())
        ansi_bytes_stripped += stripped
        clean_audit_id = clean_audit_id or None

    clean_engagement_id: str | None = None
    if engagement_id is not None:
        clean_engagement_id, stripped = sanitize_ansi_text(str(engagement_id).strip())
        ansi_bytes_stripped += stripped
        clean_engagement_id = clean_engagement_id or None

    clean_target_name: str | None = None
    if target_name is not None:
        clean_target_name, stripped = sanitize_ansi_text(str(target_name).strip())
        ansi_bytes_stripped += stripped
        clean_target_name = clean_target_name or None

    # 3. Compute canonical normalized crash signature
    sig = compute_crash_signature(sanitized_slice)
    sanitized_slice_json = _canonical_json_bytes(sanitized_slice).decode("utf-8")
    slice_sha256 = _sha256_text(sanitized_slice_json)

    # 4. Resolve and cross-check INV-01 transcript_sha256 provenance
    explicit_transcript = (
        _normalize_sha256(transcript_sha256, "transcript_sha256") if transcript_sha256 is not None else None
    )
    receipt_transcript = verified["receipt_transcript_sha256"]
    uri_transcript = _extract_sha256_from_uri(sanitized_slice.get("spill_transcript_uri"))

    candidates = [d for d in (explicit_transcript, receipt_transcript, uri_transcript) if d is not None]
    if len(set(candidates)) > 1:
        raise NoesisError(
            "provenance_mismatch",
            "transcript_sha256 conflicts with receipt.transcript_sha256 or slice_v1.spill_transcript_uri",
        )
    resolved_transcript_sha256 = (
        candidates[0]
        if candidates
        else _sha256_canonical(
            {
                "receipt_sha256": verified["receipt_sha256"],
                "slice_sha256": slice_sha256,
                "target_sha256": verified["target_sha256"],
                "schedule_sha256": verified["schedule_sha256"],
            }
        )
    )

    recorded_iso = parse(recorded_at) if recorded_at else now()
    valid_from_iso = parse(valid_from) if valid_from else recorded_iso
    valid_to_iso = parse(valid_to) if valid_to else None
    if valid_to_iso is not None and valid_from_iso > valid_to_iso:
        raise NoesisError("invalid_time", "valid_from cannot be later than valid_to")

    receipt_sha256: str = verified["receipt_sha256"]
    target_sha256: str = verified["target_sha256"]
    schedule_sha256: str = verified["schedule_sha256"]
    laplace_binary_sha256: str = verified["laplace_binary_sha256"]
    post_state_sha256: str = verified["post_state_sha256"]
    retired_branches: int | None = verified["retired_branches"]
    minimized_events_count: int | None = verified["minimized_events_count"]

    postmortem_id = f"lpm_{_sha256_canonical({'receipt_sha256': receipt_sha256, 'slice_sha256': slice_sha256, 'custody_tier': checked_tier})[:20]}"
    cluster_id = (
        origin_cluster_id.strip()
        if isinstance(origin_cluster_id, str) and origin_cluster_id.strip()
        else f"laplace:{checked_tier}:{receipt_sha256[:16]}"
    )

    conn, active_store, owned_conn, owned_store = _open_conn_for_laplace(kb_or_conn, read_only=False)
    try:
        kb_id_meta, db_custody_class, allow_garden_export = _read_kb_metadata(conn)
        _enforce_kb_custody_compatibility(
            db_custody_class=db_custody_class,
            allow_garden_export=allow_garden_export,
            requested_tier=checked_tier,
            action="ingest",
        )
        _ensure_laplace_schema(conn)
        effective_kb_id = kb_id_meta or (active_store.kb_id if active_store is not None else "laplace_local")

        existing = conn.execute(
            "SELECT assertion_ids_json, "
            "strftime(valid_from AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ'), "
            "CASE WHEN valid_to IS NULL THEN NULL ELSE strftime(valid_to AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') END, "
            "strftime(recorded_at AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') "
            "FROM laplace_postmortems WHERE postmortem_id = ?",
            [postmortem_id],
        ).fetchone()
        if existing is not None:
            existing_aids = [str(x) for x in json.loads(str(existing[0]))]
            dup_result: dict[str, Any] = {
                "schema": LAPLACE_POSTMORTEM_SCHEMA,
                "postmortem_id": postmortem_id,
                "already_ingested": True,
                "verified": True,
                "custody_tier": checked_tier,
                "custody_class": effective_custody_class,
                "allow_public_garden_export": False
                if checked_tier == "engagement_airgap"
                else bool(allow_garden_export),
                "audit_id": clean_audit_id,
                "engagement_id": clean_engagement_id,
                "target_name": clean_target_name,
                "crash_signature": sig.crash_signature,
                "crash_signature_sha256": sig.crash_signature_sha256,
                "trap_signal": sig.trap_signal,
                "causal_hop_kinds": list(sig.causal_hop_kinds),
                "symbol_family": sig.symbol_family,
                "receipt_sha256": receipt_sha256,
                "target_sha256": target_sha256,
                "schedule_sha256": schedule_sha256,
                "transcript_sha256": resolved_transcript_sha256,
                "laplace_binary_sha256": laplace_binary_sha256,
                "post_state_sha256": post_state_sha256,
                "slice_sha256": slice_sha256,
                "canary_double_run": {
                    "epochs_diverged": 0,
                    "post_state_parity": True,
                    "retired_branches": retired_branches,
                },
                "ansi_bytes_stripped": ansi_bytes_stripped,
                "assertion_ids": existing_aids,
                "assertion_count": len(existing_aids),
                "valid_from": parse(str(existing[1])),
                "valid_to": parse(str(existing[2])) if existing[2] is not None else None,
                "recorded_at": parse(str(existing[3])),
            }
            if include_sanitized_slice:
                dup_result["sanitized_slice"] = sanitized_slice
            return dup_result

        # 5. Store custody-scoped KG entities & bitemporal assertions with INV-01 evidence spans
        tier_tag = "airgap" if checked_tier == "engagement_airgap" else "d005"
        target_entity_id = f"laplace_target:{tier_tag}:{target_sha256[:16]}"
        sig_entity_id = f"laplace_sig:{tier_tag}:{sig.crash_signature_sha256[:16]}"
        pm_entity_id = f"laplace_pm:{tier_tag}:{postmortem_id}"

        target_label = clean_target_name or f"target:{target_sha256[:12]}"
        _ensure_entity(
            conn,
            active_store,
            kb_id=effective_kb_id,
            entity=EntityInput(
                entity_id=target_entity_id,
                entity_kind="software_pkg",
                canonical_name=target_label,
                wiki_slug=f"Laplace Target {tier_tag} {target_sha256[:12]}",
                decimal_division="005",
                recorded_at=recorded_iso,
            ),
            recorded_at=recorded_iso,
        )
        _ensure_entity(
            conn,
            active_store,
            kb_id=effective_kb_id,
            entity=EntityInput(
                entity_id=sig_entity_id,
                entity_kind="concept",
                canonical_name=sig.crash_signature,
                wiki_slug=f"Laplace Crash Signature {tier_tag} {sig.crash_signature_sha256[:12]}",
                decimal_division="005",
                recorded_at=recorded_iso,
            ),
            recorded_at=recorded_iso,
        )
        _ensure_entity(
            conn,
            active_store,
            kb_id=effective_kb_id,
            entity=EntityInput(
                entity_id=pm_entity_id,
                entity_kind="event",
                canonical_name=f"Laplace Postmortem {postmortem_id}",
                wiki_slug=f"Laplace Postmortem {tier_tag} {postmortem_id}",
                decimal_division="005",
                recorded_at=recorded_iso,
            ),
            recorded_at=recorded_iso,
        )

        spans = (
            EvidenceSpanInput(
                span_id=f"{postmortem_id}:transcript",
                artifact_sha256=resolved_transcript_sha256,
                locator_kind="utf8_char_range",
                start_offset=0,
                end_offset=len(sanitized_slice_json),
                quote_sha256=slice_sha256,
            ),
            EvidenceSpanInput(
                span_id=f"{postmortem_id}:receipt",
                artifact_sha256=receipt_sha256,
                locator_kind="utf8_char_range",
                start_offset=0,
                end_offset=len(_canonical_json_bytes(verified["canonical_receipt"])),
                quote_sha256=post_state_sha256,
            ),
        )

        aid_risk = _ensure_assertion(
            conn,
            active_store,
            kb_id=effective_kb_id,
            assertion=AssertionInput(
                subject_id=target_entity_id,
                predicate="known_risk_class",
                object_entity_id=sig_entity_id,
                literal_text=sig.crash_signature,
                origin_cluster_id=cluster_id,
                valid_from=valid_from_iso,
                valid_to=valid_to_iso,
                recorded_at=recorded_iso,
            ),
            evidence_spans=spans,
            recorded_at=recorded_iso,
            valid_from=valid_from_iso,
            valid_to=valid_to_iso,
        )
        aid_derived = _ensure_assertion(
            conn,
            active_store,
            kb_id=effective_kb_id,
            assertion=AssertionInput(
                subject_id=pm_entity_id,
                predicate="derived_from",
                object_entity_id=target_entity_id,
                origin_cluster_id=cluster_id,
                valid_from=valid_from_iso,
                valid_to=valid_to_iso,
                recorded_at=recorded_iso,
            ),
            evidence_spans=spans,
            recorded_at=recorded_iso,
            valid_from=valid_from_iso,
            valid_to=valid_to_iso,
        )
        aid_related = _ensure_assertion(
            conn,
            active_store,
            kb_id=effective_kb_id,
            assertion=AssertionInput(
                subject_id=pm_entity_id,
                predicate="related_to",
                object_entity_id=sig_entity_id,
                literal_text=sig.crash_signature,
                origin_cluster_id=cluster_id,
                valid_from=valid_from_iso,
                valid_to=valid_to_iso,
                recorded_at=recorded_iso,
            ),
            evidence_spans=spans,
            recorded_at=recorded_iso,
            valid_from=valid_from_iso,
            valid_to=valid_to_iso,
        )
        assertion_ids = sorted({aid_risk, aid_derived, aid_related})

        conn.execute(
            """INSERT INTO laplace_postmortems
               (postmortem_id, custody_tier, custody_class, audit_id, engagement_id, target_name,
                crash_signature, crash_signature_sha256, trap_signal, causal_hop_kinds_json,
                symbol_family, feature_tokens_json, receipt_sha256, target_sha256, schedule_sha256,
                transcript_sha256, laplace_binary_sha256, post_state_sha256, retired_branches,
                minimized_events_count, epochs_diverged, outcome, slice_sha256,
                sanitized_slice_json, assertion_ids_json, valid_from, valid_to, recorded_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'REPRODUCED', ?, ?, ?, ?, ?, ?)""",
            [
                postmortem_id,
                checked_tier,
                effective_custody_class,
                clean_audit_id,
                clean_engagement_id,
                clean_target_name,
                sig.crash_signature,
                sig.crash_signature_sha256,
                sig.trap_signal,
                json.dumps(list(sig.causal_hop_kinds), ensure_ascii=False),
                sig.symbol_family,
                json.dumps(list(sig.feature_tokens), ensure_ascii=False),
                receipt_sha256,
                target_sha256,
                schedule_sha256,
                resolved_transcript_sha256,
                laplace_binary_sha256,
                post_state_sha256,
                retired_branches,
                minimized_events_count,
                slice_sha256,
                sanitized_slice_json,
                json.dumps(assertion_ids, ensure_ascii=False),
                valid_from_iso,
                valid_to_iso,
                recorded_iso,
            ],
        )

        if checked_tier == "engagement_airgap" and isinstance(kb_or_conn, (Path, str)):
            with contextlib.suppress(OSError):
                os.chmod(Path(kb_or_conn), 0o600)
    finally:
        if owned_store is not None:
            owned_store.close()
        if owned_conn is not None:
            owned_conn.close()

    result: dict[str, Any] = {
        "schema": LAPLACE_POSTMORTEM_SCHEMA,
        "postmortem_id": postmortem_id,
        "already_ingested": False,
        "verified": True,
        "custody_tier": checked_tier,
        "custody_class": effective_custody_class,
        "allow_public_garden_export": False if checked_tier == "engagement_airgap" else bool(allow_garden_export),
        "audit_id": clean_audit_id,
        "engagement_id": clean_engagement_id,
        "target_name": clean_target_name,
        "crash_signature": sig.crash_signature,
        "crash_signature_sha256": sig.crash_signature_sha256,
        "trap_signal": sig.trap_signal,
        "causal_hop_kinds": list(sig.causal_hop_kinds),
        "symbol_family": sig.symbol_family,
        "receipt_sha256": receipt_sha256,
        "target_sha256": target_sha256,
        "schedule_sha256": schedule_sha256,
        "transcript_sha256": resolved_transcript_sha256,
        "laplace_binary_sha256": laplace_binary_sha256,
        "post_state_sha256": post_state_sha256,
        "slice_sha256": slice_sha256,
        "canary_double_run": {
            "epochs_diverged": 0,
            "post_state_parity": True,
            "retired_branches": retired_branches,
        },
        "ansi_bytes_stripped": ansi_bytes_stripped,
        "assertion_ids": assertion_ids,
        "assertion_count": len(assertion_ids),
        "valid_from": valid_from_iso,
        "valid_to": valid_to_iso,
        "recorded_at": recorded_iso,
    }
    if include_sanitized_slice:
        result["sanitized_slice"] = sanitized_slice
    return result


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    union = a | b
    if not union:
        return 0.0
    return len(a & b) / len(union)


def _lcs_ratio(seq_a: Sequence[str], seq_b: Sequence[str]) -> float:
    if not seq_a or not seq_b:
        return 0.0
    m, n = len(seq_a), len(seq_b)
    dp = [0] * (n + 1)
    for i in range(m):
        prev = 0
        for j in range(n):
            temp = dp[j + 1]
            if seq_a[i] == seq_b[j]:
                dp[j + 1] = prev + 1
            elif dp[j] > dp[j + 1]:
                dp[j + 1] = dp[j]
            prev = temp
    return dp[n] / max(m, n)


def _score_signature_match(
    query: CrashSignatureComponents,
    *,
    cand_sig: str,
    cand_signal: str,
    cand_hops: Sequence[str],
    cand_symbol: str,
    cand_tokens: Sequence[str],
) -> tuple[float, str]:
    if query.crash_signature == cand_sig:
        return 1.0, "exact_signature"

    # Free-text / single-token query fallback when no hop kinds or symbol family were supplied
    if not query.causal_hop_kinds and not query.symbol_family:
        q_toks = set(query.feature_tokens) or {query.trap_signal}
        c_toks = set(cand_tokens) | {cand_signal, cand_symbol} | set(cand_hops)
        if query.trap_signal == cand_signal:
            return 0.85, "signal_match"
        overlap = _jaccard(q_toks, c_toks)
        recall = len(q_toks & c_toks) / max(1, len(q_toks))
        score = round(0.5 * overlap + 0.5 * recall, 6)
        return score, "pattern_similarity"

    # Trap signal similarity (weight 0.45)
    if query.trap_signal == cand_signal:
        sig_score = 1.0
    else:
        q_sig_toks = {t for t in query.trap_signal.split("_") if len(t) > 1}
        c_sig_toks = {t for t in cand_signal.split("_") if len(t) > 1}
        sig_score = _jaccard(q_sig_toks, c_sig_toks)

    # Causal hop kinds similarity (weight 0.35): combine set Jaccard and order-preserving LCS
    if query.causal_hop_kinds and cand_hops:
        hop_jacc = _jaccard(set(query.causal_hop_kinds), set(cand_hops))
        hop_lcs = _lcs_ratio(query.causal_hop_kinds, cand_hops)
        hop_score = 0.5 * hop_jacc + 0.5 * hop_lcs
    else:
        hop_score = 0.0

    # Symbol family & feature-token similarity (weight 0.20)
    if query.symbol_family and query.symbol_family == cand_symbol:
        sym_score = 1.0
    else:
        sym_score = _jaccard(set(query.feature_tokens), set(cand_tokens))

    combined = round(0.45 * sig_score + 0.35 * hop_score + 0.20 * sym_score, 6)
    return min(0.999999, combined), "pattern_similarity"


def correlate_laplace_crash_signatures(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    *,
    slice_v1_or_signature: Mapping[str, Any] | str,
    custody_tier: LaplaceCustodyTier | str = "d005_software_security",
    limit: int = 10,
    min_score: float = 0.2,
    engagement_id: str | None = None,
    valid_at: str | None = None,
    known_at: str | None = None,
) -> dict[str, Any]:
    """Correlate recurring Laplace fault signatures across historical audits within allowed custody tiers.

    Strictly enforces custody-tier isolation: ``engagement_airgap`` records never leak to
    ``d005_software_security`` queries, and queries never cross ``engagement_airgap`` boundaries.
    Returns ranked matches with cited ``assertion_id[]`` and ``receipt_sha256`` digests.
    """
    checked_tier = _validate_custody_tier(custody_tier)
    effective_custody_class = CUSTODY_TIER_TO_CLASS[checked_tier]
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
        raise NoesisError("invalid_query", "limit must be an integer between 1 and 200")
    if not 0.0 <= min_score <= 1.0:
        raise NoesisError("invalid_query", "min_score must be between 0.0 and 1.0")

    query_sig = _parse_query_signature(slice_v1_or_signature)
    valid_at_iso = parse(valid_at) if valid_at is not None else None
    known_at_iso = parse(known_at) if known_at is not None else None

    clean_engagement_id: str | None = None
    if engagement_id is not None:
        clean_engagement_id, _ = sanitize_ansi_text(str(engagement_id).strip())
        clean_engagement_id = clean_engagement_id or None

    conn, _active_store, owned_conn, owned_store = _open_conn_for_laplace(kb_or_conn, read_only=True)
    try:
        _kb_id_meta, db_custody_class, allow_garden_export = _read_kb_metadata(conn)
        _enforce_kb_custody_compatibility(
            db_custody_class=db_custody_class,
            allow_garden_export=allow_garden_export,
            requested_tier=checked_tier,
            action="correlate",
        )
        if not _table_exists(conn, "laplace_postmortems"):
            return {
                "schema": LAPLACE_CORRELATION_SCHEMA,
                "custody_tier": checked_tier,
                "custody_class": effective_custody_class,
                "query_signature": query_sig.crash_signature,
                "query_signature_sha256": query_sig.crash_signature_sha256,
                "match_count": 0,
                "correlation_count": 0,
                "cited_assertion_ids": [],
                "matches": [],
            }

        where_clauses: list[str] = ["custody_tier = ?"]
        params: list[Any] = [checked_tier]
        if clean_engagement_id is not None:
            where_clauses.append("engagement_id = ?")
            params.append(clean_engagement_id)
        if valid_at_iso is not None:
            where_clauses.append("valid_from <= CAST(? AS TIMESTAMPTZ)")
            where_clauses.append("(valid_to IS NULL OR valid_to > CAST(? AS TIMESTAMPTZ))")
            params.extend([valid_at_iso, valid_at_iso])
        if known_at_iso is not None:
            where_clauses.append("recorded_at <= CAST(? AS TIMESTAMPTZ)")
            params.append(known_at_iso)

        sql = (
            "SELECT "
            "postmortem_id, custody_tier, custody_class, audit_id, engagement_id, target_name, "
            "crash_signature, crash_signature_sha256, trap_signal, causal_hop_kinds_json, "
            "symbol_family, feature_tokens_json, receipt_sha256, target_sha256, schedule_sha256, "
            "transcript_sha256, laplace_binary_sha256, post_state_sha256, slice_sha256, "
            "assertion_ids_json, "
            "strftime(valid_from AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ'), "
            "CASE WHEN valid_to IS NULL THEN NULL ELSE strftime(valid_to AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') END, "
            "strftime(recorded_at AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') "
            "FROM laplace_postmortems "
            f"WHERE {' AND '.join(where_clauses)} "
            "ORDER BY recorded_at DESC, postmortem_id ASC"
        )
        rows = conn.execute(sql, params).fetchall()
    finally:
        if owned_store is not None:
            owned_store.close()
        if owned_conn is not None:
            owned_conn.close()

    scored: list[dict[str, Any]] = []
    for row in rows:
        cand_hops = [str(x) for x in json.loads(str(row[9]))]
        cand_tokens = [str(x) for x in json.loads(str(row[11]))]
        score, match_kind = _score_signature_match(
            query_sig,
            cand_sig=str(row[6]),
            cand_signal=str(row[8]),
            cand_hops=cand_hops,
            cand_symbol=str(row[10]),
            cand_tokens=cand_tokens,
        )
        if score < min_score:
            continue
        row_aids = sorted({str(x) for x in json.loads(str(row[19])) if str(x)})
        scored.append(
            {
                "postmortem_id": str(row[0]),
                "score": score,
                "match_kind": match_kind,
                "custody_tier": str(row[1]),
                "custody_class": str(row[2]),
                "audit_id": str(row[3]) if row[3] is not None else None,
                "engagement_id": str(row[4]) if row[4] is not None else None,
                "target_name": str(row[5]) if row[5] is not None else None,
                "crash_signature": str(row[6]),
                "crash_signature_sha256": str(row[7]),
                "trap_signal": str(row[8]),
                "causal_hop_kinds": cand_hops,
                "symbol_family": str(row[10]),
                "receipt_sha256": str(row[12]),
                "target_sha256": str(row[13]),
                "schedule_sha256": str(row[14]),
                "transcript_sha256": str(row[15]),
                "laplace_binary_sha256": str(row[16]),
                "post_state_sha256": str(row[17]),
                "slice_sha256": str(row[18]),
                "assertion_ids": row_aids,
                "valid_from": parse(str(row[20])),
                "valid_to": parse(str(row[21])) if row[21] is not None else None,
                "recorded_at": parse(str(row[22])),
            }
        )

    scored.sort(key=lambda item: (-float(item["score"]), str(item["recorded_at"]), str(item["postmortem_id"])))
    top_matches = scored[:limit]
    cited_assertion_ids = sorted({aid for match in top_matches for aid in match["assertion_ids"]})

    return {
        "schema": LAPLACE_CORRELATION_SCHEMA,
        "custody_tier": checked_tier,
        "custody_class": effective_custody_class,
        "query_signature": query_sig.crash_signature,
        "query_signature_sha256": query_sig.crash_signature_sha256,
        "match_count": len(top_matches),
        "correlation_count": len(top_matches),
        "cited_assertion_ids": cited_assertion_ids,
        "matches": top_matches,
    }

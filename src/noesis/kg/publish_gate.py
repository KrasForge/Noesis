"""Wave 4 #049 (``inbox.epistemic_publish_gate``) Pre-Flight Publication Verifier (SAB-NOESIS-02).

Enforces three fail-closed publication gates before any Domain III manuscript or Basanos
public advisory clears ``TLP:CLEAR`` (or any requested target TLP):
1. **100% Citation-Span Provenance Verification (``SAB-NOESIS-02``):** Every manuscript claim
   must anchor to stored source text whose exact UTF-8 SHA-256 character/page-slice digest
   matches the stored document verbatim. Any unanchored claim, missing document, out-of-range
   offset, or SHA-256 mismatch is rejected fail-closed with error code
   ``BROKEN_PROVENANCE_SPAN``.
2. **Zero Unresolved Bitemporal Contradictions:** At ``(valid_at, known_at)``, verifies zero
   unresolved functional-value clashes or ``SUPPORTS``/``REFUTES`` contradictions across active
   KG assertions via the canonical ``bitemporal_conflict.dl`` rules.
3. **Strict Custody-Lattice Egress Guard:** Rejects ``engagement_airgap``, ``pdk_nda_airgap``,
   ``personal_vault``, and ``owner_private`` content from clearing ``TLP:CLEAR`` (or any TLP
   below its required custody ceiling).

Emits a canonical SHA-256 digested and Ed25519-signed ``noesis.epistemic_publish_receipt-v1``
verifiable offline via ``verify_epistemic_publish_receipt``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import duckdb
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ..errors import NoesisError
from ..kb.text import sha256
from ..times import now, parse
from ..verifier.spans import check_span
from ..verifier.steganos import TLP_ORDER
from .logos_deduction import run_bitemporal_kg_deduction
from .registry import KbRecord, KgStore

PUBLISH_GATE_RECEIPT_SCHEMA = "noesis.epistemic_publish_receipt-v1"
PUBLISH_GATE_ID = "inbox.epistemic_publish_gate"

BROKEN_PROVENANCE_SPAN = "BROKEN_PROVENANCE_SPAN"
UNRESOLVED_CONTRADICTION = "UNRESOLVED_CONTRADICTION"
CUSTODY_PUBLISH_DENIED = "CUSTODY_PUBLISH_DENIED"

RESTRICTED_PUBLISH_CUSTODY_MODES: frozenset[str] = frozenset(
    {
        "engagement_airgap",
        "pdk_nda_airgap",
        "personal_vault",
        "owner_private",
        "tlp_restricted",
    }
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DOC_TABLES: tuple[tuple[str, str, str], ...] = (
    ("pinned_source_docs", "doc_sha256", "body"),
    ("audit_spec_documents", "doc_sha256", "body"),
    ("d008_datasheet_documents", "doc_sha256", "body"),
    ("documents", "doc_sha256", "body"),
)


class PublishGateViolation(NoesisError):
    """Fail-closed error raised when ``#049`` ``inbox.epistemic_publish_gate`` rejects publication."""

    def __init__(self, code: str, message: str, *, receipt: Mapping[str, Any] | None = None) -> None:
        self.receipt = dict(receipt) if receipt is not None else None
        super().__init__(code, message)


class BrokenProvenanceSpanError(PublishGateViolation):
    """Fail-closed error raised on any unanchored or SHA-256-mismatched citation span (``SAB-NOESIS-02``)."""

    def __init__(self, message: str, *, receipt: Mapping[str, Any] | None = None) -> None:
        super().__init__(BROKEN_PROVENANCE_SPAN, message, receipt=receipt)


class CustodyPublishDeniedError(PublishGateViolation):
    """Fail-closed error raised when restricted custody content attempts to clear ``TLP:CLEAR``."""

    def __init__(self, message: str, *, receipt: Mapping[str, Any] | None = None) -> None:
        super().__init__(CUSTODY_PUBLISH_DENIED, message, receipt=receipt)


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _sha256_canonical(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _normalize_tlp(raw_tlp: str) -> str:
    cleaned = raw_tlp.strip().upper()
    if cleaned not in TLP_ORDER:
        raise NoesisError("invalid_tlp", f"unknown TLP level {raw_tlp!r}; expected one of {sorted(TLP_ORDER)}")
    return cleaned


def _sign_publish_receipt(
    body: Mapping[str, Any],
    *,
    signing_key: ed25519.Ed25519PrivateKey | None = None,
    key_id: str = "noesis-publish-gate-v1",
) -> dict[str, Any]:
    receipt_body = dict(body)
    receipt_sha256 = _sha256_canonical(receipt_body)
    priv = signing_key or ed25519.Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    sig_bytes = priv.sign(receipt_sha256.encode("ascii"))
    return receipt_body | {
        "receipt_sha256": receipt_sha256,
        "signature": {
            "algorithm": "ed25519",
            "key_id": key_id,
            "public_key_pem": pub_pem,
            "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
        },
    }


def verify_epistemic_publish_receipt(
    receipt: Mapping[str, Any],
    *,
    trusted_public_keys: Mapping[str, str] | None = None,
) -> bool:
    """Offline cryptographic verification of ``noesis.epistemic_publish_receipt-v1``."""
    if receipt.get("schema") != PUBLISH_GATE_RECEIPT_SCHEMA:
        return False
    provided_sha = receipt.get("receipt_sha256")
    sig_block = receipt.get("signature")
    if not isinstance(provided_sha, str) or not _SHA256_RE.fullmatch(provided_sha):
        return False
    if not isinstance(sig_block, Mapping) or sig_block.get("algorithm") != "ed25519":
        return False

    unsigned = {k: v for k, v in receipt.items() if k not in {"receipt_sha256", "signature"}}
    if _sha256_canonical(unsigned) != provided_sha:
        return False

    key_id = str(sig_block.get("key_id") or "")
    pub_pem = str(sig_block.get("public_key_pem") or "")
    if trusted_public_keys is not None:
        pinned = trusted_public_keys.get(key_id)
        if pinned is None or pinned.strip() != pub_pem.strip():
            return False

    sig_b64 = str(sig_block.get("signature_b64") or "")
    try:
        pub = serialization.load_pem_public_key(pub_pem.encode("ascii"))
        if not isinstance(pub, ed25519.Ed25519PublicKey):
            return False
        pub.verify(base64.b64decode(sig_b64.encode("ascii")), provided_sha.encode("ascii"))
        return True
    except (ValueError, InvalidSignature):
        return False


def _table_names(conn: duckdb.DuckDBPyConnection) -> set[str]:
    rows = conn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'").fetchall()
    return {str(r[0]) for r in rows}


def _collect_kb_custody_labels(
    conn: duckdb.DuckDBPyConnection | None,
    tables: set[str],
    kb_or_conn: Any,
    explicit_custody_class: str | None,
    explicit_custody_tier: str | None,
) -> set[str]:
    labels: set[str] = set()
    if explicit_custody_class:
        labels.add(explicit_custody_class.strip().lower())
    if explicit_custody_tier:
        labels.add(explicit_custody_tier.strip().lower())

    manifest = kb_or_conn.manifest if isinstance(kb_or_conn, (KgStore, KbRecord)) else None
    if manifest is not None:
        labels.add(manifest.custody_class.strip().lower())

    if conn is not None:
        if "kb_metadata" in tables:
            row = conn.execute("SELECT custody_class FROM kb_metadata LIMIT 1").fetchone()
            if row is not None and row[0]:
                labels.add(str(row[0]).strip().lower())
        if "d008_kb_meta" in tables:
            row = conn.execute("SELECT custody_mode FROM d008_kb_meta LIMIT 1").fetchone()
            if row is not None and row[0]:
                labels.add(str(row[0]).strip().lower())
    return labels


def _resolve_source_document(
    doc_sha256: str,
    *,
    explicit_docs: Mapping[str, str],
    conn: duckdb.DuckDBPyConnection | None,
    tables: set[str],
    capture_root: Path | None,
) -> str | None:
    if doc_sha256 in explicit_docs:
        return explicit_docs[doc_sha256]

    if capture_root is not None:
        capture_file = capture_root / f"{doc_sha256}.txt"
        if capture_file.is_file():
            return capture_file.read_text(encoding="utf-8")

    if conn is not None:
        for tbl, sha_col, body_col in _DOC_TABLES:
            if tbl in tables:
                row = conn.execute(
                    f"SELECT {body_col} FROM {tbl} WHERE {sha_col} = ? LIMIT 1",
                    [doc_sha256],
                ).fetchone()
                if row is not None and row[0] is not None:
                    return str(row[0])
    return None


def _verify_page_slice(
    conn: duckdb.DuckDBPyConnection | None,
    tables: set[str],
    doc_sha256: str,
    page_number: int,
    expected_page_sha256: str,
    body: str,
) -> bool:
    if not _SHA256_RE.fullmatch(expected_page_sha256):
        return False
    if conn is not None and "d008_datasheet_pages" in tables:
        row = conn.execute(
            """SELECT start_char, end_char, page_sha256
               FROM d008_datasheet_pages
               WHERE doc_sha256 = ? AND page_number = ?
               LIMIT 1""",
            [doc_sha256, page_number],
        ).fetchone()
        if row is not None:
            p_start, p_end, stored_sha = int(row[0]), int(row[1]), str(row[2])
            if stored_sha != expected_page_sha256:
                return False
            return 0 <= p_start <= p_end <= len(body) and sha256(body[p_start:p_end]) == expected_page_sha256

    # Fallback: form-feed page splitting or single-page document
    pages = body.split("\f") if "\f" in body else [body]
    if 1 <= page_number <= len(pages):
        return sha256(pages[page_number - 1]) == expected_page_sha256
    return False


def _extract_claim_spans(claim: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    raw = claim.get("citations") if "citations" in claim else claim.get("spans")
    if raw is None and ("doc_sha256" in claim or "artifact_sha256" in claim):
        return [claim]
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        return [item for item in raw if isinstance(item, Mapping)]
    return []


def verify_epistemic_publish_gate(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str | None,
    manuscript_claims: Sequence[Mapping[str, Any]],
    *,
    target_tlp: str = "TLP:CLEAR",
    valid_at: str | None = None,
    known_at: str | None = None,
    source_documents: Mapping[str, str] | None = None,
    custody_class: str | None = None,
    custody_tier: str | None = None,
    signing_key: ed25519.Ed25519PrivateKey | None = None,
    key_id: str = "noesis-publish-gate-v1",
    raise_on_error: bool = False,
) -> dict[str, Any]:
    """Run Wave 4 ``#049`` ``inbox.epistemic_publish_gate`` pre-flight verification.

    Verifies:
    - 100% of citation spans resolve against stored source text and match exact UTF-8 SHA-256
      character/page-slice digests (fail-closed error code ``BROKEN_PROVENANCE_SPAN``).
    - Zero unresolved bitemporal contradictions at ``(valid_at, known_at)``.
    - Zero ``engagement_airgap`` / ``pdk_nda_airgap`` / ``personal_vault`` / ``owner_private``
      content clearing ``TLP:CLEAR``.
    """
    norm_target_tlp = _normalize_tlp(target_tlp)
    current_ts = now()
    valid_at_iso = parse(valid_at) if valid_at is not None else current_ts
    known_at_iso = parse(known_at) if known_at is not None else current_ts

    conn: duckdb.DuckDBPyConnection | None = None
    owned_conn: duckdb.DuckDBPyConnection | None = None
    capture_root: Path | None = None

    try:
        if isinstance(kb_or_conn, KgStore):
            conn = kb_or_conn._conn
            if kb_or_conn.db_path is not None:
                cand = kb_or_conn.db_path.parent / "captures"
                if cand.is_dir():
                    capture_root = cand
        elif isinstance(kb_or_conn, duckdb.DuckDBPyConnection):
            conn = kb_or_conn
        elif isinstance(kb_or_conn, KbRecord):
            owned_conn = duckdb.connect(str(kb_or_conn.db_path), read_only=True)
            conn = owned_conn
            capture_root = kb_or_conn.capture_root
        elif isinstance(kb_or_conn, (Path, str)):
            db_path = Path(kb_or_conn)
            owned_conn = duckdb.connect(str(db_path), read_only=True)
            conn = owned_conn
            cand = db_path.parent / "captures"
            if cand.is_dir():
                capture_root = cand
        elif kb_or_conn is not None:
            raise NoesisError(
                "invalid_kb_source",
                f"kb_or_conn must be KgStore, DuckDBPyConnection, KbRecord, Path, or None (got {type(kb_or_conn).__name__})",
            )

        tables = _table_names(conn) if conn is not None else set()
        custody_labels = _collect_kb_custody_labels(conn, tables, kb_or_conn, custody_class, custody_tier)

        violations: list[dict[str, Any]] = []
        explicit_docs = dict(source_documents or {})

        # Inspect claim-level custody metadata as well
        for idx, claim in enumerate(manuscript_claims):
            claim_id = str(claim.get("claim_id") or f"claim_{idx:04d}")
            for field in ("custody_class", "custody_tier", "custody_mode"):
                raw_c = claim.get(field)
                if isinstance(raw_c, str) and raw_c.strip():
                    custody_labels.add(raw_c.strip().lower())
            raw_src_tlp = claim.get("source_tlp") or claim.get("tlp_level")
            if isinstance(raw_src_tlp, str) and raw_src_tlp.strip():
                src_tlp_norm = _normalize_tlp(raw_src_tlp)
                if TLP_ORDER[norm_target_tlp] < TLP_ORDER[src_tlp_norm]:
                    violations.append(
                        {
                            "code": CUSTODY_PUBLISH_DENIED,
                            "claim_id": claim_id,
                            "span_id": None,
                            "message": f"cannot downgrade claim source {src_tlp_norm} to {norm_target_tlp}",
                        }
                    )

        # Gate 1: Custody-Lattice Check (reject restricted custody classes from clearing TLP:CLEAR)
        restricted_found = sorted(custody_labels & RESTRICTED_PUBLISH_CUSTODY_MODES)
        if restricted_found and TLP_ORDER[norm_target_tlp] <= TLP_ORDER["TLP:GREEN"]:
            violations.append(
                {
                    "code": CUSTODY_PUBLISH_DENIED,
                    "claim_id": None,
                    "span_id": None,
                    "message": (
                        f"restricted custody content ({', '.join(restricted_found)}) cannot clear {norm_target_tlp}"
                    ),
                }
            )

        # Gate 2: 100% Citation-Span SHA-256 Resolution (SAB-NOESIS-02)
        total_spans = 0
        verified_spans = 0
        verified_bindings: list[dict[str, Any]] = []

        if not manuscript_claims:
            violations.append(
                {
                    "code": BROKEN_PROVENANCE_SPAN,
                    "claim_id": None,
                    "span_id": None,
                    "message": "manuscript_claims must contain at least one citation-grounded claim",
                }
            )

        for idx, claim in enumerate(manuscript_claims):
            claim_id = str(claim.get("claim_id") or f"claim_{idx:04d}")
            spans = _extract_claim_spans(claim)
            if not spans:
                violations.append(
                    {
                        "code": BROKEN_PROVENANCE_SPAN,
                        "claim_id": claim_id,
                        "span_id": None,
                        "message": f"claim {claim_id!r} has zero citation spans (unanchored prose forbidden)",
                    }
                )
                continue

            for s_idx, span in enumerate(spans):
                total_spans += 1
                span_id = str(span.get("span_id") or f"{claim_id}:span_{s_idx:03d}")
                doc_sha = str(span.get("doc_sha256") or span.get("artifact_sha256") or "").strip().lower()
                quote_sha = str(span.get("quote_sha256") or "").strip().lower()
                start_raw = span.get("start_char", span.get("start_offset"))
                end_raw = span.get("end_char", span.get("end_offset"))

                if not _SHA256_RE.fullmatch(doc_sha):
                    violations.append(
                        {
                            "code": BROKEN_PROVENANCE_SPAN,
                            "claim_id": claim_id,
                            "span_id": span_id,
                            "message": f"invalid or missing doc_sha256 on span {span_id!r}",
                        }
                    )
                    continue
                if not _SHA256_RE.fullmatch(quote_sha):
                    violations.append(
                        {
                            "code": BROKEN_PROVENANCE_SPAN,
                            "claim_id": claim_id,
                            "span_id": span_id,
                            "message": f"invalid or missing quote_sha256 on span {span_id!r}",
                        }
                    )
                    continue
                if (
                    isinstance(start_raw, bool)
                    or isinstance(end_raw, bool)
                    or not isinstance(start_raw, int)
                    or not isinstance(end_raw, int)
                ):
                    violations.append(
                        {
                            "code": BROKEN_PROVENANCE_SPAN,
                            "claim_id": claim_id,
                            "span_id": span_id,
                            "message": f"span {span_id!r} requires integer start_char/end_char offsets",
                        }
                    )
                    continue

                body = _resolve_source_document(
                    doc_sha,
                    explicit_docs=explicit_docs,
                    conn=conn,
                    tables=tables,
                    capture_root=capture_root,
                )
                if body is None:
                    violations.append(
                        {
                            "code": BROKEN_PROVENANCE_SPAN,
                            "claim_id": claim_id,
                            "span_id": span_id,
                            "message": f"source document {doc_sha} not found for span {span_id!r}",
                        }
                    )
                    continue

                try:
                    actual_slice = check_span(body, doc_sha, start_raw, end_raw, quote_sha)
                except NoesisError as exc:
                    violations.append(
                        {
                            "code": BROKEN_PROVENANCE_SPAN,
                            "claim_id": claim_id,
                            "span_id": span_id,
                            "message": f"span {span_id!r} failed SHA-256 verification: {exc.message}",
                        }
                    )
                    continue

                provided_quote = span.get("quote")
                if isinstance(provided_quote, str) and provided_quote != actual_slice:
                    violations.append(
                        {
                            "code": BROKEN_PROVENANCE_SPAN,
                            "claim_id": claim_id,
                            "span_id": span_id,
                            "message": f"span {span_id!r} provided quote text does not match stored document slice",
                        }
                    )
                    continue

                # Optional PDF/page-slice SHA-256 verification
                if "page_sha256" in span and span["page_sha256"] is not None:
                    page_num_raw = span.get("page_number", 1)
                    page_sha = str(span["page_sha256"]).strip().lower()
                    if (
                        isinstance(page_num_raw, bool)
                        or not isinstance(page_num_raw, int)
                        or not _verify_page_slice(conn, tables, doc_sha, page_num_raw, page_sha, body)
                    ):
                        violations.append(
                            {
                                "code": BROKEN_PROVENANCE_SPAN,
                                "claim_id": claim_id,
                                "span_id": span_id,
                                "message": f"span {span_id!r} page_sha256 mismatch on page {page_num_raw}",
                            }
                        )
                        continue

                verified_spans += 1
                verified_bindings.append(
                    {
                        "claim_id": claim_id,
                        "span_id": span_id,
                        "doc_sha256": doc_sha,
                        "start_char": start_raw,
                        "end_char": end_raw,
                        "quote_sha256": quote_sha,
                    }
                )

        # Gate 3: Zero Unresolved Bitemporal Contradictions at (valid_at, known_at)
        unresolved_contradictions: list[dict[str, Any]] = []
        if conn is not None and "kg_assertions" in tables:
            effective_deduction_custody = (
                "engagement_airgap"
                if "engagement_airgap" in custody_labels or "pdk_nda_airgap" in custody_labels
                else "owner_private"
                if "owner_private" in custody_labels or "personal_vault" in custody_labels
                else "public_reference"
                if "public_reference" in custody_labels
                else "topical_corpus"
            )
            deduction = run_bitemporal_kg_deduction(
                conn,
                valid_at=valid_at_iso,
                known_at=known_at_iso,
                templates=("bitemporal_conflict.dl",),
                custody_class=effective_deduction_custody,
            )
            raw_conflicts = deduction.get("bitemporal_conflicts", [])
            if isinstance(raw_conflicts, list):
                unresolved_contradictions = [dict(c) for c in raw_conflicts if isinstance(c, Mapping)]
            for conflict in unresolved_contradictions:
                violations.append(
                    {
                        "code": UNRESOLVED_CONTRADICTION,
                        "claim_id": None,
                        "span_id": None,
                        "message": (
                            f"unresolved {conflict.get('conflict_kind', 'bitemporal_conflict')} on "
                            f"{conflict.get('subject_id')}.{conflict.get('predicate')} "
                            f"between {conflict.get('assertion_a')} and {conflict.get('assertion_b')}"
                        ),
                    }
                )

        approved = len(violations) == 0
        violation_codes = {str(v["code"]) for v in violations}
        error_code: str | None = None
        if not approved:
            if BROKEN_PROVENANCE_SPAN in violation_codes:
                error_code = BROKEN_PROVENANCE_SPAN
            elif CUSTODY_PUBLISH_DENIED in violation_codes:
                error_code = CUSTODY_PUBLISH_DENIED
            else:
                error_code = UNRESOLVED_CONTRADICTION

        span_rate = round(verified_spans / total_spans, 6) if total_spans > 0 else 0.0
        claims_merkle_root = _sha256_canonical(verified_bindings)

        receipt_body: dict[str, Any] = {
            "schema": PUBLISH_GATE_RECEIPT_SCHEMA,
            "gate_id": PUBLISH_GATE_ID,
            "approved": approved,
            "verdict": "APPROVED" if approved else "REJECTED",
            "error_code": error_code,
            "reason_code": "PUBLISHED_OK" if approved else str(error_code),
            "target_tlp": norm_target_tlp,
            "source_custody_classes": sorted(custody_labels),
            "bitemporal_slice": {
                "valid_at": valid_at_iso,
                "known_at": known_at_iso,
            },
            "claim_count": len(manuscript_claims),
            "span_count": total_spans,
            "verified_span_count": verified_spans,
            "span_resolution_rate": span_rate,
            "unresolved_contradiction_count": len(unresolved_contradictions),
            "unresolved_contradictions": unresolved_contradictions,
            "violation_count": len(violations),
            "violations": violations,
            "claims_merkle_root": claims_merkle_root,
            "verified_at": current_ts,
        }
        signed = _sign_publish_receipt(receipt_body, signing_key=signing_key, key_id=key_id)

        if not approved and raise_on_error:
            first_msg = str(violations[0]["message"]) if violations else "publish gate rejected manuscript"
            if error_code == BROKEN_PROVENANCE_SPAN:
                raise BrokenProvenanceSpanError(first_msg, receipt=signed)
            if error_code == CUSTODY_PUBLISH_DENIED:
                raise CustodyPublishDeniedError(first_msg, receipt=signed)
            raise PublishGateViolation(str(error_code), first_msg, receipt=signed)

        return signed
    finally:
        if owned_conn is not None:
            owned_conn.close()


__all__ = [
    "BROKEN_PROVENANCE_SPAN",
    "CUSTODY_PUBLISH_DENIED",
    "PUBLISH_GATE_ID",
    "PUBLISH_GATE_RECEIPT_SCHEMA",
    "RESTRICTED_PUBLISH_CUSTODY_MODES",
    "UNRESOLVED_CONTRADICTION",
    "BrokenProvenanceSpanError",
    "CustodyPublishDeniedError",
    "PublishGateViolation",
    "verify_epistemic_publish_gate",
    "verify_epistemic_publish_receipt",
]

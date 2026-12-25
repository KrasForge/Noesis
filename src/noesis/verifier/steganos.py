"""Steganos (Stage 1 Folded): Selective Disclosure & Attested Provenance (STEGANOS-101).

Fail-closed cryptographic verification for two narrow provenance gaps:

1. **Authenticated Web Provenance (``zktls_presentation`` / INV-01 extension):**
   Verifies notary/MPC-TLS Ed25519 or ECDSA signatures against a pinned notary trust
   store (refusing self-signed, unpinned, or local-test notaries in production
   profiles), verifies the server X.509 certificate chain, SAN hostname, and validity
   window against pinned root CAs, and verifies TLS 1.3 transcript chunk commitments
   and revealed byte ranges. Any 1-byte mutation fails closed with
   ``ZKTLS_TRANSCRIPT_MISMATCH`` (``INVALID_DOCUMENT`` / ``REFUTED``).

2. **Cross-TLP & Private-Corpus Selective Disclosure (``redacted_attested`` bundles):**
   Exports and verifies ``noesis.evidence-bundle-v1`` / ``noesis-evidence-bundle-v1``
   bundles in ``redacted_attested`` mode where restricted-TLP (e.g. ``TLP:RED``) bodies
   are replaced with salted SHA-256 commitments plus a hardware TEE (Intel TDX / AMD
   SEV-SNP) or external ZK attestation quote binding
   ``(measurement_digest, inputs_commitment_sha256, verdict_digest)`` against pinned
   ``Oikos`` ``publish-image.yml`` measurement digests. Enforces a strict
   No-TLP-Downgrade guard (``TLP_LEAK_REFUSED``).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from ..errors import NoesisError
from ..kb.text import sha256
from ..times import AsOf, now, parse

if TYPE_CHECKING:
    from ..kg.registry import EvidenceSpanInput
    from .engine import Evidence

ZKTLS_LOCATOR_KIND: Literal["zktls_presentation"] = "zktls_presentation"
SUPPORTED_LOCATOR_KINDS: frozenset[str] = frozenset(
    {"utf8_char_range", "pdf_bbox", "metron_row_key", ZKTLS_LOCATOR_KIND}
)

ZKTLS_SCHEMA = "noesis.zktls-presentation-v1"
ATTESTATION_SCHEMA = "noesis.steganos-attestation-v1"
BUNDLE_SCHEMA = "noesis.evidence-bundle-v1"
ACCEPTED_BUNDLE_SCHEMAS: frozenset[str] = frozenset({"noesis.evidence-bundle-v1", "noesis-evidence-bundle-v1"})
BUNDLE_MODE_REDACTED_ATTESTED = "redacted_attested"

AttestationKind = Literal["intel_tdx", "amd_sev_snp", "zk_receipt"]
SUPPORTED_ATTESTATION_KINDS: frozenset[str] = frozenset({"intel_tdx", "amd_sev_snp", "zk_receipt"})

TlpLevel = Literal["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]
TLP_ORDER: dict[str, int] = {
    "TLP:CLEAR": 0,
    "TLP:GREEN": 1,
    "TLP:AMBER": 2,
    "TLP:AMBER+STRICT": 3,
    "TLP:RED": 4,
}

PLAINTEXT_FIELD_NAMES: frozenset[str] = frozenset(
    {"quote", "excerpt", "body", "text", "raw_text", "plaintext", "raw_body", "content", "span_text"}
)
TLP_FIELD_NAMES: frozenset[str] = frozenset({"tlp", "source_tlp", "classification", "tlp_level"})

ERR_ZKTLS_TRANSCRIPT_MISMATCH = "ZKTLS_TRANSCRIPT_MISMATCH"
ERR_ZKTLS_SIGNATURE_INVALID = "ZKTLS_SIGNATURE_INVALID"
ERR_UNPINNED_NOTARY_KEY = "UNPINNED_NOTARY_KEY"
ERR_SELF_SIGNED_NOTARY_REFUSED = "SELF_SIGNED_NOTARY_REFUSED"
ERR_EXPIRED_SERVER_CERT = "EXPIRED_SERVER_CERT"
ERR_UNTRUSTED_CERT_CHAIN = "UNTRUSTED_CERT_CHAIN"
ERR_UNATTESTED_MEASUREMENT = "UNATTESTED_MEASUREMENT"
ERR_UNPINNED_ATTESTER_KEY = "UNPINNED_ATTESTER_KEY"
ERR_SELF_SIGNED_ATTESTER_REFUSED = "SELF_SIGNED_ATTESTER_REFUSED"
ERR_ATTESTATION_SIGNATURE_INVALID = "ATTESTATION_SIGNATURE_INVALID"
ERR_ATTESTATION_BINDING_MISMATCH = "ATTESTATION_BINDING_MISMATCH"
ERR_TLP_LEAK_REFUSED = "TLP_LEAK_REFUSED"
ERR_INVALID_PRESENTATION = "INVALID_ZKTLS_PRESENTATION"
ERR_INVALID_BUNDLE = "INVALID_REDACTED_BUNDLE"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SigningPrivateKey = ed25519.Ed25519PrivateKey | ec.EllipticCurvePrivateKey


class SteganosError(NoesisError):
    """Fail-closed Steganos error carrying a stable code and REFUTED/INVALID_DOCUMENT status."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: Literal["REFUTED", "INVALID_DOCUMENT"] = "REFUTED",
    ) -> None:
        self.status: Literal["REFUTED", "INVALID_DOCUMENT"] = status
        self.verdict: Literal["REFUTED"] = "REFUTED"
        super().__init__(code, message)


def _canonical_json_bytes(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _identify(value: Mapping[str, Any]) -> str:
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalize_measurement(digest: str) -> str | None:
    raw = digest.strip().lower()
    if raw.startswith("sha256:"):
        raw = raw[len("sha256:") :]
    return raw if _SHA256_HEX_RE.match(raw) else None


def _normalize_tlp(level: str) -> str:
    upper = level.strip().upper()
    if upper not in TLP_ORDER:
        raise SteganosError(
            ERR_INVALID_BUNDLE,
            f"unknown TLP level {level!r}; expected one of {sorted(TLP_ORDER)}",
            status="REFUTED",
        )
    return upper


def _is_restricted_tlp(source_tlp: str, target_tlp: str) -> bool:
    return TLP_ORDER[_normalize_tlp(source_tlp)] > TLP_ORDER[_normalize_tlp(target_tlp)]


def _parse_utc(value: datetime.datetime | str) -> datetime.datetime:
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=datetime.UTC)
        return value.astimezone(datetime.UTC)
    canonical = parse(value)
    return datetime.datetime.strptime(canonical, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.UTC)


def _normalize_pem(pem: str) -> str:
    return "\n".join(line.strip() for line in pem.strip().splitlines() if line.strip())


def _ecdsa_hash(curve: ec.EllipticCurve) -> hashes.HashAlgorithm:
    if isinstance(curve, ec.SECP256R1):
        return hashes.SHA256()
    if isinstance(curve, ec.SECP384R1):
        return hashes.SHA384()
    if isinstance(curve, ec.SECP521R1):
        return hashes.SHA512()
    raise SteganosError(
        ERR_INVALID_PRESENTATION,
        f"unsupported elliptic curve {curve.name!r} for Steganos signature",
        status="INVALID_DOCUMENT",
    )


def _sign_bytes(private_key: SigningPrivateKey, payload: bytes) -> str:
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        sig = private_key.sign(payload)
    elif isinstance(private_key, ec.EllipticCurvePrivateKey):
        sig = private_key.sign(payload, ec.ECDSA(_ecdsa_hash(private_key.curve)))
    else:  # pragma: no cover - guarded by type system
        raise SteganosError(ERR_INVALID_PRESENTATION, "unsupported signing key type", status="INVALID_DOCUMENT")
    return base64.b64encode(sig).decode("ascii")


def _verify_signature(public_key_pem: str, payload: bytes, signature_b64: str) -> bool:
    try:
        pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError):
        return False
    try:
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(signature, payload)
            return True
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, payload, ec.ECDSA(_ecdsa_hash(pub.curve)))
            return True
    except (InvalidSignature, SteganosError, ValueError):
        return False
    return False


def public_key_pem(private_key: SigningPrivateKey) -> str:
    """Export the PEM-encoded SubjectPublicKeyInfo for an Ed25519 or ECDSA private key."""
    return (
        private_key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


def compute_chunk_commitment(raw: bytes, *, salt_hex: str | None = None) -> str:
    """Compute the SHA-256 commitment for a single TLS transcript byte chunk."""
    if salt_hex is not None:
        try:
            salt = bytes.fromhex(salt_hex)
        except ValueError as error:
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                "invalid hex salt in transcript chunk",
                status="INVALID_DOCUMENT",
            ) from error
        return _sha256_bytes(b"steganos:chunk:v1:" + salt + raw)
    return _sha256_bytes(raw)


def compute_transcript_commitment(chunks: Sequence[TranscriptChunk]) -> str:
    """Compute the domain-separated binary Merkle root over ordered TLS transcript chunks."""
    if not chunks:
        raise SteganosError(
            ERR_ZKTLS_TRANSCRIPT_MISMATCH,
            "transcript must contain at least one chunk",
            status="INVALID_DOCUMENT",
        )
    level = [
        hashlib.sha256(f"steganos:leaf:v1:{chunk.start}:{chunk.end}:{chunk.chunk_sha256}".encode("ascii")).digest()
        for chunk in chunks
    ]
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"steganos:node:v1:" + left + right).digest())
        level = next_level
    return level[0].hex()


def compute_report_data_digest(
    measurement_digest: str,
    inputs_commitment_sha256: str,
    verdict_digest: str,
) -> str:
    """Bind enclave/ZK measurement, committed inputs, and verdict into a single SHA-256 report-data digest."""
    norm_measurement = _normalize_measurement(measurement_digest)
    if norm_measurement is None:
        raise SteganosError(
            ERR_UNATTESTED_MEASUREMENT,
            f"invalid measurement digest format: {measurement_digest!r}",
            status="REFUTED",
        )
    return _sha256_bytes(
        f"steganos:report_data:v1:{norm_measurement}:{inputs_commitment_sha256}:{verdict_digest}".encode("ascii")
    )


def compute_salted_body_commitment(body_sha256: str, commitment_salt_sha256: str) -> str:
    """Compute the salted body commitment stored in ``redacted_commitments``."""
    return _sha256_bytes(f"steganos:body:v1:{commitment_salt_sha256}:{body_sha256}".encode("ascii"))


def compute_inputs_commitment(
    redacted_commitments: Sequence[Mapping[str, Any]],
    public_documents: Sequence[Mapping[str, Any]] = (),
) -> str:
    """Deterministic SHA-256 commitment across all redacted and public source inputs."""
    canonical_redacted = sorted(
        (
            {
                "doc_sha256": str(item["doc_sha256"]),
                "body_sha256": str(item["body_sha256"]),
                "commitment_salt_sha256": str(item["commitment_salt_sha256"]),
                "salted_commitment_sha256": str(item["salted_commitment_sha256"]),
                "source_tlp": str(item["source_tlp"]),
                "origin_commitment_sha256": str(item["origin_commitment_sha256"]),
            }
            for item in redacted_commitments
        ),
        key=lambda row: (row["doc_sha256"], row["salted_commitment_sha256"]),
    )
    canonical_public = sorted(str(doc["doc_sha256"]) for doc in public_documents)
    return _sha256_bytes(
        _canonical_json_bytes({"redacted_commitments": canonical_redacted, "public_documents": canonical_public})
    )


def compute_verdict_digest(
    answer: Mapping[str, Any],
    predicate_summary: Mapping[str, Any],
    target_tlp: str,
) -> str:
    """Deterministic SHA-256 digest binding the redacted answer, aggregate predicate summary, and target TLP."""
    return _sha256_bytes(
        _canonical_json_bytes(
            {
                "answer": answer,
                "predicate_summary": predicate_summary,
                "target_tlp": _normalize_tlp(target_tlp),
            }
        )
    )


# ---------------------------------------------------------------------------
# Data models: trust keys, zkTLS presentation, TEE/ZK attestation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustedKey:
    """Pinned Ed25519 or ECDSA public key for a zkTLS notary or TEE/ZK attester."""

    key_id: str
    public_key_pem: str
    is_local_test: bool = False
    self_signed: bool = False
    not_valid_before: str | None = None
    not_valid_after: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "public_key_pem": self.public_key_pem,
            "is_local_test": self.is_local_test,
            "self_signed": self.self_signed,
            "not_valid_before": self.not_valid_before,
            "not_valid_after": self.not_valid_after,
        }

    @classmethod
    def from_raw(cls, key_id: str, value: TrustedKey | Mapping[str, Any] | str) -> TrustedKey:
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            return cls(key_id=key_id, public_key_pem=value)
        if isinstance(value, Mapping):
            pem = value.get("public_key_pem")
            if not isinstance(pem, str) or not pem.strip():
                raise SteganosError(
                    ERR_UNPINNED_NOTARY_KEY,
                    f"trusted key {key_id!r} is missing public_key_pem",
                    status="INVALID_DOCUMENT",
                )
            return cls(
                key_id=str(value.get("key_id") or key_id),
                public_key_pem=pem,
                is_local_test=bool(value.get("is_local_test", False)),
                self_signed=bool(value.get("self_signed", False)),
                not_valid_before=str(value["not_valid_before"]) if value.get("not_valid_before") is not None else None,
                not_valid_after=str(value["not_valid_after"]) if value.get("not_valid_after") is not None else None,
            )
        raise SteganosError(
            ERR_UNPINNED_NOTARY_KEY,
            f"unsupported trusted key representation for {key_id!r}",
            status="INVALID_DOCUMENT",
        )


NotaryKeyEntry = TrustedKey
AttesterKeyEntry = TrustedKey


@dataclass(frozen=True)
class TranscriptChunk:
    """One contiguous byte range ``[start, end)`` of a TLS 1.3 response transcript."""

    start: int
    end: int
    redacted: bool
    chunk_sha256: str
    revealed_b64: str | None = None
    salt_hex: str | None = None

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "start": self.start,
            "end": self.end,
            "redacted": self.redacted,
            "chunk_sha256": self.chunk_sha256,
        }
        if self.revealed_b64 is not None:
            out["revealed_b64"] = self.revealed_b64
        if self.salt_hex is not None:
            out["salt_hex"] = self.salt_hex
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TranscriptChunk:
        start = data.get("start")
        end = data.get("end")
        redacted = data.get("redacted")
        chunk_sha256 = data.get("chunk_sha256")
        if (
            isinstance(start, bool)
            or not isinstance(start, int)
            or isinstance(end, bool)
            or not isinstance(end, int)
            or not isinstance(redacted, bool)
            or not isinstance(chunk_sha256, str)
        ):
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                "transcript chunk has invalid field types",
                status="INVALID_DOCUMENT",
            )
        revealed_b64 = data.get("revealed_b64")
        if revealed_b64 is not None and not isinstance(revealed_b64, str):
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                "revealed_b64 must be a base64 string or null",
                status="INVALID_DOCUMENT",
            )
        salt_hex = data.get("salt_hex")
        if salt_hex is not None and not isinstance(salt_hex, str):
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                "salt_hex must be a hex string or null",
                status="INVALID_DOCUMENT",
            )
        return cls(
            start=start,
            end=end,
            redacted=redacted,
            chunk_sha256=chunk_sha256,
            revealed_b64=revealed_b64,
            salt_hex=salt_hex,
        )


@dataclass(frozen=True)
class RevealedSpan:
    """Verified revealed byte span emitted from a ``zktls_presentation``."""

    span_id: str
    locator_kind: Literal["zktls_presentation"]
    artifact_sha256: str
    start_offset: int
    end_offset: int
    quote_sha256: str
    text: str
    raw_b64: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "span_id": self.span_id,
            "locator_kind": self.locator_kind,
            "artifact_sha256": self.artifact_sha256,
            "start_offset": self.start_offset,
            "end_offset": self.end_offset,
            "quote_sha256": self.quote_sha256,
            "text": self.text,
            "raw_b64": self.raw_b64,
        }

    def to_kg_span_input(self) -> EvidenceSpanInput:
        from ..kg.registry import EvidenceSpanInput

        return EvidenceSpanInput(
            span_id=self.span_id,
            artifact_sha256=self.artifact_sha256,
            locator_kind=self.locator_kind,
            quote_sha256=self.quote_sha256,
            start_offset=self.start_offset,
            end_offset=self.end_offset,
        )


@dataclass(frozen=True)
class ZkTlsPresentation:
    """Authenticated TLS 1.3 selective-disclosure presentation (``locator_kind = 'zktls_presentation'``)."""

    server_name: str
    session_timestamp: str
    notary_key_id: str
    cert_chain_pem: tuple[str, ...]
    server_cert_sha256: str
    total_bytes: int
    chunks: tuple[TranscriptChunk, ...]
    revealed_ranges: tuple[tuple[int, int], ...]
    transcript_sha256: str
    signature_b64: str
    tls_version: str = "TLSv1.3"
    schema: str = ZKTLS_SCHEMA
    locator_kind: str = ZKTLS_LOCATOR_KIND
    notary_is_local_test: bool = False
    notary_self_signed: bool = False
    notary_public_key_pem: str | None = None

    def signed_payload(self) -> bytes:
        return _canonical_json_bytes(
            {
                "schema": self.schema,
                "locator_kind": self.locator_kind,
                "tls_version": self.tls_version,
                "server_name": self.server_name,
                "session_timestamp": self.session_timestamp,
                "notary_key_id": self.notary_key_id,
                "server_cert_sha256": self.server_cert_sha256,
                "total_bytes": self.total_bytes,
                "revealed_ranges": [[start, end] for start, end in self.revealed_ranges],
                "transcript_sha256": self.transcript_sha256,
            }
        )

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": self.schema,
            "locator_kind": self.locator_kind,
            "tls_version": self.tls_version,
            "server_name": self.server_name,
            "session_timestamp": self.session_timestamp,
            "notary_key_id": self.notary_key_id,
            "cert_chain_pem": list(self.cert_chain_pem),
            "server_cert_sha256": self.server_cert_sha256,
            "total_bytes": self.total_bytes,
            "chunks": [chunk.as_dict() for chunk in self.chunks],
            "revealed_ranges": [[start, end] for start, end in self.revealed_ranges],
            "transcript_sha256": self.transcript_sha256,
            "signature_b64": self.signature_b64,
            "notary_is_local_test": self.notary_is_local_test,
            "notary_self_signed": self.notary_self_signed,
        }
        if self.notary_public_key_pem is not None:
            out["notary_public_key_pem"] = self.notary_public_key_pem
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ZkTlsPresentation:
        if not isinstance(data, Mapping):
            raise SteganosError(ERR_INVALID_PRESENTATION, "presentation must be a mapping", status="INVALID_DOCUMENT")
        cert_chain_raw = data.get("cert_chain_pem")
        chunks_raw = data.get("chunks")
        ranges_raw = data.get("revealed_ranges")
        total_bytes = data.get("total_bytes")
        if (
            not isinstance(cert_chain_raw, Sequence)
            or isinstance(cert_chain_raw, str | bytes)
            or not all(isinstance(item, str) for item in cert_chain_raw)
        ):
            raise SteganosError(
                ERR_UNTRUSTED_CERT_CHAIN,
                "cert_chain_pem must be a sequence of PEM strings",
                status="INVALID_DOCUMENT",
            )
        if not isinstance(chunks_raw, Sequence) or isinstance(chunks_raw, str | bytes):
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                "chunks must be a sequence of transcript chunk mappings",
                status="INVALID_DOCUMENT",
            )
        if not isinstance(ranges_raw, Sequence) or isinstance(ranges_raw, str | bytes):
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                "revealed_ranges must be a sequence of [start, end] pairs",
                status="INVALID_DOCUMENT",
            )
        if isinstance(total_bytes, bool) or not isinstance(total_bytes, int) or total_bytes <= 0:
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                "total_bytes must be a positive integer",
                status="INVALID_DOCUMENT",
            )
        parsed_ranges: list[tuple[int, int]] = []
        for pair in ranges_raw:
            if (
                not isinstance(pair, Sequence)
                or isinstance(pair, str | bytes)
                or len(pair) != 2
                or isinstance(pair[0], bool)
                or isinstance(pair[1], bool)
                or not isinstance(pair[0], int)
                or not isinstance(pair[1], int)
            ):
                raise SteganosError(
                    ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                    "each revealed_ranges entry must be a [start, end] integer pair",
                    status="INVALID_DOCUMENT",
                )
            parsed_ranges.append((pair[0], pair[1]))
        parsed_chunks: list[TranscriptChunk] = []
        for item in chunks_raw:
            if not isinstance(item, Mapping):
                raise SteganosError(
                    ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                    "each transcript chunk must be a mapping",
                    status="INVALID_DOCUMENT",
                )
            parsed_chunks.append(TranscriptChunk.from_dict(item))
        notary_pub = data.get("notary_public_key_pem")
        if notary_pub is not None and not isinstance(notary_pub, str):
            raise SteganosError(
                ERR_UNPINNED_NOTARY_KEY,
                "notary_public_key_pem must be a PEM string or null",
                status="INVALID_DOCUMENT",
            )
        return cls(
            schema=str(data.get("schema", "")),
            locator_kind=str(data.get("locator_kind", "")),
            tls_version=str(data.get("tls_version", "")),
            server_name=str(data.get("server_name", "")),
            session_timestamp=str(data.get("session_timestamp", "")),
            notary_key_id=str(data.get("notary_key_id", "")),
            cert_chain_pem=tuple(cert_chain_raw),
            server_cert_sha256=str(data.get("server_cert_sha256", "")),
            total_bytes=total_bytes,
            chunks=tuple(parsed_chunks),
            revealed_ranges=tuple(parsed_ranges),
            transcript_sha256=str(data.get("transcript_sha256", "")),
            signature_b64=str(data.get("signature_b64", "")),
            notary_is_local_test=bool(data.get("notary_is_local_test", False)),
            notary_self_signed=bool(data.get("notary_self_signed", False)),
            notary_public_key_pem=notary_pub,
        )


@dataclass(frozen=True)
class ZkTlsVerificationResult:
    """Structured output of ``verify_zktls_presentation``."""

    valid: bool
    status: Literal["VERIFIED", "REFUTED", "INVALID_DOCUMENT"]
    verdict: Literal["SUPPORTED", "REFUTED"]
    locator_kind: Literal["zktls_presentation"]
    server_name: str
    notary_key_id: str
    transcript_sha256: str
    server_cert_sha256: str
    revealed_spans: tuple[RevealedSpan, ...]
    error_code: str | None = None
    reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "status": self.status,
            "verdict": self.verdict,
            "locator_kind": self.locator_kind,
            "server_name": self.server_name,
            "notary_key_id": self.notary_key_id,
            "transcript_sha256": self.transcript_sha256,
            "server_cert_sha256": self.server_cert_sha256,
            "revealed_spans": [span.as_dict() for span in self.revealed_spans],
            "error_code": self.error_code,
            "reason": self.reason,
        }


def build_zktls_presentation(
    raw_response: bytes,
    revealed_ranges: Sequence[tuple[int, int]],
    *,
    server_name: str,
    cert_chain_pem: Sequence[str],
    notary_key_id: str,
    notary_private_key: SigningPrivateKey,
    session_timestamp: str | None = None,
    notary_is_local_test: bool = False,
    notary_self_signed: bool = False,
    include_notary_public_key_pem: bool = False,
    salt_redacted: bool = True,
) -> ZkTlsPresentation:
    """Build and notary-sign a selective-disclosure TLS 1.3 ``ZkTlsPresentation``."""
    if not raw_response:
        raise SteganosError(
            ERR_ZKTLS_TRANSCRIPT_MISMATCH,
            "raw_response must be non-empty",
            status="INVALID_DOCUMENT",
        )
    if not cert_chain_pem:
        raise SteganosError(
            ERR_UNTRUSTED_CERT_CHAIN,
            "cert_chain_pem must contain at least the leaf server certificate",
            status="INVALID_DOCUMENT",
        )
    if not revealed_ranges:
        raise SteganosError(
            ERR_ZKTLS_TRANSCRIPT_MISMATCH,
            "at least one revealed byte range is required",
            status="INVALID_DOCUMENT",
        )
    total = len(raw_response)
    sorted_ranges = sorted((int(start), int(end)) for start, end in revealed_ranges)
    prev = 0
    chunks: list[TranscriptChunk] = []
    for start, end in sorted_ranges:
        if start < prev or not (0 <= start < end <= total):
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                f"invalid or overlapping revealed range [{start}, {end}) for {total}-byte response",
                status="INVALID_DOCUMENT",
            )
        if start > prev:
            redacted_bytes = raw_response[prev:start]
            salt_hex = secrets.token_hex(16) if salt_redacted else None
            chunks.append(
                TranscriptChunk(
                    start=prev,
                    end=start,
                    redacted=True,
                    chunk_sha256=compute_chunk_commitment(redacted_bytes, salt_hex=salt_hex),
                    revealed_b64=None,
                    salt_hex=salt_hex,
                )
            )
        revealed_bytes = raw_response[start:end]
        chunks.append(
            TranscriptChunk(
                start=start,
                end=end,
                redacted=False,
                chunk_sha256=compute_chunk_commitment(revealed_bytes),
                revealed_b64=base64.b64encode(revealed_bytes).decode("ascii"),
                salt_hex=None,
            )
        )
        prev = end
    if prev < total:
        tail_bytes = raw_response[prev:total]
        salt_hex = secrets.token_hex(16) if salt_redacted else None
        chunks.append(
            TranscriptChunk(
                start=prev,
                end=total,
                redacted=True,
                chunk_sha256=compute_chunk_commitment(tail_bytes, salt_hex=salt_hex),
                revealed_b64=None,
                salt_hex=salt_hex,
            )
        )
    leaf_cert = x509.load_pem_x509_certificate(cert_chain_pem[0].encode("utf-8"))
    leaf_der_sha256 = _sha256_bytes(leaf_cert.public_bytes(serialization.Encoding.DER))
    transcript_sha256 = compute_transcript_commitment(chunks)
    ts = parse(session_timestamp) if session_timestamp is not None else now()
    unsigned = ZkTlsPresentation(
        server_name=server_name,
        session_timestamp=ts,
        notary_key_id=notary_key_id,
        cert_chain_pem=tuple(cert_chain_pem),
        server_cert_sha256=leaf_der_sha256,
        total_bytes=total,
        chunks=tuple(chunks),
        revealed_ranges=tuple(sorted_ranges),
        transcript_sha256=transcript_sha256,
        signature_b64="",
        notary_is_local_test=notary_is_local_test,
        notary_self_signed=notary_self_signed,
        notary_public_key_pem=public_key_pem(notary_private_key) if include_notary_public_key_pem else None,
    )
    signature_b64 = _sign_bytes(notary_private_key, unsigned.signed_payload())
    return ZkTlsPresentation(
        server_name=unsigned.server_name,
        session_timestamp=unsigned.session_timestamp,
        notary_key_id=unsigned.notary_key_id,
        cert_chain_pem=unsigned.cert_chain_pem,
        server_cert_sha256=unsigned.server_cert_sha256,
        total_bytes=unsigned.total_bytes,
        chunks=unsigned.chunks,
        revealed_ranges=unsigned.revealed_ranges,
        transcript_sha256=unsigned.transcript_sha256,
        signature_b64=signature_b64,
        tls_version=unsigned.tls_version,
        schema=unsigned.schema,
        locator_kind=unsigned.locator_kind,
        notary_is_local_test=unsigned.notary_is_local_test,
        notary_self_signed=unsigned.notary_self_signed,
        notary_public_key_pem=unsigned.notary_public_key_pem,
    )


def _load_root_certs(pinned_root_certs: Sequence[str | bytes | x509.Certificate]) -> list[x509.Certificate]:
    roots: list[x509.Certificate] = []
    for item in pinned_root_certs:
        if isinstance(item, x509.Certificate):
            roots.append(item)
        elif isinstance(item, bytes):
            roots.append(x509.load_pem_x509_certificate(item))
        elif isinstance(item, str):
            roots.append(x509.load_pem_x509_certificate(item.encode("utf-8")))
        else:
            raise SteganosError(
                ERR_UNTRUSTED_CERT_CHAIN,
                "unsupported root certificate type in pinned_root_certs",
                status="INVALID_DOCUMENT",
            )
    if not roots:
        raise SteganosError(
            ERR_UNTRUSTED_CERT_CHAIN,
            "pinned_root_certs must contain at least one trusted root CA certificate",
            status="INVALID_DOCUMENT",
        )
    return roots


def _server_subject(server_name: str) -> x509.DNSName | x509.IPAddress:
    try:
        return x509.IPAddress(ipaddress.ip_address(server_name))
    except ValueError:
        try:
            return x509.DNSName(server_name)
        except ValueError as error:
            raise SteganosError(
                ERR_UNTRUSTED_CERT_CHAIN,
                f"invalid server_name {server_name!r}",
                status="INVALID_DOCUMENT",
            ) from error


def _verify_cert_chain(
    presentation: ZkTlsPresentation,
    pinned_root_certs: Sequence[str | bytes | x509.Certificate],
    *,
    session_dt: datetime.datetime,
    verified_dt: datetime.datetime,
) -> None:
    if not presentation.cert_chain_pem:
        raise SteganosError(
            ERR_UNTRUSTED_CERT_CHAIN,
            "zktls presentation is missing server certificate chain",
            status="INVALID_DOCUMENT",
        )
    try:
        roots = _load_root_certs(pinned_root_certs)
        certs = [x509.load_pem_x509_certificate(pem.encode("utf-8")) for pem in presentation.cert_chain_pem]
    except SteganosError:
        raise
    except (ValueError, TypeError) as error:
        raise SteganosError(
            ERR_UNTRUSTED_CERT_CHAIN,
            f"unparseable X.509 certificate in chain: {error}",
            status="INVALID_DOCUMENT",
        ) from error

    leaf = certs[0]
    intermediates = certs[1:]
    leaf_der_sha256 = _sha256_bytes(leaf.public_bytes(serialization.Encoding.DER))
    if leaf_der_sha256 != presentation.server_cert_sha256:
        raise SteganosError(
            ERR_UNTRUSTED_CERT_CHAIN,
            "server_cert_sha256 does not match leaf X.509 certificate DER digest",
            status="INVALID_DOCUMENT",
        )

    for label, check_dt in (("verified_at", verified_dt), ("session_timestamp", session_dt)):
        for cert in certs:
            if check_dt < cert.not_valid_before_utc or check_dt > cert.not_valid_after_utc:
                raise SteganosError(
                    ERR_EXPIRED_SERVER_CERT,
                    f"server certificate chain outside validity window at {label} ({check_dt.isoformat()})",
                    status="INVALID_DOCUMENT",
                )

    subject = _server_subject(presentation.server_name)
    store = Store(roots)
    for label, check_dt in (("verified_at", verified_dt), ("session_timestamp", session_dt)):
        try:
            verifier = PolicyBuilder().store(store).time(check_dt).build_server_verifier(subject)
            verifier.verify(leaf, intermediates)
        except VerificationError as error:
            msg = str(error)
            if "expired" in msg.lower() or "not yet valid" in msg.lower():
                raise SteganosError(
                    ERR_EXPIRED_SERVER_CERT,
                    f"certificate expired or not yet valid at {label}: {msg}",
                    status="INVALID_DOCUMENT",
                ) from error
            raise SteganosError(
                ERR_UNTRUSTED_CERT_CHAIN,
                f"X.509 chain or SAN hostname verification failed for {presentation.server_name!r}: {msg}",
                status="INVALID_DOCUMENT",
            ) from error


def _verify_notary_trust(
    presentation: ZkTlsPresentation,
    pinned_notary_keys: Mapping[str, TrustedKey | Mapping[str, Any] | str],
    *,
    verified_dt: datetime.datetime,
    production_profile: bool,
) -> TrustedKey:
    if production_profile and (presentation.notary_self_signed or presentation.notary_is_local_test):
        raise SteganosError(
            ERR_SELF_SIGNED_NOTARY_REFUSED,
            "self-signed or local-test zkTLS notary keys are refused in production profiles",
            status="INVALID_DOCUMENT",
        )
    if not presentation.notary_key_id or presentation.notary_key_id not in pinned_notary_keys:
        raise SteganosError(
            ERR_UNPINNED_NOTARY_KEY,
            f"notary_key_id {presentation.notary_key_id!r} is not in pinned_notary_keys",
            status="INVALID_DOCUMENT",
        )
    entry = TrustedKey.from_raw(presentation.notary_key_id, pinned_notary_keys[presentation.notary_key_id])
    if production_profile and (entry.self_signed or entry.is_local_test):
        raise SteganosError(
            ERR_SELF_SIGNED_NOTARY_REFUSED,
            f"pinned notary key {entry.key_id!r} is marked self_signed or is_local_test and refused in production",
            status="INVALID_DOCUMENT",
        )
    if presentation.notary_public_key_pem is not None and _normalize_pem(
        presentation.notary_public_key_pem
    ) != _normalize_pem(entry.public_key_pem):
        raise SteganosError(
            ERR_UNPINNED_NOTARY_KEY,
            f"presented notary_public_key_pem does not match pinned key {entry.key_id!r}",
            status="INVALID_DOCUMENT",
        )
    if entry.not_valid_before is not None and verified_dt < _parse_utc(entry.not_valid_before):
        raise SteganosError(
            ERR_UNPINNED_NOTARY_KEY,
            f"notary key {entry.key_id!r} is not yet valid at {verified_dt.isoformat()}",
            status="INVALID_DOCUMENT",
        )
    if entry.not_valid_after is not None and verified_dt > _parse_utc(entry.not_valid_after):
        raise SteganosError(
            ERR_UNPINNED_NOTARY_KEY,
            f"notary key {entry.key_id!r} is expired at {verified_dt.isoformat()}",
            status="INVALID_DOCUMENT",
        )
    return entry


def _verify_transcript_and_extract_spans(presentation: ZkTlsPresentation) -> tuple[RevealedSpan, ...]:
    if not presentation.chunks:
        raise SteganosError(
            ERR_ZKTLS_TRANSCRIPT_MISMATCH,
            "zktls presentation contains no transcript chunks",
            status="INVALID_DOCUMENT",
        )
    if not presentation.revealed_ranges:
        raise SteganosError(
            ERR_ZKTLS_TRANSCRIPT_MISMATCH,
            "zktls presentation contains no revealed byte ranges",
            status="INVALID_DOCUMENT",
        )
    cursor = 0
    observed_revealed: list[tuple[int, int]] = []
    spans: list[RevealedSpan] = []

    for idx, chunk in enumerate(presentation.chunks):
        if chunk.start != cursor or chunk.end <= chunk.start or chunk.end > presentation.total_bytes:
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                f"transcript chunk {idx} range [{chunk.start}, {chunk.end}) breaks contiguous partition",
                status="INVALID_DOCUMENT",
            )
        if not _SHA256_HEX_RE.match(chunk.chunk_sha256):
            raise SteganosError(
                ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                f"transcript chunk {idx} has malformed chunk_sha256",
                status="INVALID_DOCUMENT",
            )
        if chunk.redacted:
            if chunk.revealed_b64 is not None:
                raise SteganosError(
                    ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                    f"redacted chunk {idx} must not carry revealed bytes",
                    status="INVALID_DOCUMENT",
                )
        else:
            if chunk.revealed_b64 is None:
                raise SteganosError(
                    ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                    f"revealed chunk {idx} is missing revealed_b64",
                    status="INVALID_DOCUMENT",
                )
            try:
                raw = base64.b64decode(chunk.revealed_b64, validate=True)
            except (ValueError, TypeError) as error:
                raise SteganosError(
                    ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                    f"revealed chunk {idx} has invalid base64 payload",
                    status="INVALID_DOCUMENT",
                ) from error
            if len(raw) != chunk.end - chunk.start:
                raise SteganosError(
                    ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                    f"revealed chunk {idx} byte length {len(raw)} != expected {chunk.end - chunk.start}",
                    status="INVALID_DOCUMENT",
                )
            actual_digest = compute_chunk_commitment(raw, salt_hex=chunk.salt_hex)
            if actual_digest != chunk.chunk_sha256:
                raise SteganosError(
                    ERR_ZKTLS_TRANSCRIPT_MISMATCH,
                    f"revealed chunk {idx} bytes at [{chunk.start}, {chunk.end}) do not match committed digest",
                    status="INVALID_DOCUMENT",
                )
            observed_revealed.append((chunk.start, chunk.end))
            text = raw.decode("utf-8", errors="replace")
            spans.append(
                RevealedSpan(
                    span_id=f"zktls:{presentation.transcript_sha256[:16]}:{chunk.start}:{chunk.end}",
                    locator_kind=ZKTLS_LOCATOR_KIND,
                    artifact_sha256=presentation.transcript_sha256,
                    start_offset=chunk.start,
                    end_offset=chunk.end,
                    quote_sha256=_sha256_bytes(raw),
                    text=text,
                    raw_b64=chunk.revealed_b64,
                )
            )
        cursor = chunk.end

    if cursor != presentation.total_bytes:
        raise SteganosError(
            ERR_ZKTLS_TRANSCRIPT_MISMATCH,
            f"transcript chunks cover {cursor} bytes, expected total_bytes={presentation.total_bytes}",
            status="INVALID_DOCUMENT",
        )
    if tuple(observed_revealed) != presentation.revealed_ranges:
        raise SteganosError(
            ERR_ZKTLS_TRANSCRIPT_MISMATCH,
            "revealed_ranges do not match revealed transcript chunks",
            status="INVALID_DOCUMENT",
        )
    computed_root = compute_transcript_commitment(presentation.chunks)
    if computed_root != presentation.transcript_sha256:
        raise SteganosError(
            ERR_ZKTLS_TRANSCRIPT_MISMATCH,
            "recomputed transcript Merkle root does not match transcript_sha256",
            status="INVALID_DOCUMENT",
        )
    return tuple(spans)


def verify_zktls_presentation(
    presentation: ZkTlsPresentation | Mapping[str, Any],
    *,
    pinned_notary_keys: Mapping[str, TrustedKey | Mapping[str, Any] | str],
    pinned_root_certs: Sequence[str | bytes | x509.Certificate],
    verified_at: datetime.datetime | str | None = None,
    production_profile: bool = True,
    raise_on_error: bool = True,
) -> ZkTlsVerificationResult:
    """Fail-closed cryptographic verification of a ``zktls_presentation``."""
    server_name = ""
    notary_key_id = ""
    transcript_sha256 = ""
    server_cert_sha256 = ""
    try:
        parsed = (
            presentation if isinstance(presentation, ZkTlsPresentation) else ZkTlsPresentation.from_dict(presentation)
        )
        server_name = parsed.server_name
        notary_key_id = parsed.notary_key_id
        transcript_sha256 = parsed.transcript_sha256
        server_cert_sha256 = parsed.server_cert_sha256

        if parsed.schema != ZKTLS_SCHEMA:
            raise SteganosError(
                ERR_INVALID_PRESENTATION,
                f"unsupported zkTLS schema {parsed.schema!r}; expected {ZKTLS_SCHEMA!r}",
                status="INVALID_DOCUMENT",
            )
        if parsed.locator_kind != ZKTLS_LOCATOR_KIND:
            raise SteganosError(
                ERR_INVALID_PRESENTATION,
                f"invalid locator_kind {parsed.locator_kind!r}; expected {ZKTLS_LOCATOR_KIND!r}",
                status="INVALID_DOCUMENT",
            )
        if parsed.tls_version != "TLSv1.3":
            raise SteganosError(
                ERR_INVALID_PRESENTATION,
                f"unsupported TLS version {parsed.tls_version!r}; Steganos requires TLSv1.3",
                status="INVALID_DOCUMENT",
            )
        if not parsed.server_name.strip():
            raise SteganosError(
                ERR_UNTRUSTED_CERT_CHAIN,
                "server_name must be non-empty",
                status="INVALID_DOCUMENT",
            )
        try:
            session_dt = _parse_utc(parsed.session_timestamp)
        except NoesisError as error:
            raise SteganosError(
                ERR_INVALID_PRESENTATION,
                f"invalid session_timestamp: {error.message}",
                status="INVALID_DOCUMENT",
            ) from error
        verified_dt = _parse_utc(verified_at) if verified_at is not None else datetime.datetime.now(datetime.UTC)

        # 1. Notary trust check (refuses unpinned, self-signed, or local-test notary keys in production).
        notary_entry = _verify_notary_trust(
            parsed,
            pinned_notary_keys,
            verified_dt=verified_dt,
            production_profile=production_profile,
        )

        # 2. Server X.509 certificate chain, SAN hostname, and validity window against pinned root CAs.
        _verify_cert_chain(
            parsed,
            pinned_root_certs,
            session_dt=session_dt,
            verified_dt=verified_dt,
        )

        # 3. TLS 1.3 transcript chunk commitments, revealed offsets, and Merkle root.
        revealed_spans = _verify_transcript_and_extract_spans(parsed)

        # 4. Notary cryptographic signature over canonical transcript commitment.
        if not _verify_signature(notary_entry.public_key_pem, parsed.signed_payload(), parsed.signature_b64):
            raise SteganosError(
                ERR_ZKTLS_SIGNATURE_INVALID,
                f"notary signature failed verification for key {notary_entry.key_id!r}",
                status="INVALID_DOCUMENT",
            )

        return ZkTlsVerificationResult(
            valid=True,
            status="VERIFIED",
            verdict="SUPPORTED",
            locator_kind=ZKTLS_LOCATOR_KIND,
            server_name=parsed.server_name,
            notary_key_id=parsed.notary_key_id,
            transcript_sha256=parsed.transcript_sha256,
            server_cert_sha256=parsed.server_cert_sha256,
            revealed_spans=revealed_spans,
        )
    except SteganosError as error:
        if raise_on_error:
            raise
        return ZkTlsVerificationResult(
            valid=False,
            status=error.status,
            verdict="REFUTED",
            locator_kind=ZKTLS_LOCATOR_KIND,
            server_name=server_name,
            notary_key_id=notary_key_id,
            transcript_sha256=transcript_sha256,
            server_cert_sha256=server_cert_sha256,
            revealed_spans=(),
            error_code=error.code,
            reason=error.message,
        )


# ---------------------------------------------------------------------------
# TEE / ZK Attestation Quote Verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AttestationQuote:
    """Hardware TEE (Intel TDX / AMD SEV-SNP) or external ZK attestation quote."""

    attestation_kind: AttestationKind
    measurement_digest: str
    inputs_commitment_sha256: str
    verdict_digest: str
    report_data_sha256: str
    issued_at: str
    attester_key_id: str
    signature_b64: str
    quote_nonce: str
    schema: str = ATTESTATION_SCHEMA
    image_ref: str | None = None
    attester_is_local_test: bool = False
    attester_self_signed: bool = False

    def signed_payload(self) -> bytes:
        return _canonical_json_bytes(
            {
                "schema": self.schema,
                "attestation_kind": self.attestation_kind,
                "measurement_digest": self.measurement_digest,
                "inputs_commitment_sha256": self.inputs_commitment_sha256,
                "verdict_digest": self.verdict_digest,
                "report_data_sha256": self.report_data_sha256,
                "issued_at": self.issued_at,
                "attester_key_id": self.attester_key_id,
                "quote_nonce": self.quote_nonce,
                "image_ref": self.image_ref,
            }
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "attestation_kind": self.attestation_kind,
            "measurement_digest": self.measurement_digest,
            "inputs_commitment_sha256": self.inputs_commitment_sha256,
            "verdict_digest": self.verdict_digest,
            "report_data_sha256": self.report_data_sha256,
            "issued_at": self.issued_at,
            "attester_key_id": self.attester_key_id,
            "signature_b64": self.signature_b64,
            "quote_nonce": self.quote_nonce,
            "image_ref": self.image_ref,
            "attester_is_local_test": self.attester_is_local_test,
            "attester_self_signed": self.attester_self_signed,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AttestationQuote:
        if not isinstance(data, Mapping):
            raise SteganosError(ERR_UNATTESTED_MEASUREMENT, "attestation quote must be a mapping", status="REFUTED")
        kind = str(data.get("attestation_kind", ""))
        if kind not in SUPPORTED_ATTESTATION_KINDS:
            raise SteganosError(
                ERR_UNATTESTED_MEASUREMENT,
                f"unsupported attestation_kind {kind!r}; expected one of {sorted(SUPPORTED_ATTESTATION_KINDS)}",
                status="REFUTED",
            )
        typed_kind: AttestationKind = kind  # type: ignore[assignment]
        image_ref = data.get("image_ref")
        return cls(
            schema=str(data.get("schema", "")),
            attestation_kind=typed_kind,
            measurement_digest=str(data.get("measurement_digest", "")),
            inputs_commitment_sha256=str(data.get("inputs_commitment_sha256", "")),
            verdict_digest=str(data.get("verdict_digest", "")),
            report_data_sha256=str(data.get("report_data_sha256", "")),
            issued_at=str(data.get("issued_at", "")),
            attester_key_id=str(data.get("attester_key_id", "")),
            signature_b64=str(data.get("signature_b64", "")),
            quote_nonce=str(data.get("quote_nonce", "")),
            image_ref=str(image_ref) if image_ref is not None else None,
            attester_is_local_test=bool(data.get("attester_is_local_test", False)),
            attester_self_signed=bool(data.get("attester_self_signed", False)),
        )


def build_attestation_quote(
    *,
    attestation_kind: AttestationKind,
    measurement_digest: str,
    inputs_commitment_sha256: str,
    verdict_digest: str,
    attester_key_id: str,
    attester_private_key: SigningPrivateKey,
    issued_at: str | None = None,
    quote_nonce: str | None = None,
    image_ref: str | None = None,
    attester_is_local_test: bool = False,
    attester_self_signed: bool = False,
) -> AttestationQuote:
    """Create a cryptographically signed TEE (TDX/SEV-SNP) or ZK attestation quote."""
    norm_measurement = _normalize_measurement(measurement_digest)
    if norm_measurement is None:
        raise SteganosError(
            ERR_UNATTESTED_MEASUREMENT,
            f"invalid measurement_digest {measurement_digest!r}",
            status="REFUTED",
        )
    ts = parse(issued_at) if issued_at is not None else now()
    nonce = quote_nonce or secrets.token_hex(16)
    report_data = compute_report_data_digest(norm_measurement, inputs_commitment_sha256, verdict_digest)
    unsigned = AttestationQuote(
        attestation_kind=attestation_kind,
        measurement_digest=norm_measurement,
        inputs_commitment_sha256=inputs_commitment_sha256,
        verdict_digest=verdict_digest,
        report_data_sha256=report_data,
        issued_at=ts,
        attester_key_id=attester_key_id,
        signature_b64="",
        quote_nonce=nonce,
        image_ref=image_ref,
        attester_is_local_test=attester_is_local_test,
        attester_self_signed=attester_self_signed,
    )
    sig = _sign_bytes(attester_private_key, unsigned.signed_payload())
    return AttestationQuote(
        attestation_kind=unsigned.attestation_kind,
        measurement_digest=unsigned.measurement_digest,
        inputs_commitment_sha256=unsigned.inputs_commitment_sha256,
        verdict_digest=unsigned.verdict_digest,
        report_data_sha256=unsigned.report_data_sha256,
        issued_at=unsigned.issued_at,
        attester_key_id=unsigned.attester_key_id,
        signature_b64=sig,
        quote_nonce=unsigned.quote_nonce,
        schema=unsigned.schema,
        image_ref=unsigned.image_ref,
        attester_is_local_test=unsigned.attester_is_local_test,
        attester_self_signed=unsigned.attester_self_signed,
    )


def _check_measurement_pinned(
    measurement_digest: str,
    pinned_measurements: Sequence[str],
) -> str:
    norm_measurement = _normalize_measurement(measurement_digest)
    if norm_measurement is None:
        raise SteganosError(
            ERR_UNATTESTED_MEASUREMENT,
            f"malformed measurement_digest {measurement_digest!r}",
            status="REFUTED",
        )
    pinned_set = {
        norm
        for raw in pinned_measurements
        if isinstance(raw, str) and (norm := _normalize_measurement(raw)) is not None
    }
    if not pinned_set or norm_measurement not in pinned_set:
        raise SteganosError(
            ERR_UNATTESTED_MEASUREMENT,
            f"measurement_digest {norm_measurement!r} is not in pinned Oikos image measurements",
            status="REFUTED",
        )
    return norm_measurement


def verify_attestation_quote(
    quote: AttestationQuote | Mapping[str, Any],
    *,
    pinned_measurements: Sequence[str],
    pinned_attester_keys: Mapping[str, TrustedKey | Mapping[str, Any] | str],
    expected_inputs_commitment: str | None = None,
    expected_verdict_digest: str | None = None,
    production_profile: bool = True,
    raise_on_error: bool = True,
) -> dict[str, Any]:
    """Verify a TEE/ZK attestation quote against pinned Oikos image measurements and attester keys."""
    try:
        parsed = quote if isinstance(quote, AttestationQuote) else AttestationQuote.from_dict(quote)
        if parsed.schema != ATTESTATION_SCHEMA:
            raise SteganosError(
                ERR_UNATTESTED_MEASUREMENT,
                f"unsupported attestation schema {parsed.schema!r}; expected {ATTESTATION_SCHEMA!r}",
                status="REFUTED",
            )
        norm_measurement = _check_measurement_pinned(parsed.measurement_digest, pinned_measurements)
        for field_name, digest_val in (
            ("inputs_commitment_sha256", parsed.inputs_commitment_sha256),
            ("verdict_digest", parsed.verdict_digest),
            ("report_data_sha256", parsed.report_data_sha256),
        ):
            if not _SHA256_HEX_RE.match(digest_val):
                raise SteganosError(
                    ERR_ATTESTATION_BINDING_MISMATCH,
                    f"attestation quote {field_name} is not a valid SHA-256 hex digest",
                    status="REFUTED",
                )
        expected_report_data = compute_report_data_digest(
            norm_measurement,
            parsed.inputs_commitment_sha256,
            parsed.verdict_digest,
        )
        if parsed.report_data_sha256 != expected_report_data:
            raise SteganosError(
                ERR_ATTESTATION_BINDING_MISMATCH,
                "attestation quote report_data_sha256 does not bind (measurement, inputs, verdict)",
                status="REFUTED",
            )
        if expected_inputs_commitment is not None and parsed.inputs_commitment_sha256 != expected_inputs_commitment:
            raise SteganosError(
                ERR_ATTESTATION_BINDING_MISMATCH,
                "attestation quote inputs_commitment_sha256 does not match bundle inputs",
                status="REFUTED",
            )
        if expected_verdict_digest is not None and parsed.verdict_digest != expected_verdict_digest:
            raise SteganosError(
                ERR_ATTESTATION_BINDING_MISMATCH,
                "attestation quote verdict_digest does not match bundle verdict",
                status="REFUTED",
            )
        if production_profile and (parsed.attester_is_local_test or parsed.attester_self_signed):
            raise SteganosError(
                ERR_SELF_SIGNED_ATTESTER_REFUSED,
                "self-signed or local-test attestation keys are refused in production profiles",
                status="REFUTED",
            )
        if not parsed.attester_key_id or parsed.attester_key_id not in pinned_attester_keys:
            raise SteganosError(
                ERR_UNPINNED_ATTESTER_KEY,
                f"attester_key_id {parsed.attester_key_id!r} is not in pinned_attester_keys",
                status="REFUTED",
            )
        key_entry = TrustedKey.from_raw(parsed.attester_key_id, pinned_attester_keys[parsed.attester_key_id])
        if production_profile and (key_entry.is_local_test or key_entry.self_signed):
            raise SteganosError(
                ERR_SELF_SIGNED_ATTESTER_REFUSED,
                f"pinned attester key {key_entry.key_id!r} is marked local_test/self_signed",
                status="REFUTED",
            )
        if not _verify_signature(key_entry.public_key_pem, parsed.signed_payload(), parsed.signature_b64):
            raise SteganosError(
                ERR_ATTESTATION_SIGNATURE_INVALID,
                f"attestation quote signature verification failed for {key_entry.key_id!r}",
                status="REFUTED",
            )
        return {
            "valid": True,
            "status": "VERIFIED",
            "verdict": "SUPPORTED",
            "attestation_kind": parsed.attestation_kind,
            "measurement_digest": norm_measurement,
            "attester_key_id": parsed.attester_key_id,
            "report_data_sha256": parsed.report_data_sha256,
            "image_ref": parsed.image_ref,
        }
    except SteganosError as error:
        if raise_on_error:
            raise
        return {
            "valid": False,
            "status": error.status,
            "verdict": "REFUTED",
            "error_code": error.code,
            "reason": error.message,
        }


# ---------------------------------------------------------------------------
# Redacted-Attested Evidence Bundle Export & Verification (No-TLP-Downgrade)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RedactedSourceRecord:
    """A classified source record entering ``export_redacted_attested_bundle``."""

    source_id: str
    body: str
    source_tlp: str = "TLP:RED"
    origin_id: str = ""
    quotes: tuple[str, ...] = ()
    salt_hex: str | None = None
    predicate_satisfied: bool = True
    include_plaintext: bool = False


def _non_empty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _scan_no_tlp_downgrade(
    bundle: Mapping[str, Any],
    *,
    target_tlp: str,
    forbidden_plaintexts: Sequence[str] = (),
) -> None:
    """Fail-closed recursive guard ensuring zero restricted-TLP plaintext crosses into a lower-TLP bundle."""
    target_norm = _normalize_tlp(target_tlp)
    target_rank = TLP_ORDER[target_norm]

    redacted_raw = bundle.get("redacted_commitments")
    restricted_hashes: set[str] = set()
    if isinstance(redacted_raw, Sequence) and not isinstance(redacted_raw, str | bytes):
        for idx, item in enumerate(redacted_raw):
            if not isinstance(item, Mapping):
                raise SteganosError(
                    ERR_INVALID_BUNDLE,
                    f"redacted_commitments[{idx}] must be a mapping",
                    status="REFUTED",
                )
            for field in PLAINTEXT_FIELD_NAMES:
                if _non_empty_text(item.get(field)):
                    raise SteganosError(
                        ERR_TLP_LEAK_REFUSED,
                        f"redacted_commitments[{idx}] leaks plaintext in field {field!r}",
                        status="REFUTED",
                    )
            doc_hash = item.get("doc_sha256")
            body_hash = item.get("body_sha256")
            if isinstance(doc_hash, str):
                restricted_hashes.add(doc_hash)
            if isinstance(body_hash, str):
                restricted_hashes.add(body_hash)

    documents_raw = bundle.get("documents")
    if isinstance(documents_raw, Sequence) and not isinstance(documents_raw, str | bytes):
        for idx, doc in enumerate(documents_raw):
            if not isinstance(doc, Mapping):
                continue
            for tlp_key in TLP_FIELD_NAMES:
                tlp_val = doc.get(tlp_key)
                if isinstance(tlp_val, str) and TLP_ORDER.get(tlp_val.strip().upper(), 99) > target_rank:
                    raise SteganosError(
                        ERR_TLP_LEAK_REFUSED,
                        f"documents[{idx}] carries {tlp_val!r} body inside {target_norm} bundle",
                        status="REFUTED",
                    )
            doc_hash = doc.get("doc_sha256")
            doc_text = doc.get("text")
            if isinstance(doc_hash, str) and doc_hash in restricted_hashes:
                raise SteganosError(
                    ERR_TLP_LEAK_REFUSED,
                    f"documents[{idx}] exposes unredacted body for restricted commitment {doc_hash[:12]}",
                    status="REFUTED",
                )
            if isinstance(doc_text, str) and sha256(doc_text) in restricted_hashes:
                raise SteganosError(
                    ERR_TLP_LEAK_REFUSED,
                    f"documents[{idx}] text hash matches a restricted commitment in {target_norm} bundle",
                    status="REFUTED",
                )

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, Mapping):
            node_tlp_rank: int | None = None
            for tlp_key in TLP_FIELD_NAMES:
                tlp_val = node.get(tlp_key)
                if isinstance(tlp_val, str):
                    rank = TLP_ORDER.get(tlp_val.strip().upper())
                    if rank is None:
                        raise SteganosError(
                            ERR_TLP_LEAK_REFUSED,
                            f"unrecognized TLP classification {tlp_val!r} at {path}",
                            status="REFUTED",
                        )
                    node_tlp_rank = max(node_tlp_rank or -1, rank)
            node_is_restricted = (
                (node_tlp_rank is not None and node_tlp_rank > target_rank)
                or bool(node.get("redacted") is True)
                or (isinstance(node.get("doc_sha256"), str) and node["doc_sha256"] in restricted_hashes)
            )
            if node_is_restricted:
                for field in PLAINTEXT_FIELD_NAMES:
                    if _non_empty_text(node.get(field)):
                        raise SteganosError(
                            ERR_TLP_LEAK_REFUSED,
                            f"restricted-TLP plaintext field {field!r} refused at {path} inside {target_norm} bundle",
                            status="REFUTED",
                        )
            for key, value in node.items():
                _walk(value, f"{path}.{key}")
        elif isinstance(node, list | tuple):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(bundle, "bundle")

    if forbidden_plaintexts:
        serialized = json.dumps(bundle, sort_keys=True, ensure_ascii=False)
        for secret_text in forbidden_plaintexts:
            needle = secret_text.strip()
            if needle and needle in serialized:
                raise SteganosError(
                    ERR_TLP_LEAK_REFUSED,
                    f"restricted-TLP plaintext detected in serialized {target_norm} bundle",
                    status="REFUTED",
                )


def _redact_answer_for_tlp(
    answer: Mapping[str, Any],
    *,
    restricted_hashes: set[str],
    doc_tlp_map: Mapping[str, str],
    target_tlp: str,
    allow_unredacted_restricted: bool,
) -> dict[str, Any]:
    target_norm = _normalize_tlp(target_tlp)

    def _process_citation(citation: Mapping[str, Any]) -> dict[str, Any]:
        doc_hash = str(citation.get("doc_sha256", ""))
        cit_tlp = str(citation.get("source_tlp") or citation.get("tlp") or doc_tlp_map.get(doc_hash, target_norm))
        if doc_hash in restricted_hashes or _is_restricted_tlp(cit_tlp, target_norm):
            if allow_unredacted_restricted:
                raise SteganosError(
                    ERR_TLP_LEAK_REFUSED,
                    f"refused to copy {cit_tlp} citation plaintext into {target_norm} bundle",
                    status="REFUTED",
                )
            return {
                "pub_id": str(citation.get("pub_id", "")),
                "doc_sha256": doc_hash,
                "start_char": citation.get("start_char"),
                "end_char": citation.get("end_char"),
                "quote_sha256": str(citation.get("quote_sha256", "")),
                "stance": citation.get("stance"),
                "judged_by": str(citation.get("judged_by", "")),
                "source_tlp": _normalize_tlp(cit_tlp),
                "redacted": True,
                "valid_at": citation.get("valid_at"),
                "recorded_at": citation.get("recorded_at"),
            }
        return dict(citation)

    redacted_citations = [_process_citation(c) for c in answer.get("citations", ())]
    ledger_raw = answer.get("ledger") or {}
    redacted_undecided = [_process_citation(c) for c in ledger_raw.get("undecided", ())]

    base_answer: dict[str, Any] = {
        "schema": str(answer.get("schema", "noesis.answer-v1")),
        "claim": str(answer["claim"]),
        "verdict": str(answer["verdict"]),
        "reason": str(answer.get("reason", "")),
        "as_of": dict(answer["as_of"]),
        "area": answer.get("area"),
        "min_independent_origins": int(answer["min_independent_origins"]),
        "effective_origins": int(answer["effective_origins"]),
        "citations": redacted_citations,
        "table": answer.get("table"),
        "origins": answer.get("origins", {"supports": {}, "refutes": {}}),
        "ledger": {
            "contradictions": list(ledger_raw.get("contradictions", ())),
            "missing": list(ledger_raw.get("missing", ())),
            "undecided": redacted_undecided,
        },
    }
    return base_answer | {"answer_id": _identify(base_answer)}


def export_redacted_attested_bundle(
    *,
    found: Evidence | None = None,
    records: Sequence[RedactedSourceRecord] = (),
    claim: str | None = None,
    verdict: Literal["SUPPORTED", "REFUTED", "ABSTAIN"] | None = None,
    reason: str | None = None,
    as_of: AsOf | None = None,
    area: str | None = None,
    min_independent_origins: int = 2,
    target_tlp: str = "TLP:GREEN",
    default_source_tlp: str = "TLP:RED",
    source_tlp_by_doc: Mapping[str, str] | None = None,
    commitment_salts: Mapping[str, str] | None = None,
    predicate_summary: Mapping[str, Any] | None = None,
    attestation_quote: AttestationQuote | Mapping[str, Any] | None = None,
    attestation_kind: AttestationKind = "intel_tdx",
    measurement_digest: str | None = None,
    attester_key_id: str | None = None,
    attester_private_key: SigningPrivateKey | None = None,
    image_ref: str | None = None,
    pinned_measurements: Sequence[str] = (),
    pinned_attester_keys: Mapping[str, TrustedKey | Mapping[str, Any] | str] | None = None,
    allow_unredacted_restricted: bool = False,
    extra_spans: Sequence[Mapping[str, Any]] = (),
    production_profile: bool = True,
) -> dict[str, Any]:
    """Export a ``redacted_attested`` ``noesis.evidence-bundle-v1`` with zero restricted-TLP plaintext leakage.

    Supports exporting either from a verified Noesis :class:`Evidence` object or from an
    explicit sequence of classified :class:`RedactedSourceRecord` inputs (for cross-TLP
    aggregate proofs such as *"3 independent TLP:RED records observe indicator X"*).
    """
    target_norm = _normalize_tlp(target_tlp)
    default_src_norm = _normalize_tlp(default_source_tlp)
    if allow_unredacted_restricted:
        raise SteganosError(
            ERR_TLP_LEAK_REFUSED,
            f"allow_unredacted_restricted=True is refused when exporting {target_norm} redacted_attested bundle",
            status="REFUTED",
        )

    redacted_commitments: list[dict[str, Any]] = []
    public_documents: list[dict[str, Any]] = []
    public_publications: list[dict[str, Any]] = []
    public_lineage: list[dict[str, Any]] = []
    restricted_hashes: set[str] = set()
    forbidden_plaintexts: list[str] = []
    doc_tlp_map: dict[str, str] = {}
    max_source_rank = TLP_ORDER[target_norm]
    max_source_tlp = target_norm
    independent_origin_ids: set[str] = set()

    if found is not None:
        tlp_lookup = {k: _normalize_tlp(v) for k, v in (source_tlp_by_doc or {}).items()}
        pub_by_doc = {pub.doc_sha256: pub for pub in (*found.publications, *found.lineage)}
        for doc_hash, body in sorted(found.bodies.items()):
            src_tlp = tlp_lookup.get(doc_hash, default_src_norm)
            doc_tlp_map[doc_hash] = src_tlp
            if TLP_ORDER[src_tlp] > max_source_rank:
                max_source_rank = TLP_ORDER[src_tlp]
                max_source_tlp = src_tlp
            pub = pub_by_doc.get(doc_hash)
            origin_ref = (pub.publisher or pub.source_key) if pub is not None else doc_hash
            independent_origin_ids.add(origin_ref)
            if _is_restricted_tlp(src_tlp, target_norm):
                restricted_hashes.add(doc_hash)
                forbidden_plaintexts.append(body)
                salt = (commitment_salts or {}).get(doc_hash) or secrets.token_hex(32)
                salt_sha256 = sha256(salt)
                body_sha256 = sha256(body)
                redacted_commitments.append(
                    {
                        "doc_sha256": doc_hash,
                        "body_sha256": body_sha256,
                        "commitment_salt_sha256": salt_sha256,
                        "salted_commitment_sha256": compute_salted_body_commitment(body_sha256, salt_sha256),
                        "source_tlp": src_tlp,
                        "redacted": True,
                        "origin_commitment_sha256": _sha256_bytes(
                            f"steganos:origin:v1:{salt_sha256}:{origin_ref}".encode()
                        ),
                        "predicate_satisfied": True,
                    }
                )
            else:
                public_documents.append({"doc_sha256": doc_hash, "text": body, "source_tlp": src_tlp})
                if pub is not None:
                    public_publications.append(pub.as_dict())

        claim_stripped = str(found.answer.get("claim", "")).strip()
        for citation in found.answer.get("citations", ()):
            c_doc = str(citation.get("doc_sha256", ""))
            if c_doc in restricted_hashes and _non_empty_text(citation.get("quote")):
                q_str = str(citation["quote"]).strip()
                if q_str != claim_stripped:
                    forbidden_plaintexts.append(q_str)
        for citation in (found.answer.get("ledger") or {}).get("undecided", ()):
            c_doc = str(citation.get("doc_sha256", ""))
            if c_doc in restricted_hashes and _non_empty_text(citation.get("quote")):
                q_str = str(citation["quote"]).strip()
                if q_str != claim_stripped:
                    forbidden_plaintexts.append(q_str)

        public_lineage = [pub.as_dict() for pub in found.lineage if pub.doc_sha256 not in restricted_hashes]
        redacted_answer = _redact_answer_for_tlp(
            found.answer,
            restricted_hashes=restricted_hashes,
            doc_tlp_map=doc_tlp_map,
            target_tlp=target_norm,
            allow_unredacted_restricted=False,
        )
    elif records:
        if not claim or not claim.strip():
            raise SteganosError(ERR_INVALID_BUNDLE, "claim is required when exporting from records", status="REFUTED")
        satisfied_origins: set[str] = set()
        redacted_citations_out: list[dict[str, Any]] = []
        effective_as_of = as_of or AsOf.of(None, None)

        for rec in records:
            src_tlp = _normalize_tlp(rec.source_tlp)
            if TLP_ORDER[src_tlp] > max_source_rank:
                max_source_rank = TLP_ORDER[src_tlp]
                max_source_tlp = src_tlp
            origin_ref = rec.origin_id or rec.source_id
            if rec.predicate_satisfied:
                satisfied_origins.add(origin_ref)
            independent_origin_ids.add(origin_ref)
            body_sha256 = sha256(rec.body)
            doc_tlp_map[body_sha256] = src_tlp

            if _is_restricted_tlp(src_tlp, target_norm):
                if rec.include_plaintext:
                    raise SteganosError(
                        ERR_TLP_LEAK_REFUSED,
                        f"record {rec.source_id!r} ({src_tlp}) requested include_plaintext inside {target_norm} bundle",
                        status="REFUTED",
                    )
                restricted_hashes.add(body_sha256)
                forbidden_plaintexts.append(rec.body)
                forbidden_plaintexts.extend(q for q in rec.quotes if q.strip())
                salt = rec.salt_hex or secrets.token_hex(32)
                salt_sha256 = sha256(salt)
                redacted_commitments.append(
                    {
                        "doc_sha256": body_sha256,
                        "body_sha256": body_sha256,
                        "commitment_salt_sha256": salt_sha256,
                        "salted_commitment_sha256": compute_salted_body_commitment(body_sha256, salt_sha256),
                        "source_tlp": src_tlp,
                        "redacted": True,
                        "origin_commitment_sha256": _sha256_bytes(
                            f"steganos:origin:v1:{salt_sha256}:{origin_ref}".encode()
                        ),
                        "predicate_satisfied": bool(rec.predicate_satisfied),
                    }
                )
                redacted_citations_out.append(
                    {
                        "pub_id": _sha256_bytes(f"steganos:pub:v1:{salt_sha256}:{rec.source_id}".encode()),
                        "doc_sha256": body_sha256,
                        "quote_sha256": sha256(rec.quotes[0]) if rec.quotes else body_sha256,
                        "stance": "supports" if rec.predicate_satisfied else "refutes",
                        "judged_by": "steganos:attested-predicate",
                        "source_tlp": src_tlp,
                        "redacted": True,
                    }
                )
            else:
                public_documents.append({"doc_sha256": body_sha256, "text": rec.body, "source_tlp": src_tlp})

        effective_origins = len(satisfied_origins)
        computed_verdict: Literal["SUPPORTED", "REFUTED", "ABSTAIN"] = (
            verdict
            if verdict is not None
            else ("SUPPORTED" if effective_origins >= min_independent_origins else "ABSTAIN")
        )
        computed_reason = (
            reason
            if reason is not None
            else (
                f"{effective_origins} independent committed origins satisfy the predicate "
                f"({min_independent_origins} required)"
            )
        )
        raw_answer: dict[str, Any] = {
            "schema": "noesis.answer-v1",
            "claim": claim.strip(),
            "verdict": computed_verdict,
            "reason": computed_reason,
            "as_of": effective_as_of.as_dict(),
            "area": area,
            "min_independent_origins": min_independent_origins,
            "effective_origins": effective_origins,
            "citations": redacted_citations_out,
            "table": None,
            "origins": {
                "supports": {
                    "method": "steganos-committed-origins-v1",
                    "publications": len(records),
                    "effective_origins": effective_origins,
                    "clusters": [],
                    "links": [],
                },
                "refutes": {
                    "method": "steganos-committed-origins-v1",
                    "publications": 0,
                    "effective_origins": 0,
                    "clusters": [],
                    "links": [],
                },
            },
            "ledger": {"contradictions": [], "missing": [], "undecided": []},
        }
        redacted_answer = raw_answer | {"answer_id": _identify(raw_answer)}
    else:
        raise SteganosError(
            ERR_INVALID_BUNDLE,
            "export_redacted_attested_bundle requires either `found` (Evidence) or `records`",
            status="REFUTED",
        )

    # Check any extra spans passed by callers for forbidden restricted-TLP plaintext.
    for idx, span in enumerate(extra_spans):
        span_tlp = str(span.get("source_tlp") or span.get("tlp") or default_src_norm)
        if _is_restricted_tlp(span_tlp, target_norm):
            for field in PLAINTEXT_FIELD_NAMES:
                if _non_empty_text(span.get(field)):
                    raise SteganosError(
                        ERR_TLP_LEAK_REFUSED,
                        f"extra_spans[{idx}] attempts to embed {span_tlp} plaintext field {field!r} in {target_norm}",
                        status="REFUTED",
                    )

    summary: dict[str, Any] = {
        "claim": redacted_answer["claim"],
        "verdict": redacted_answer["verdict"],
        "target_tlp": target_norm,
        "source_tlp_max": max_source_tlp,
        "restricted_source_count": len(redacted_commitments),
        "public_source_count": len(public_documents),
        "independent_origins": redacted_answer["effective_origins"],
        "min_independent_origins": redacted_answer["min_independent_origins"],
    }
    if predicate_summary:
        summary |= dict(predicate_summary)

    inputs_commitment_sha256 = compute_inputs_commitment(redacted_commitments, public_documents)
    verdict_digest = compute_verdict_digest(redacted_answer, summary, target_norm)

    if attestation_quote is not None:
        quote_obj = (
            attestation_quote
            if isinstance(attestation_quote, AttestationQuote)
            else AttestationQuote.from_dict(attestation_quote)
        )
    elif attester_private_key is not None and measurement_digest is not None and attester_key_id is not None:
        quote_obj = build_attestation_quote(
            attestation_kind=attestation_kind,
            measurement_digest=measurement_digest,
            inputs_commitment_sha256=inputs_commitment_sha256,
            verdict_digest=verdict_digest,
            attester_key_id=attester_key_id,
            attester_private_key=attester_private_key,
            image_ref=image_ref,
        )
    else:
        raise SteganosError(
            ERR_UNATTESTED_MEASUREMENT,
            "redacted_attested export requires an attestation_quote or attester signing credentials",
            status="REFUTED",
        )

    unsigned_bundle: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "bundle_mode": BUNDLE_MODE_REDACTED_ATTESTED,
        "target_tlp": target_norm,
        "created_at": now(),
        "answer": redacted_answer,
        "predicate_summary": summary,
        "publications": public_publications,
        "lineage": public_lineage,
        "documents": public_documents,
        "redacted_commitments": redacted_commitments,
        "inputs_commitment_sha256": inputs_commitment_sha256,
        "verdict_digest": verdict_digest,
        "attestation": quote_obj.as_dict(),
    }
    made = unsigned_bundle | {"bundle_sha256": _identify(unsigned_bundle)}

    # Fail-closed TLP leak scan against all restricted source bodies & quotes BEFORE returning.
    _scan_no_tlp_downgrade(made, target_tlp=target_norm, forbidden_plaintexts=forbidden_plaintexts)

    # Verify offline self-consistency & attestation before handing out the bundle.
    verify_redacted_attested_bundle(
        made,
        pinned_measurements=pinned_measurements,
        pinned_attester_keys=pinned_attester_keys,
        forbidden_plaintexts=forbidden_plaintexts,
        production_profile=production_profile,
        raise_on_error=True,
    )
    return made


def verify_redacted_attested_bundle(
    bundle: Mapping[str, Any],
    *,
    pinned_measurements: Sequence[str] | None = None,
    pinned_attester_keys: Mapping[str, TrustedKey | Mapping[str, Any] | str] | None = None,
    forbidden_plaintexts: Sequence[str] = (),
    production_profile: bool = True,
    raise_on_error: bool = True,
) -> dict[str, Any]:
    """Fail-closed offline verification of a ``redacted_attested`` evidence bundle."""
    try:
        if not isinstance(bundle, Mapping):
            raise SteganosError(ERR_INVALID_BUNDLE, "bundle must be a JSON object", status="REFUTED")
        if bundle.get("schema") not in ACCEPTED_BUNDLE_SCHEMAS:
            raise SteganosError(
                ERR_INVALID_BUNDLE,
                f"unsupported bundle schema {bundle.get('schema')!r}",
                status="REFUTED",
            )
        if bundle.get("bundle_mode") != BUNDLE_MODE_REDACTED_ATTESTED:
            raise SteganosError(
                ERR_INVALID_BUNDLE,
                f"expected bundle_mode={BUNDLE_MODE_REDACTED_ATTESTED!r}",
                status="REFUTED",
            )
        target_tlp_raw = bundle.get("target_tlp")
        if not isinstance(target_tlp_raw, str):
            raise SteganosError(ERR_INVALID_BUNDLE, "bundle is missing target_tlp", status="REFUTED")
        target_norm = _normalize_tlp(target_tlp_raw)

        # 1. Strict No-TLP-Downgrade Guard FIRST (never mask a TLP leak behind a digest mismatch).
        _scan_no_tlp_downgrade(bundle, target_tlp=target_norm, forbidden_plaintexts=forbidden_plaintexts)

        # 2. Check pinned Oikos measurement digest early so unrecognized measurements always yield UNATTESTED_MEASUREMENT.
        attestation_raw = bundle.get("attestation")
        if not isinstance(attestation_raw, Mapping):
            raise SteganosError(
                ERR_UNATTESTED_MEASUREMENT,
                "redacted_attested bundle is missing attestation quote",
                status="REFUTED",
            )
        quote_obj = AttestationQuote.from_dict(attestation_raw)
        _check_measurement_pinned(quote_obj.measurement_digest, pinned_measurements or ())

        # 3. Bundle digest integrity check.
        expected_sha = bundle.get("bundle_sha256")
        if not isinstance(expected_sha, str) or not _SHA256_HEX_RE.match(expected_sha):
            raise SteganosError(ERR_INVALID_BUNDLE, "bundle_sha256 is missing or malformed", status="REFUTED")
        computed_sha = _identify({k: v for k, v in bundle.items() if k != "bundle_sha256"})
        if computed_sha != expected_sha:
            raise SteganosError(
                "bundle_digest_mismatch",
                "the redacted_attested bundle was modified after creation",
                status="REFUTED",
            )

        # 4. Validate commitments, public documents, and verdict digest bindings.
        redacted_commitments = bundle.get("redacted_commitments")
        documents = bundle.get("documents")
        answer = bundle.get("answer")
        predicate_summary = bundle.get("predicate_summary")
        if (
            not isinstance(redacted_commitments, Sequence)
            or isinstance(redacted_commitments, str | bytes)
            or not isinstance(documents, Sequence)
            or isinstance(documents, str | bytes)
            or not isinstance(answer, Mapping)
            or not isinstance(predicate_summary, Mapping)
        ):
            raise SteganosError(ERR_INVALID_BUNDLE, "bundle is missing required structural sections", status="REFUTED")

        for idx, item in enumerate(redacted_commitments):
            if not isinstance(item, Mapping):
                raise SteganosError(
                    ERR_INVALID_BUNDLE,
                    f"redacted_commitments[{idx}] must be a mapping",
                    status="REFUTED",
                )
            if item.get("redacted") is not True:
                raise SteganosError(
                    ERR_TLP_LEAK_REFUSED,
                    f"redacted_commitments[{idx}] must declare redacted=true",
                    status="REFUTED",
                )
            body_sha256 = str(item.get("body_sha256", ""))
            salt_sha256 = str(item.get("commitment_salt_sha256", ""))
            salted = str(item.get("salted_commitment_sha256", ""))
            doc_sha256 = str(item.get("doc_sha256", ""))
            if not all(_SHA256_HEX_RE.match(d) for d in (doc_sha256, body_sha256, salt_sha256, salted)):
                raise SteganosError(
                    ERR_INVALID_BUNDLE,
                    f"redacted_commitments[{idx}] contains malformed SHA-256 commitment",
                    status="REFUTED",
                )
            if compute_salted_body_commitment(body_sha256, salt_sha256) != salted:
                raise SteganosError(
                    ERR_INVALID_BUNDLE,
                    f"redacted_commitments[{idx}] salted_commitment_sha256 mismatch",
                    status="REFUTED",
                )

        for idx, doc in enumerate(documents):
            if not isinstance(doc, Mapping) or not isinstance(doc.get("text"), str):
                raise SteganosError(ERR_INVALID_BUNDLE, f"documents[{idx}] is malformed", status="REFUTED")
            if sha256(doc["text"]) != doc.get("doc_sha256"):
                raise SteganosError(
                    "document_digest_mismatch",
                    f"public document {doc.get('doc_sha256')} digest mismatch",
                    status="REFUTED",
                )

        expected_inputs = compute_inputs_commitment(redacted_commitments, documents)
        if bundle.get("inputs_commitment_sha256") != expected_inputs:
            raise SteganosError(
                ERR_ATTESTATION_BINDING_MISMATCH,
                "bundle inputs_commitment_sha256 does not match committed inputs",
                status="REFUTED",
            )
        expected_verdict = compute_verdict_digest(answer, predicate_summary, target_norm)
        if bundle.get("verdict_digest") != expected_verdict:
            raise SteganosError(
                ERR_ATTESTATION_BINDING_MISMATCH,
                "bundle verdict_digest does not match answer and predicate_summary",
                status="REFUTED",
            )

        # 5. Full cryptographic attestation quote verification.
        attestation_report = verify_attestation_quote(
            quote_obj,
            pinned_measurements=pinned_measurements or (),
            pinned_attester_keys=pinned_attester_keys or {},
            expected_inputs_commitment=expected_inputs,
            expected_verdict_digest=expected_verdict,
            production_profile=production_profile,
            raise_on_error=True,
        )

        return {
            "valid": True,
            "status": "VERIFIED",
            "bundle_mode": BUNDLE_MODE_REDACTED_ATTESTED,
            "bundle_sha256": expected_sha,
            "target_tlp": target_norm,
            "answer_id": str(answer.get("answer_id", "")),
            "claim": str(answer.get("claim", "")),
            "verdict": str(answer.get("verdict", "")),
            "effective_origins": int(answer.get("effective_origins", 0)),
            "redacted_commitments": len(redacted_commitments),
            "documents": len(documents),
            "attestation_kind": attestation_report["attestation_kind"],
            "measurement_digest": attestation_report["measurement_digest"],
            "attester_key_id": attestation_report["attester_key_id"],
        }
    except SteganosError as error:
        if raise_on_error:
            raise
        return {
            "valid": False,
            "status": error.status,
            "verdict": "REFUTED",
            "bundle_mode": BUNDLE_MODE_REDACTED_ATTESTED,
            "error_code": error.code,
            "reason": error.message,
        }

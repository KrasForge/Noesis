"""Domain I v3.0 Air-Gap Audit Scope Registry, Bloom Exporter & Gate G0 Custody Sieve (MEV-101 / SAB-MEV-01).

Enforces strict separation between defensive ``engagement_airgap`` client audits (``kb_audit_*``)
and proprietary long-tail MEV search pipelines:
- ``AirgapAuditScopeRegistry`` maintains an isolated SHA-256 registry (DuckDB or JSON, mode ``0600``)
  of contract addresses, bytecode hashes, repository remotes, and deployer entities associated with
  any active or historical ``engagement_airgap`` audit. Plaintext addresses/remotes are never stored.
- ``export_engagement_airgap_bloom`` emits a deterministic ``engagement_airgap.bloom`` artifact
  (mode ``0600``) containing zero plaintext engagement data — only domain-separated SHA-256 hashes,
  a deterministic bloom bitset, ``airgap_registry_sha256``, and an integrity ``artifact_sha256``.
- ``check_airgap_exclusion`` and ``filter_g0_candidates`` enforce fail-closed
  ``CUSTODY_BLOCKED_AUDIT_SCOPE`` on any match (address, bytecode hash, repo remote, or deployer)
  or whenever the bloom artifact is missing, unreadable, or corrupt.
"""

from __future__ import annotations

import base64
import bisect
import contextlib
import hashlib
import json
import math
import os
import re
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import duckdb

from ..errors import NoesisError
from ..times import now
from .basanos import AuditKb
from .federation import CustodyLatticeViolation

CUSTODY_BLOCKED_AUDIT_SCOPE = "CUSTODY_BLOCKED_AUDIT_SCOPE"

AIRGAP_REGISTRY_SCHEMA = "aristoteles.mev.engagement_airgap.registry-v1"
AIRGAP_BLOOM_SCHEMA = "aristoteles.mev.engagement_airgap.bloom-v1"
AIRGAP_CHECK_SCHEMA = "aristoteles.mev.airgap-check-v1"
AIRGAP_G0_FILTER_SCHEMA = "aristoteles.mev.g0-custody-filter-v1"
AIRGAP_HASH_DOMAIN = "noesis.airgap.v1"

ScopeKind = Literal["contract_address", "bytecode_hash", "repo_remote", "deployer", "employer"]
EngagementStatus = Literal["active", "historical"]

#: ``employer`` is the client itself: its name, web domain, LEI, Wikidata QID or ROR id (ADR-0023, CAREER-INV-02).
SCOPE_KINDS: tuple[ScopeKind, ...] = ("contract_address", "bytecode_hash", "repo_remote", "deployer", "employer")
#: Kinds that came later. They are left out of an artifact while there are none, so artifacts from before stay valid.
_LATER_KINDS: frozenset[str] = frozenset({"employer"})
VALID_ENGAGEMENT_STATUSES: frozenset[str] = frozenset({"active", "historical"})

DEFAULT_BLOOM_FPR = 1e-6
DEFAULT_BLOOM_MIN_BITS = 4096
MAX_BLOOM_BITS = 64 * 1024 * 1024  # 8 MiB bitset upper bound against corrupt bloom DoS
MAX_BLOOM_HASHES = 32

_ENGAGEMENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_EVM_ADDRESS_RE = re.compile(r"^(?:[A-Za-z0-9_-]+:){0,2}(?:0x)?([0-9a-fA-F]{40})$")
_HEX64_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{64})$")
_KECCAK64_RE = re.compile(r"^keccak256:(?:0x)?([0-9a-fA-F]{64})$", re.IGNORECASE)
_SHA256_PREFIX_RE = re.compile(r"^sha256:([0-9a-fA-F]{64})$", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SCP_REMOTE_RE = re.compile(r"^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):(.+)$")
_EMBEDDED_EVM_ADDR_RE = re.compile(r"(?:^|:)(0x[0-9a-fA-F]{40})(?::|$)")

_DEFAULT_PORTS: Mapping[str, int] = {"http": 80, "https": 443, "ssh": 22, "git": 9418}

_CANDIDATE_FIELD_MAP: Mapping[ScopeKind, tuple[str, ...]] = {
    "contract_address": (
        "contract_address",
        "contract_addresses",
        "address",
        "addresses",
        "pool_address",
        "target_address",
    ),
    "bytecode_hash": (
        "bytecode_hash",
        "bytecode_hashes",
        "code_hash",
        "code_hashes",
        "runtime_code_hash",
        "creation_code_hash",
    ),
    "repo_remote": (
        "repo_remote",
        "repo_remotes",
        "repo_url",
        "repo_urls",
        "repository",
        "repositories",
    ),
    "deployer": (
        "deployer",
        "deployers",
        "deployer_address",
        "deployer_entity",
    ),
    "employer": (
        "employer",
        "employers",
        "employer_name",
        "employer_domain",
        "employer_ids",
    ),
}

_LEGAL_FORM_RE = re.compile(
    r"\b(?:gmbh|ag|se|kg|kgaa|ug|ev|inc|incorporated|llc|ltd|limited|plc|corp|corporation|co|bv|nv|sa|sas|sarl|srl|spa|ab|oy|as|aps)\b\.?"
)
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$")
#: Public suffixes of two parts that employers in reach really use. A miss only makes the match narrower to one host.
_TWO_PART_SUFFIXES = frozenset(
    {
        "co.uk",
        "ac.uk",
        "org.uk",
        "gov.uk",
        "co.at",
        "or.at",
        "ac.at",
        "com.au",
        "co.nz",
        "co.jp",
        "com.br",
        "co.in",
        "com.sg",
    }
)

_REGISTRY_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS airgap_engagements (
    kb_id             VARCHAR PRIMARY KEY,
    engagement_id     VARCHAR NOT NULL,
    engagement_sha256 CHAR(64) NOT NULL,
    custody_class     VARCHAR NOT NULL,
    status            VARCHAR NOT NULL,
    registered_at     TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS airgap_scope_entries (
    entry_sha256      CHAR(64) NOT NULL,
    kb_id             VARCHAR NOT NULL,
    scope_kind        VARCHAR NOT NULL,
    recorded_at       TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (entry_sha256, kb_id, scope_kind)
);
"""


class AirgapAuditScopeViolation(NoesisError):
    """Fail-closed custody exception raised on ``CUSTODY_BLOCKED_AUDIT_SCOPE``."""

    def __init__(
        self,
        detail: str,
        *,
        matched_kinds: Sequence[str] = (),
        fail_closed: bool = False,
        fail_closed_reason: str | None = None,
    ) -> None:
        self.reason_code = CUSTODY_BLOCKED_AUDIT_SCOPE
        self.matched_kinds: tuple[str, ...] = tuple(sorted(set(matched_kinds)))
        self.fail_closed = fail_closed
        self.fail_closed_reason = fail_closed_reason
        super().__init__(CUSTODY_BLOCKED_AUDIT_SCOPE, detail)


def _normalize_engagement_id(engagement_id: str) -> tuple[str, str, str]:
    raw = engagement_id.strip()
    if not raw or not _ENGAGEMENT_ID_RE.fullmatch(raw):
        raise NoesisError(
            "invalid_engagement_id",
            f"engagement_id {engagement_id!r} must match [A-Za-z0-9][A-Za-z0-9_-]{{0,63}}",
        )
    lowered = raw.lower()
    if lowered.startswith("kb_audit_"):
        clean_id = lowered[len("kb_audit_") :]
        if not clean_id:
            raise NoesisError("invalid_engagement_id", "engagement_id after kb_audit_ prefix cannot be empty")
        kb_id = lowered
    else:
        clean_id = lowered
        kb_id = f"kb_audit_{clean_id}"
    eng_digest = hashlib.sha256(f"{AIRGAP_HASH_DOMAIN}:engagement:{kb_id}".encode()).hexdigest()
    return clean_id, kb_id, eng_digest


def canonicalize_scope_identifier(scope_kind: ScopeKind, value: str) -> str:
    """Canonicalize an audit-scope identifier prior to SHA-256 hashing."""
    if scope_kind not in SCOPE_KINDS:
        raise NoesisError("invalid_scope_kind", f"unsupported scope_kind {scope_kind!r}")
    if not isinstance(value, str):
        raise NoesisError("invalid_scope_identifier", f"{scope_kind} identifier must be a string")
    raw = value.strip()
    if not raw:
        raise NoesisError("invalid_scope_identifier", f"{scope_kind} identifier cannot be empty")

    if scope_kind == "contract_address":
        m = _EVM_ADDRESS_RE.fullmatch(raw)
        return f"0x{m.group(1).lower()}" if m else raw.lower()

    if scope_kind == "bytecode_hash":
        m_hex = _HEX64_RE.fullmatch(raw)
        if m_hex:
            return f"0x{m_hex.group(1).lower()}"
        m_keccak = _KECCAK64_RE.fullmatch(raw)
        if m_keccak:
            return f"0x{m_keccak.group(1).lower()}"
        m_sha = _SHA256_PREFIX_RE.fullmatch(raw)
        if m_sha:
            return f"sha256:{m_sha.group(1).lower()}"
        return raw.lower()

    if scope_kind == "repo_remote":
        m_scp = _SCP_REMOTE_RE.fullmatch(raw)
        if m_scp and "://" not in raw:
            host = m_scp.group(1).lower()
            repo_path = m_scp.group(2)
        elif "://" in raw:
            parsed = urlsplit(raw)
            hostname = (parsed.hostname or "").lower()
            scheme = parsed.scheme.lower()
            port = parsed.port
            host = f"{hostname}:{port}" if (port is not None and _DEFAULT_PORTS.get(scheme) != port) else hostname
            repo_path = parsed.path
        else:
            cleaned = raw.lstrip("/").rstrip("/")
            if cleaned.lower().endswith(".git"):
                cleaned = cleaned[:-4]
            return cleaned.lower()
        repo_path = repo_path.strip().lstrip("/").rstrip("/")
        if repo_path.lower().endswith(".git"):
            repo_path = repo_path[:-4]
        combined = f"{host}/{repo_path}" if host else repo_path
        combined = combined.strip("/")
        if not combined:
            raise NoesisError("invalid_scope_identifier", "repo_remote normalized to empty value")
        return combined.lower()

    if scope_kind == "employer":
        return _canonical_employer(raw)

    # scope_kind == "deployer"
    m_dep = _EVM_ADDRESS_RE.fullmatch(raw)
    if m_dep:
        return f"0x{m_dep.group(1).lower()}"
    return re.sub(r"\s+", " ", raw).lower()


def _canonical_employer(raw: str) -> str:
    """One form for each way to name an organisation. Identifiers win over domains, and domains over names."""
    upper = raw.upper().removeprefix("D000:ORG:")
    if re.fullmatch(r"Q[1-9][0-9]*", upper):
        return f"qid:{upper}"
    if re.fullmatch(r"[A-Z0-9]{18}[0-9]{2}", upper):
        return f"lei:{upper}"
    if m_ror := re.fullmatch(r"(?:HTTPS://ROR\.ORG/)?(0[A-Z0-9]{6}[0-9]{2})", upper):
        return f"ror:{m_ror.group(1).lower()}"
    host = ((urlsplit(raw).hostname or "") if "://" in raw else raw).lower().rstrip(".")
    if _DOMAIN_RE.fullmatch(host):
        labels = host.split(".")
        keep = 3 if ".".join(labels[-2:]) in _TWO_PART_SUFFIXES else 2
        return f"domain:{'.'.join(labels[-keep:])}"
    lowered = raw.lower()
    name = " ".join(re.findall(r"[^\W_]+", _LEGAL_FORM_RE.sub(" ", lowered))) or " ".join(
        re.findall(r"[^\W_]+", lowered)
    )
    if not name:
        raise NoesisError("invalid_scope_identifier", "employer identifier normalized to empty value")
    return f"name:{name}"


def _kind_counts_for_artifact(counts: Mapping[str, int]) -> dict[str, int]:
    return {k: int(counts.get(k, 0)) for k in SCOPE_KINDS if k not in _LATER_KINDS or counts.get(k, 0)}


def hash_scope_identifier(scope_kind: ScopeKind, value: str) -> str:
    """Return the domain-separated SHA-256 hex digest for ``(scope_kind, value)``."""
    canonical = canonicalize_scope_identifier(scope_kind, value)
    return hashlib.sha256(f"{AIRGAP_HASH_DOMAIN}:{scope_kind}:{canonical}".encode()).hexdigest()


def compute_registry_digest(sorted_entries: Sequence[str]) -> str:
    """Compute the deterministic ``airgap_registry_sha256`` over sorted unique SHA-256 entries.

    For an empty registry this yields ``sha256(b"")``
    (``e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855``).
    """
    payload = "\n".join(sorted_entries).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _bloom_parameters(entry_count: int, false_positive_rate: float, min_bits: int) -> tuple[int, int]:
    if not (0.0 < false_positive_rate < 1.0) or not math.isfinite(false_positive_rate):
        raise NoesisError("invalid_bloom_config", "false_positive_rate must be in (0, 1)")
    if min_bits < 64 or min_bits > MAX_BLOOM_BITS:
        raise NoesisError("invalid_bloom_config", f"min_bits must be between 64 and {MAX_BLOOM_BITS}")
    n = max(entry_count, 1)
    raw_bits = math.ceil(-n * math.log(false_positive_rate) / (math.log(2.0) ** 2))
    bit_count = max(min_bits, raw_bits)
    # Round up to a whole byte so serialization has zero ambiguous padding bits.
    bit_count = ((bit_count + 7) // 8) * 8
    if bit_count > MAX_BLOOM_BITS:
        raise NoesisError("invalid_bloom_config", f"bloom bit_count {bit_count} exceeds maximum {MAX_BLOOM_BITS}")
    if entry_count == 0:
        hash_count = max(1, min(MAX_BLOOM_HASHES, round(-math.log2(false_positive_rate))))
    else:
        hash_count = max(1, min(MAX_BLOOM_HASHES, round((bit_count / n) * math.log(2.0))))
    return bit_count, hash_count


def _bloom_bit_positions(entry_sha256: str, bit_count: int, hash_count: int) -> tuple[int, ...]:
    digest = bytes.fromhex(entry_sha256)
    h1 = int.from_bytes(digest[0:8], "big")
    h2 = int.from_bytes(digest[8:16], "big") | 1
    return tuple((h1 + i * h2) % bit_count for i in range(hash_count))


def _build_bloom_bitset(sorted_entries: Sequence[str], bit_count: int, hash_count: int) -> bytes:
    buf = bytearray(bit_count // 8)
    for digest_hex in sorted_entries:
        for pos in _bloom_bit_positions(digest_hex, bit_count, hash_count):
            buf[pos >> 3] |= 1 << (pos & 7)
    return bytes(buf)


def _canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")


def _atomic_write_0600(target: Path, content: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
        os.chmod(target, 0o600)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


@dataclass(frozen=True)
class EngagementAirgapBloom:
    """Deterministic, zero-plaintext ``engagement_airgap.bloom`` custody artifact."""

    bit_count: int
    hash_count: int
    bitset: bytes
    false_positive_rate: float
    sha256_entries: tuple[str, ...]
    kind_counts: Mapping[str, int]
    engagement_count: int
    active_engagement_count: int
    historical_engagement_count: int
    airgap_registry_sha256: str
    artifact_sha256: str

    @property
    def entry_count(self) -> int:
        return len(self.sha256_entries)

    def might_contain_hash(self, entry_sha256: str) -> bool:
        if not _SHA256_HEX_RE.fullmatch(entry_sha256):
            return True  # fail closed on malformed probe digest
        for pos in _bloom_bit_positions(entry_sha256, self.bit_count, self.hash_count):
            if not (self.bitset[pos >> 3] & (1 << (pos & 7))):
                return False
        return True

    def contains_exact_hash(self, entry_sha256: str) -> bool:
        idx = bisect.bisect_left(self.sha256_entries, entry_sha256)
        return idx < len(self.sha256_entries) and self.sha256_entries[idx] == entry_sha256

    def to_payload_without_artifact_sha(self) -> dict[str, Any]:
        return {
            "schema": AIRGAP_BLOOM_SCHEMA,
            "version": 1,
            "custody_class": "engagement_airgap",
            "hash_algorithm": "sha256",
            "domain_prefix": AIRGAP_HASH_DOMAIN,
            "bloom": {
                "bit_count": self.bit_count,
                "hash_count": self.hash_count,
                "false_positive_rate": self.false_positive_rate,
                "bitset_b64": base64.b64encode(self.bitset).decode("ascii"),
            },
            "entry_count": len(self.sha256_entries),
            "kind_counts": _kind_counts_for_artifact(self.kind_counts),
            "engagement_count": self.engagement_count,
            "active_engagement_count": self.active_engagement_count,
            "historical_engagement_count": self.historical_engagement_count,
            "sha256_entries": list(self.sha256_entries),
            "airgap_registry_sha256": self.airgap_registry_sha256,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self.to_payload_without_artifact_sha()
        body["artifact_sha256"] = self.artifact_sha256
        return body

    def to_json_bytes(self) -> bytes:
        return _canonical_json_bytes(self.to_dict())

    @classmethod
    def build(
        cls,
        entries: Sequence[str],
        *,
        kind_counts: Mapping[str, int] | None = None,
        engagement_count: int = 0,
        active_engagement_count: int = 0,
        historical_engagement_count: int = 0,
        false_positive_rate: float = DEFAULT_BLOOM_FPR,
        min_bits: int = DEFAULT_BLOOM_MIN_BITS,
    ) -> EngagementAirgapBloom:
        unique_entries = tuple(sorted(set(entries)))
        for item in unique_entries:
            if not _SHA256_HEX_RE.fullmatch(item):
                raise NoesisError("invalid_scope_digest", "registry entry must be a lowercase 64-hex SHA-256 digest")
        bit_count, hash_count = _bloom_parameters(len(unique_entries), false_positive_rate, min_bits)
        bitset = _build_bloom_bitset(unique_entries, bit_count, hash_count)
        registry_digest = compute_registry_digest(unique_entries)
        normalized_counts: dict[str, int] = {str(k): int((kind_counts or {}).get(k, 0)) for k in SCOPE_KINDS}
        draft = cls(
            bit_count=bit_count,
            hash_count=hash_count,
            bitset=bitset,
            false_positive_rate=float(false_positive_rate),
            sha256_entries=unique_entries,
            kind_counts=normalized_counts,
            engagement_count=int(engagement_count),
            active_engagement_count=int(active_engagement_count),
            historical_engagement_count=int(historical_engagement_count),
            airgap_registry_sha256=registry_digest,
            artifact_sha256="",
        )
        artifact_digest = hashlib.sha256(_canonical_json_bytes(draft.to_payload_without_artifact_sha())).hexdigest()
        return cls(
            bit_count=draft.bit_count,
            hash_count=draft.hash_count,
            bitset=draft.bitset,
            false_positive_rate=draft.false_positive_rate,
            sha256_entries=draft.sha256_entries,
            kind_counts=draft.kind_counts,
            engagement_count=draft.engagement_count,
            active_engagement_count=draft.active_engagement_count,
            historical_engagement_count=draft.historical_engagement_count,
            airgap_registry_sha256=draft.airgap_registry_sha256,
            artifact_sha256=artifact_digest,
        )

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> EngagementAirgapBloom:
        def _corrupt(detail: str) -> AirgapAuditScopeViolation:
            return AirgapAuditScopeViolation(detail, fail_closed=True, fail_closed_reason="corrupt_bloom")

        if not isinstance(raw, Mapping):
            raise _corrupt("bloom artifact must be a JSON object")
        if raw.get("schema") != AIRGAP_BLOOM_SCHEMA:
            raise _corrupt("bloom artifact schema mismatch")
        if raw.get("version") != 1:
            raise _corrupt("bloom artifact version unsupported")
        if raw.get("custody_class") != "engagement_airgap":
            raise _corrupt("bloom artifact custody_class must be engagement_airgap")
        if raw.get("hash_algorithm") != "sha256" or raw.get("domain_prefix") != AIRGAP_HASH_DOMAIN:
            raise _corrupt("bloom artifact hash parameters mismatch")

        bloom_section = raw.get("bloom")
        if not isinstance(bloom_section, Mapping):
            raise _corrupt("bloom artifact missing bloom section")
        bit_count = bloom_section.get("bit_count")
        hash_count = bloom_section.get("hash_count")
        fpr = bloom_section.get("false_positive_rate")
        bitset_b64 = bloom_section.get("bitset_b64")
        if (
            not isinstance(bit_count, int)
            or isinstance(bit_count, bool)
            or bit_count < 64
            or bit_count > MAX_BLOOM_BITS
            or bit_count % 8 != 0
        ):
            raise _corrupt("bloom artifact has invalid bit_count")
        if not isinstance(hash_count, int) or isinstance(hash_count, bool) or not (1 <= hash_count <= MAX_BLOOM_HASHES):
            raise _corrupt("bloom artifact has invalid hash_count")
        if (
            not isinstance(fpr, (int, float))
            or isinstance(fpr, bool)
            or not math.isfinite(float(fpr))
            or not (0.0 < float(fpr) < 1.0)
        ):
            raise _corrupt("bloom artifact has invalid false_positive_rate")
        if not isinstance(bitset_b64, str):
            raise _corrupt("bloom artifact missing bitset_b64")
        try:
            bitset = base64.b64decode(bitset_b64.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError) as exc:
            raise _corrupt("bloom artifact bitset_b64 is corrupt") from exc
        if len(bitset) != bit_count // 8:
            raise _corrupt("bloom artifact bitset byte length mismatch")

        raw_entries = raw.get("sha256_entries")
        if not isinstance(raw_entries, list) or not all(
            isinstance(x, str) and _SHA256_HEX_RE.fullmatch(x) for x in raw_entries
        ):
            raise _corrupt("bloom artifact sha256_entries is invalid")
        sorted_unique = tuple(sorted(set(raw_entries)))
        if len(sorted_unique) != len(raw_entries) or tuple(raw_entries) != sorted_unique:
            raise _corrupt("bloom artifact sha256_entries must be strictly sorted and unique")

        entry_count = raw.get("entry_count")
        if not isinstance(entry_count, int) or isinstance(entry_count, bool) or entry_count != len(sorted_unique):
            raise _corrupt("bloom artifact entry_count mismatch")

        raw_kind_counts = raw.get("kind_counts")
        if not isinstance(raw_kind_counts, Mapping):
            raise _corrupt("bloom artifact missing kind_counts")
        kind_counts: dict[str, int] = {}
        for kind in SCOPE_KINDS:
            val = raw_kind_counts.get(kind, 0 if kind in _LATER_KINDS else None)
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                raise _corrupt(f"bloom artifact invalid kind_counts[{kind}]")
            kind_counts[kind] = val

        eng_count = raw.get("engagement_count")
        active_count = raw.get("active_engagement_count")
        hist_count = raw.get("historical_engagement_count")
        for label, count_val in (
            ("engagement_count", eng_count),
            ("active_engagement_count", active_count),
            ("historical_engagement_count", hist_count),
        ):
            if not isinstance(count_val, int) or isinstance(count_val, bool) or count_val < 0:
                raise _corrupt(f"bloom artifact invalid {label}")
        assert isinstance(eng_count, int) and isinstance(active_count, int) and isinstance(hist_count, int)
        if active_count + hist_count != eng_count:
            raise _corrupt("bloom artifact engagement counts inconsistent")

        reg_sha = raw.get("airgap_registry_sha256")
        if not isinstance(reg_sha, str) or not _SHA256_HEX_RE.fullmatch(reg_sha):
            raise _corrupt("bloom artifact missing valid airgap_registry_sha256")
        expected_reg_sha = compute_registry_digest(sorted_unique)
        if reg_sha != expected_reg_sha:
            raise _corrupt("bloom artifact airgap_registry_sha256 digest mismatch")

        expected_bitset = _build_bloom_bitset(sorted_unique, bit_count, hash_count)
        if bitset != expected_bitset:
            raise _corrupt("bloom artifact bitset does not match sha256_entries")

        art_sha = raw.get("artifact_sha256")
        if not isinstance(art_sha, str) or not _SHA256_HEX_RE.fullmatch(art_sha):
            raise _corrupt("bloom artifact missing valid artifact_sha256")
        payload_without_sha = {k: v for k, v in raw.items() if k != "artifact_sha256"}
        expected_art_sha = hashlib.sha256(_canonical_json_bytes(payload_without_sha)).hexdigest()
        if art_sha != expected_art_sha:
            raise _corrupt("bloom artifact artifact_sha256 integrity mismatch")

        return cls(
            bit_count=bit_count,
            hash_count=hash_count,
            bitset=bitset,
            false_positive_rate=float(fpr),
            sha256_entries=sorted_unique,
            kind_counts=kind_counts,
            engagement_count=eng_count,
            active_engagement_count=active_count,
            historical_engagement_count=hist_count,
            airgap_registry_sha256=reg_sha,
            artifact_sha256=art_sha,
        )


def load_engagement_airgap_bloom(path: str | Path) -> EngagementAirgapBloom:
    """Load and cryptographically validate an ``engagement_airgap.bloom`` file fail-closed."""
    target = Path(path)
    if not target.exists() or not target.is_file():
        raise AirgapAuditScopeViolation(
            "engagement_airgap.bloom artifact is missing",
            fail_closed=True,
            fail_closed_reason="missing_bloom",
        )
    try:
        raw_text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AirgapAuditScopeViolation(
            "engagement_airgap.bloom artifact is unreadable",
            fail_closed=True,
            fail_closed_reason="corrupt_bloom",
        ) from exc
    try:
        parsed = json.loads(raw_text)
    except ValueError as exc:
        raise AirgapAuditScopeViolation(
            "engagement_airgap.bloom artifact is not valid JSON",
            fail_closed=True,
            fail_closed_reason="corrupt_bloom",
        ) from exc
    if not isinstance(parsed, Mapping):
        raise AirgapAuditScopeViolation(
            "engagement_airgap.bloom artifact top-level payload must be a JSON object",
            fail_closed=True,
            fail_closed_reason="corrupt_bloom",
        )
    return EngagementAirgapBloom.from_dict(parsed)


class AirgapAuditScopeRegistry:
    """Isolated SHA-256 registry of active and historical ``engagement_airgap`` audit scopes.

    Supports either DuckDB (default, e.g. ``engagement_airgap_registry.duckdb``) or JSON
    (when ``path`` ends with ``.json``) storage, strictly enforcing ``0600`` file permissions
    and persisting only SHA-256 digests (zero plaintext addresses, bytecode hashes, repo URLs,
    or deployer identifiers).
    """

    def __init__(self, path: str | Path, *, memory: str = "256MB", threads: int = 2) -> None:
        self.path = Path(path)
        self.memory = memory
        self.threads = threads
        self._is_json = self.path.suffix.lower() == ".json"
        self._ensure_storage()

    def _ensure_parent_dir(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.path.parent, 0o700)

    def _ensure_storage(self) -> None:
        self._ensure_parent_dir()
        if self._is_json:
            if not self.path.exists():
                self._write_json_state({"schema": AIRGAP_REGISTRY_SCHEMA, "engagements": {}, "entries": []})
            else:
                # Validate readable JSON on init (fail closed on corrupt registry)
                self._read_json_state()
                with contextlib.suppress(OSError):
                    os.chmod(self.path, 0o600)
            return
        with self._connect(read_only=False) as conn:
            conn.execute(_REGISTRY_TABLES_SQL)
        with contextlib.suppress(OSError):
            os.chmod(self.path, 0o600)

    @contextlib.contextmanager
    def _connect(self, *, read_only: bool = False) -> Iterator[duckdb.DuckDBPyConnection]:
        conn = duckdb.connect(
            str(self.path),
            read_only=read_only,
            config={"memory_limit": self.memory, "threads": str(self.threads)},
        )
        try:
            yield conn
        finally:
            conn.close()

    def _read_json_state(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise AirgapAuditScopeViolation(
                "airgap registry JSON storage is unreadable or corrupt",
                fail_closed=True,
                fail_closed_reason="corrupt_registry",
            ) from exc
        if (
            not isinstance(data, dict)
            or data.get("schema") != AIRGAP_REGISTRY_SCHEMA
            or not isinstance(data.get("engagements"), dict)
            or not isinstance(data.get("entries"), list)
        ):
            raise AirgapAuditScopeViolation(
                "airgap registry JSON storage schema is corrupt",
                fail_closed=True,
                fail_closed_reason="corrupt_registry",
            )
        return data

    def _write_json_state(self, state: Mapping[str, Any]) -> None:
        _atomic_write_0600(self.path, _canonical_json_bytes(state))

    def register_audit_scope(
        self,
        engagement_id: str,
        *,
        contract_addresses: Sequence[str] = (),
        bytecode_hashes: Sequence[str] = (),
        repo_remotes: Sequence[str] = (),
        deployers: Sequence[str] = (),
        employers: Sequence[str] = (),
        status: EngagementStatus = "active",
    ) -> dict[str, Any]:
        """Register the hashed scope of a ``kb_audit_*``: addresses, bytecode, remotes, deployers and the client."""
        if status not in VALID_ENGAGEMENT_STATUSES:
            raise NoesisError("invalid_engagement_status", "status must be 'active' or 'historical'")
        clean_id, kb_id, eng_sha256 = _normalize_engagement_id(engagement_id)

        by_kind: dict[ScopeKind, list[str]] = {
            "contract_address": [hash_scope_identifier("contract_address", item) for item in contract_addresses],
            "bytecode_hash": [hash_scope_identifier("bytecode_hash", item) for item in bytecode_hashes],
            "repo_remote": [hash_scope_identifier("repo_remote", item) for item in repo_remotes],
            "deployer": [hash_scope_identifier("deployer", item) for item in deployers],
            "employer": [hash_scope_identifier("employer", item) for item in employers],
        }
        timestamp = now()

        if self._is_json:
            state = self._read_json_state()
            engagements: dict[str, dict[str, Any]] = state["engagements"]
            existing_eng = engagements.get(kb_id)
            registered_at = str(existing_eng["registered_at"]) if existing_eng else timestamp
            engagements[kb_id] = {
                "kb_id": kb_id,
                "engagement_id": clean_id,
                "engagement_sha256": eng_sha256,
                "custody_class": "engagement_airgap",
                "status": status,
                "registered_at": registered_at,
                "updated_at": timestamp,
            }
            existing_rows: list[dict[str, Any]] = state["entries"]
            seen_keys = {(str(r["entry_sha256"]), str(r["kb_id"]), str(r["scope_kind"])) for r in existing_rows}
            added_counts: dict[str, int] = {k: 0 for k in SCOPE_KINDS}
            for kind, digests in by_kind.items():
                for digest in sorted(set(digests)):
                    row_key = (digest, kb_id, kind)
                    if row_key not in seen_keys:
                        seen_keys.add(row_key)
                        existing_rows.append(
                            {
                                "entry_sha256": digest,
                                "kb_id": kb_id,
                                "scope_kind": kind,
                                "recorded_at": timestamp,
                            }
                        )
                        added_counts[kind] += 1
            existing_rows.sort(key=lambda r: (str(r["entry_sha256"]), str(r["kb_id"]), str(r["scope_kind"])))
            self._write_json_state(state)
        else:
            added_counts = {k: 0 for k in SCOPE_KINDS}
            with self._connect(read_only=False) as conn:
                conn.execute(_REGISTRY_TABLES_SQL)
                conn.execute(
                    """INSERT INTO airgap_engagements
                       (kb_id, engagement_id, engagement_sha256, custody_class, status, registered_at, updated_at)
                       VALUES (?, ?, ?, 'engagement_airgap', ?, ?, ?)
                       ON CONFLICT (kb_id) DO UPDATE SET
                           status = excluded.status,
                           updated_at = excluded.updated_at""",
                    [kb_id, clean_id, eng_sha256, status, timestamp, timestamp],
                )
                for kind, digests in by_kind.items():
                    for digest in sorted(set(digests)):
                        exists = conn.execute(
                            """SELECT 1 FROM airgap_scope_entries
                               WHERE entry_sha256 = ? AND kb_id = ? AND scope_kind = ?""",
                            [digest, kb_id, kind],
                        ).fetchone()
                        if exists is None:
                            conn.execute(
                                """INSERT INTO airgap_scope_entries
                                   (entry_sha256, kb_id, scope_kind, recorded_at)
                                   VALUES (?, ?, ?, ?)""",
                                [digest, kb_id, kind, timestamp],
                            )
                            added_counts[kind] += 1
            with contextlib.suppress(OSError):
                os.chmod(self.path, 0o600)

        all_entries = self.entries()
        return {
            "schema": AIRGAP_REGISTRY_SCHEMA,
            "custody_class": "engagement_airgap",
            "kb_id": kb_id,
            "engagement_sha256": eng_sha256,
            "status": status,
            "added_counts": added_counts,
            "registered_entry_count": sum(len(set(v)) for v in by_kind.values()),
            "total_entry_count": len(all_entries),
            "airgap_registry_sha256": compute_registry_digest(all_entries),
        }

    def register_from_audit_kb(
        self,
        audit_kb: AuditKb,
        *,
        contract_addresses: Sequence[str] = (),
        bytecode_hashes: Sequence[str] = (),
        repo_remotes: Sequence[str] = (),
        deployers: Sequence[str] = (),
        status: EngagementStatus = "active",
    ) -> dict[str, Any]:
        """Register scope hashes tied directly to an ``AuditKb`` (``custody_class == 'engagement_airgap'``)."""
        if audit_kb.custody_class != "engagement_airgap":
            raise CustodyLatticeViolation.for_action(
                audit_kb.manifest,
                "register_airgap_audit_scope",
                f"expected custody_class='engagement_airgap', got {audit_kb.custody_class!r}",
            )
        return self.register_audit_scope(
            audit_kb.kb_id,
            contract_addresses=contract_addresses,
            bytecode_hashes=bytecode_hashes,
            repo_remotes=repo_remotes,
            deployers=deployers,
            status=status,
        )

    def mark_historical(self, engagement_id: str) -> dict[str, Any]:
        """Transition an engagement to ``historical`` while permanently preserving its scope hashes."""
        _, kb_id, eng_sha256 = _normalize_engagement_id(engagement_id)
        timestamp = now()
        if self._is_json:
            state = self._read_json_state()
            engagements: dict[str, dict[str, Any]] = state["engagements"]
            if kb_id not in engagements:
                raise NoesisError("unknown_engagement", f"engagement {kb_id!r} is not registered")
            engagements[kb_id]["status"] = "historical"
            engagements[kb_id]["updated_at"] = timestamp
            self._write_json_state(state)
        else:
            with self._connect(read_only=False) as conn:
                exists = conn.execute("SELECT 1 FROM airgap_engagements WHERE kb_id = ?", [kb_id]).fetchone()
                if exists is None:
                    raise NoesisError("unknown_engagement", f"engagement {kb_id!r} is not registered")
                conn.execute(
                    "UPDATE airgap_engagements SET status = 'historical', updated_at = ? WHERE kb_id = ?",
                    [timestamp, kb_id],
                )
        all_entries = self.entries()
        return {
            "schema": AIRGAP_REGISTRY_SCHEMA,
            "custody_class": "engagement_airgap",
            "kb_id": kb_id,
            "engagement_sha256": eng_sha256,
            "status": "historical",
            "total_entry_count": len(all_entries),
            "airgap_registry_sha256": compute_registry_digest(all_entries),
        }

    def list_engagements(self) -> list[dict[str, Any]]:
        if self._is_json:
            state = self._read_json_state()
            entry_counts: dict[str, int] = {}
            for row in state["entries"]:
                row_kb = str(row["kb_id"])
                entry_counts[row_kb] = entry_counts.get(row_kb, 0) + 1
            items = [
                {
                    "kb_id": str(rec["kb_id"]),
                    "engagement_id": str(rec["engagement_id"]),
                    "engagement_sha256": str(rec["engagement_sha256"]),
                    "custody_class": str(rec["custody_class"]),
                    "status": str(rec["status"]),
                    "entry_count": entry_counts.get(str(rec["kb_id"]), 0),
                    "registered_at": str(rec["registered_at"]),
                    "updated_at": str(rec["updated_at"]),
                }
                for rec in state["engagements"].values()
            ]
            items.sort(key=lambda r: str(r["kb_id"]))
            return items

        with self._connect(read_only=True) as conn:
            rows = conn.execute(
                """SELECT e.kb_id, e.engagement_id, e.engagement_sha256, e.custody_class, e.status,
                          count(s.entry_sha256), CAST(e.registered_at AS VARCHAR), CAST(e.updated_at AS VARCHAR)
                   FROM airgap_engagements e
                   LEFT JOIN airgap_scope_entries s ON s.kb_id = e.kb_id
                   GROUP BY e.kb_id, e.engagement_id, e.engagement_sha256, e.custody_class,
                            e.status, e.registered_at, e.updated_at
                   ORDER BY e.kb_id"""
            ).fetchall()
        return [
            {
                "kb_id": str(r[0]),
                "engagement_id": str(r[1]),
                "engagement_sha256": str(r[2]),
                "custody_class": str(r[3]),
                "status": str(r[4]),
                "entry_count": int(r[5] or 0),
                "registered_at": str(r[6]),
                "updated_at": str(r[7]),
            }
            for r in rows
        ]

    def entries(self) -> tuple[str, ...]:
        """Return sorted unique SHA-256 scope digests across all active and historical audits."""
        if self._is_json:
            state = self._read_json_state()
            return tuple(sorted({str(r["entry_sha256"]) for r in state["entries"]}))
        with self._connect(read_only=True) as conn:
            rows = conn.execute(
                "SELECT DISTINCT entry_sha256 FROM airgap_scope_entries ORDER BY entry_sha256"
            ).fetchall()
        return tuple(str(r[0]) for r in rows)

    def kind_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {k: 0 for k in SCOPE_KINDS}
        if self._is_json:
            state = self._read_json_state()
            seen_per_kind: dict[str, set[str]] = {k: set() for k in SCOPE_KINDS}
            for row in state["entries"]:
                kind = str(row["scope_kind"])
                if kind in seen_per_kind:
                    seen_per_kind[kind].add(str(row["entry_sha256"]))
            return {k: len(v) for k, v in seen_per_kind.items()}
        with self._connect(read_only=True) as conn:
            rows = conn.execute(
                "SELECT scope_kind, count(DISTINCT entry_sha256) FROM airgap_scope_entries GROUP BY scope_kind"
            ).fetchall()
        for kind, cnt in rows:
            if str(kind) in counts:
                counts[str(kind)] = int(cnt)
        return counts

    def airgap_registry_sha256(self) -> str:
        return compute_registry_digest(self.entries())

    def contains_hash(self, entry_sha256: str) -> bool:
        if not _SHA256_HEX_RE.fullmatch(entry_sha256):
            return True  # fail closed on invalid digest
        if self._is_json:
            return entry_sha256 in set(self.entries())
        with self._connect(read_only=True) as conn:
            row = conn.execute(
                "SELECT 1 FROM airgap_scope_entries WHERE entry_sha256 = ? LIMIT 1",
                [entry_sha256],
            ).fetchone()
        return row is not None

    def contains(self, scope_kind: ScopeKind, value: str) -> bool:
        return self.contains_hash(hash_scope_identifier(scope_kind, value))

    def build_bloom(
        self,
        *,
        false_positive_rate: float = DEFAULT_BLOOM_FPR,
        min_bits: int = DEFAULT_BLOOM_MIN_BITS,
    ) -> EngagementAirgapBloom:
        engagements = self.list_engagements()
        active_count = sum(1 for e in engagements if e["status"] == "active")
        historical_count = sum(1 for e in engagements if e["status"] == "historical")
        return EngagementAirgapBloom.build(
            self.entries(),
            kind_counts=self.kind_counts(),
            engagement_count=len(engagements),
            active_engagement_count=active_count,
            historical_engagement_count=historical_count,
            false_positive_rate=false_positive_rate,
            min_bits=min_bits,
        )

    def summary(self) -> dict[str, Any]:
        engagements = self.list_engagements()
        entries = self.entries()
        return {
            "schema": AIRGAP_REGISTRY_SCHEMA,
            "custody_class": "engagement_airgap",
            "entry_count": len(entries),
            "kind_counts": self.kind_counts(),
            "engagement_count": len(engagements),
            "active_engagement_count": sum(1 for e in engagements if e["status"] == "active"),
            "historical_engagement_count": sum(1 for e in engagements if e["status"] == "historical"),
            "airgap_registry_sha256": compute_registry_digest(entries),
        }


def export_engagement_airgap_bloom(
    registry: AirgapAuditScopeRegistry,
    output_path: str | Path,
    *,
    false_positive_rate: float = DEFAULT_BLOOM_FPR,
    min_bits: int = DEFAULT_BLOOM_MIN_BITS,
) -> dict[str, Any]:
    """Emit a deterministic ``engagement_airgap.bloom`` artifact (``0600``, zero plaintext addresses/remotes)."""
    bloom = registry.build_bloom(false_positive_rate=false_positive_rate, min_bits=min_bits)
    raw_bytes = bloom.to_json_bytes()
    dest = Path(output_path)
    _atomic_write_0600(dest, raw_bytes)
    return {
        "schema": AIRGAP_BLOOM_SCHEMA,
        "custody_class": "engagement_airgap",
        "output_path": str(dest),
        "file_mode": "0600",
        "byte_size": len(raw_bytes),
        "entry_count": bloom.entry_count,
        "kind_counts": dict(bloom.kind_counts),
        "engagement_count": bloom.engagement_count,
        "active_engagement_count": bloom.active_engagement_count,
        "historical_engagement_count": bloom.historical_engagement_count,
        "bit_count": bloom.bit_count,
        "hash_count": bloom.hash_count,
        "airgap_registry_sha256": bloom.airgap_registry_sha256,
        "artifact_sha256": bloom.artifact_sha256,
    }


def _extract_candidate_identifiers(candidate: Mapping[str, Any] | str) -> list[tuple[ScopeKind, str]]:
    if isinstance(candidate, str):
        val = candidate.strip()
        return [("contract_address", val)] if val else []
    if not isinstance(candidate, Mapping):
        return []

    extracted: list[tuple[ScopeKind, str]] = []
    for kind, keys in _CANDIDATE_FIELD_MAP.items():
        for key in keys:
            raw = candidate.get(key)
            if raw is None:
                continue
            if isinstance(raw, str):
                cleaned = raw.strip()
                if cleaned:
                    extracted.append((kind, cleaned))
            elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
                for elem in raw:
                    if isinstance(elem, str) and elem.strip():
                        extracted.append((kind, elem.strip()))

    # Also inspect target_id (e.g. "base:0x7f4c...91a2:0x3ccfd60b") if it embeds a full 40-hex address
    target_id = candidate.get("target_id")
    if isinstance(target_id, str):
        m = _EMBEDDED_EVM_ADDR_RE.search(target_id)
        if m:
            extracted.append(("contract_address", m.group(1)))

    # Inspect nested provenance block if present (e.g. targets.ranked-v1.json)
    provenance = candidate.get("provenance")
    if isinstance(provenance, Mapping):
        for key in ("repo_remote", "repo_url", "repository"):
            raw_repo = provenance.get(key)
            if isinstance(raw_repo, str) and raw_repo.strip():
                extracted.append(("repo_remote", raw_repo.strip()))
        for key in ("bytecode_hash", "code_hash"):
            raw_bc = provenance.get(key)
            if isinstance(raw_bc, str) and raw_bc.strip():
                extracted.append(("bytecode_hash", raw_bc.strip()))
        for key in ("deployer", "deployer_address"):
            raw_dep = provenance.get(key)
            if isinstance(raw_dep, str) and raw_dep.strip():
                extracted.append(("deployer", raw_dep.strip()))

    return extracted


def _resolve_bloom(
    bloom_or_registry: EngagementAirgapBloom | AirgapAuditScopeRegistry | Mapping[str, Any] | str | Path | None,
) -> EngagementAirgapBloom:
    if isinstance(bloom_or_registry, EngagementAirgapBloom):
        return bloom_or_registry
    if isinstance(bloom_or_registry, AirgapAuditScopeRegistry):
        return bloom_or_registry.build_bloom()
    if isinstance(bloom_or_registry, (str, Path)):
        return load_engagement_airgap_bloom(bloom_or_registry)
    if isinstance(bloom_or_registry, Mapping):
        return EngagementAirgapBloom.from_dict(bloom_or_registry)
    raise AirgapAuditScopeViolation(
        "engagement_airgap.bloom source is missing or invalid",
        fail_closed=True,
        fail_closed_reason="missing_bloom",
    )


def _fail_closed_decision(
    fail_reason: str,
    *,
    airgap_registry_sha256: str | None = None,
) -> dict[str, Any]:
    return {
        "schema": AIRGAP_CHECK_SCHEMA,
        "custody_class": "engagement_airgap",
        "allowed": False,
        "blocked": True,
        "action": "drop",
        "reason_code": CUSTODY_BLOCKED_AUDIT_SCOPE,
        "i_airgap": 0,
        "matched_kinds": [],
        "matched_sha256": [],
        "checked_kinds": [],
        "bloom_hit": False,
        "exact_hit": False,
        "fail_closed": True,
        "fail_closed_reason": fail_reason,
        "airgap_registry_sha256": airgap_registry_sha256,
    }


def check_airgap_exclusion(
    bloom_or_registry: EngagementAirgapBloom | AirgapAuditScopeRegistry | Mapping[str, Any] | str | Path | None,
    candidate: Mapping[str, Any] | str,
    *,
    raise_on_block: bool = False,
) -> dict[str, Any]:
    """Enforce Gate G0 fail-closed ``CUSTODY_BLOCKED_AUDIT_SCOPE`` screening for a MEV candidate.

    Blocks on any match against registered ``contract_address``, ``bytecode_hash``, ``repo_remote``,
    or ``deployer`` hashes, OR whenever the bloom file is missing/corrupt or candidate identifiers
    are absent. Never returns plaintext engagement data.
    """
    try:
        bloom = _resolve_bloom(bloom_or_registry)
    except AirgapAuditScopeViolation as exc:
        if raise_on_block:
            raise
        return _fail_closed_decision(exc.fail_closed_reason or "corrupt_bloom")
    except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected bloom/registry error
        if raise_on_block:
            raise AirgapAuditScopeViolation(
                "engagement_airgap.bloom verification failed closed",
                fail_closed=True,
                fail_closed_reason="corrupt_bloom",
            ) from exc
        return _fail_closed_decision("corrupt_bloom")

    identifiers = _extract_candidate_identifiers(candidate)
    if not identifiers:
        if raise_on_block:
            raise AirgapAuditScopeViolation(
                "candidate lacks verifiable scope identifiers; blocked fail-closed",
                fail_closed=True,
                fail_closed_reason="missing_candidate_identifiers",
            )
        return _fail_closed_decision(
            "missing_candidate_identifiers",
            airgap_registry_sha256=bloom.airgap_registry_sha256,
        )

    matched_kinds: set[str] = set()
    matched_sha256: set[str] = set()
    checked_kinds: set[str] = set()
    bloom_hit = False
    exact_hit = False

    for kind, raw_value in identifiers:
        checked_kinds.add(kind)
        try:
            digest = hash_scope_identifier(kind, raw_value)
        except NoesisError as exc:
            if raise_on_block:
                raise AirgapAuditScopeViolation(
                    f"candidate identifier failed canonicalization for {kind}",
                    fail_closed=True,
                    fail_closed_reason="invalid_candidate_identifier",
                ) from exc
            return _fail_closed_decision(
                "invalid_candidate_identifier",
                airgap_registry_sha256=bloom.airgap_registry_sha256,
            )

        in_bloom = bloom.might_contain_hash(digest)
        in_exact = bloom.contains_exact_hash(digest)
        if in_bloom or in_exact:
            matched_kinds.add(kind)
            matched_sha256.add(digest)
            bloom_hit = bloom_hit or in_bloom
            exact_hit = exact_hit or in_exact

    if matched_kinds:
        sorted_kinds = sorted(matched_kinds)
        if raise_on_block:
            raise AirgapAuditScopeViolation(
                f"candidate matches engagement_airgap audit scope ({', '.join(sorted_kinds)})",
                matched_kinds=sorted_kinds,
                fail_closed=False,
            )
        return {
            "schema": AIRGAP_CHECK_SCHEMA,
            "custody_class": "engagement_airgap",
            "allowed": False,
            "blocked": True,
            "action": "drop",
            "reason_code": CUSTODY_BLOCKED_AUDIT_SCOPE,
            "i_airgap": 0,
            "matched_kinds": sorted_kinds,
            "matched_sha256": sorted(matched_sha256),
            "checked_kinds": sorted(checked_kinds),
            "bloom_hit": bloom_hit,
            "exact_hit": exact_hit,
            "fail_closed": False,
            "fail_closed_reason": None,
            "airgap_registry_sha256": bloom.airgap_registry_sha256,
        }

    return {
        "schema": AIRGAP_CHECK_SCHEMA,
        "custody_class": "engagement_airgap",
        "allowed": True,
        "blocked": False,
        "action": "allow",
        "reason_code": None,
        "i_airgap": 1,
        "matched_kinds": [],
        "matched_sha256": [],
        "checked_kinds": sorted(checked_kinds),
        "bloom_hit": False,
        "exact_hit": False,
        "fail_closed": False,
        "fail_closed_reason": None,
        "airgap_registry_sha256": bloom.airgap_registry_sha256,
    }


def filter_g0_candidates(
    bloom_or_registry: EngagementAirgapBloom | AirgapAuditScopeRegistry | Mapping[str, Any] | str | Path | None,
    candidates: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Run Gate G0 custody screening over a batch of MEV candidates, dropping any audit-scope match fail-closed."""
    resolved_bloom: EngagementAirgapBloom | None = None
    fail_reason: str | None = None
    try:
        resolved_bloom = _resolve_bloom(bloom_or_registry)
    except AirgapAuditScopeViolation as exc:
        fail_reason = exc.fail_closed_reason or "corrupt_bloom"
    except Exception:  # noqa: BLE001
        fail_reason = "corrupt_bloom"

    admitted: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []

    for index, candidate in enumerate(candidates):
        if resolved_bloom is None:
            decision = _fail_closed_decision(fail_reason or "corrupt_bloom")
        else:
            decision = check_airgap_exclusion(resolved_bloom, candidate)

        if decision["allowed"]:
            admitted.append(dict(candidate))
        else:
            dropped.append(
                {
                    "candidate_index": index,
                    "action": "drop",
                    "reason_code": CUSTODY_BLOCKED_AUDIT_SCOPE,
                    "i_airgap": 0,
                    "matched_kinds": decision["matched_kinds"],
                    "matched_sha256": decision["matched_sha256"],
                    "fail_closed": decision["fail_closed"],
                    "fail_closed_reason": decision["fail_closed_reason"],
                }
            )

    return {
        "schema": AIRGAP_G0_FILTER_SCHEMA,
        "custody_class": "engagement_airgap",
        "airgap_registry_sha256": resolved_bloom.airgap_registry_sha256 if resolved_bloom is not None else None,
        "fail_closed": resolved_bloom is None,
        "fail_closed_reason": fail_reason,
        "total_candidates": len(candidates),
        "admitted_count": len(admitted),
        "dropped_count": len(dropped),
        "admitted": admitted,
        "dropped": dropped,
    }

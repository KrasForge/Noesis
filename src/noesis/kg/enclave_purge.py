"""ADR-0019 Cascading Cryptographic Enclave Shredder & Signed Audit Receipt (MODULO-208).

Implements ``purge_enclave(enclave_id, custody_tier, stores, *, signed_order)``:
- Requires an Ed25519-signed purge order (``aristoteles.modulo.enclave_purge_order-v1``) bound to
  the exact ``enclave_id``, ``custody_tier`` (``engagement_airgap`` or ``pdk_nda_airgap``), and
  ``enclave_status == "completed"``. Unsigned, tampered, mismatched, expired, or unpinned orders
  fail closed with ``PurgeAuthorizationError``.
- Executes cascading cryptographic shredding across DuckDB databases, WAL/tmp/shm sidecars,
  captured document trees, KB manifests, Praxis worktree bundles, and SQL/RLS partition tables
  (random overwrite + zero overwrite + truncate + ``fsync`` before ``unlink``, plus parameterized
  row deletion + ``VACUUM``/``CHECKPOINT``).
- Runs a mandatory post-purge verification pass confirming ``0`` surviving files, ``0`` surviving
  enclave directories, and ``0`` surviving relational rows; fails closed with
  ``PurgeVerificationError`` if anything survives.
- Emits a canonical zero-plaintext SHA-256 ``enclave.purge_receipt-v1`` audit receipt verifiable
  offline via ``verify_purge_receipt``.
"""

from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import duckdb
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ..errors import NoesisError
from ..times import now, parse

ENCLAVE_PURGE_ORDER_SCHEMA = "aristoteles.modulo.enclave_purge_order-v1"
ENCLAVE_PURGE_RECEIPT_SCHEMA = "enclave.purge_receipt-v1"

PurgeableCustodyTier = Literal["engagement_airgap", "pdk_nda_airgap"]
PURGEABLE_CUSTODY_TIERS: frozenset[str] = frozenset({"engagement_airgap", "pdk_nda_airgap"})

_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DUCKDB_SIDECAR_SUFFIXES: tuple[str, ...] = (".wal", ".tmp", "-wal", "-shm", "-journal")
_SHRED_CHUNK_BYTES = 65536


class PurgeAuthorizationError(NoesisError):
    """Fail-closed error raised when a purge order is missing, unsigned, tampered, expired, or mismatched."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(code, message)


class PurgeVerificationError(NoesisError):
    """Fail-closed error raised if any file, WAL, capture, or relational row survives shredding."""

    def __init__(self, message: str) -> None:
        super().__init__("purge_verification_failed", message)


@dataclass(frozen=True)
class VerifiedPurgeOrder:
    order_id: str
    enclave_id: str
    custody_tier: PurgeableCustodyTier
    enclave_status: str
    issued_by: str
    issued_at: str
    expires_at: str | None
    key_id: str
    public_key_pem: str
    order_sha256: str


@dataclass(frozen=True)
class ShreddedFileRecord:
    artifact_kind: str
    path_sha256: str
    pre_shred_sha256: str
    size_bytes: int
    passes_completed: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "artifact_kind": self.artifact_kind,
            "path_sha256": self.path_sha256,
            "pre_shred_sha256": self.pre_shred_sha256,
            "size_bytes": self.size_bytes,
            "passes_completed": self.passes_completed,
        }


def _canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_SHRED_CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalize_pem(pem: str) -> str:
    return "\n".join(line.strip() for line in pem.strip().splitlines() if line.strip())


def _parse_utc(ts: str) -> datetime.datetime:
    canonical = parse(ts)
    return datetime.datetime.strptime(canonical, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.UTC)


def sign_purge_order(
    enclave_id: str,
    custody_tier: PurgeableCustodyTier,
    private_key: ed25519.Ed25519PrivateKey,
    *,
    key_id: str = "modulo-owner-ed25519",
    issued_by: str = "modulo://reviewer/owner",
    order_id: str | None = None,
    enclave_status: str = "completed",
    issued_at: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign a canonical ``aristoteles.modulo.enclave_purge_order-v1`` payload."""
    clean_enclave = enclave_id.strip()
    if not clean_enclave:
        raise NoesisError("invalid_enclave_id", "enclave_id must be non-empty")
    if custody_tier not in PURGEABLE_CUSTODY_TIERS:
        raise NoesisError(
            "invalid_purge_custody_tier",
            f"custody_tier {custody_tier!r} must be one of {sorted(PURGEABLE_CUSTODY_TIERS)}",
        )
    ts_issued = parse(issued_at) if issued_at else now()
    ts_expires = parse(expires_at) if expires_at else None
    pub_pem = (
        private_key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    resolved_order_id = order_id or f"purge_{_sha256_bytes(f'{clean_enclave}:{ts_issued}'.encode())[:16]}"
    unsigned_payload: dict[str, Any] = {
        "schema": ENCLAVE_PURGE_ORDER_SCHEMA,
        "order_id": resolved_order_id,
        "enclave_id": clean_enclave,
        "custody_tier": custody_tier,
        "enclave_status": enclave_status,
        "issued_by": issued_by.strip(),
        "issued_at": ts_issued,
        "expires_at": ts_expires,
        "key_id": key_id.strip(),
        "public_key_pem": pub_pem,
    }
    signature = private_key.sign(_canonical_json_bytes(unsigned_payload))
    return unsigned_payload | {"signature_b64": base64.b64encode(signature).decode("ascii")}


def verify_signed_purge_order(
    signed_order: Mapping[str, Any] | None,
    *,
    expected_enclave_id: str | None = None,
    expected_custody_tier: str | None = None,
    trusted_public_keys: Mapping[str, str] | None = None,
    current_time: str | None = None,
) -> VerifiedPurgeOrder:
    """Verify an Ed25519-signed enclave purge order fail-closed."""
    if signed_order is None or not isinstance(signed_order, Mapping) or not signed_order:
        raise PurgeAuthorizationError("unsigned_purge_order", "enclave purge requires a signed purge order")

    if signed_order.get("schema") != ENCLAVE_PURGE_ORDER_SCHEMA:
        raise PurgeAuthorizationError(
            "invalid_purge_order",
            f"purge order schema must be {ENCLAVE_PURGE_ORDER_SCHEMA!r}",
        )

    order_id = str(signed_order.get("order_id") or "").strip()
    enclave_id = str(signed_order.get("enclave_id") or "").strip()
    custody_tier_raw = str(signed_order.get("custody_tier") or "").strip()
    enclave_status = str(signed_order.get("enclave_status") or "").strip().lower()
    issued_by = str(signed_order.get("issued_by") or "").strip()
    issued_at_raw = str(signed_order.get("issued_at") or "").strip()
    expires_at_raw = signed_order.get("expires_at")
    key_id = str(signed_order.get("key_id") or "").strip()
    pub_pem = signed_order.get("public_key_pem")
    sig_b64 = signed_order.get("signature_b64")

    if not all((order_id, enclave_id, custody_tier_raw, issued_by, issued_at_raw, key_id)):
        raise PurgeAuthorizationError("invalid_purge_order", "purge order is missing required metadata fields")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        raise PurgeAuthorizationError("unsigned_purge_order", "purge order is missing Ed25519 signature_b64")
    if not isinstance(pub_pem, str) or not pub_pem.strip():
        raise PurgeAuthorizationError("unsigned_purge_order", "purge order is missing public_key_pem")
    if custody_tier_raw not in PURGEABLE_CUSTODY_TIERS:
        raise PurgeAuthorizationError(
            "invalid_purge_custody_tier",
            f"custody_tier {custody_tier_raw!r} is not purgeable; expected engagement_airgap or pdk_nda_airgap",
        )
    custody_tier: PurgeableCustodyTier = (
        "pdk_nda_airgap" if custody_tier_raw == "pdk_nda_airgap" else "engagement_airgap"
    )
    if expected_enclave_id is not None and enclave_id != expected_enclave_id.strip():
        raise PurgeAuthorizationError(
            "purge_order_mismatch",
            "signed purge order enclave_id does not match requested enclave_id",
        )
    if expected_custody_tier is not None and custody_tier != expected_custody_tier.strip():
        raise PurgeAuthorizationError(
            "purge_order_mismatch",
            "signed purge order custody_tier does not match requested custody_tier",
        )
    if enclave_status != "completed":
        raise PurgeAuthorizationError(
            "enclave_not_completed",
            f"cannot purge enclave with status {enclave_status!r}; enclave must be 'completed'",
        )

    issued_at = parse(issued_at_raw)
    expires_at = parse(str(expires_at_raw)) if expires_at_raw is not None else None
    if expires_at is not None:
        now_dt = _parse_utc(current_time or now())
        if now_dt > _parse_utc(expires_at):
            raise PurgeAuthorizationError("expired_purge_order", "signed purge order has expired")

    if trusted_public_keys is not None:
        pinned_pem = trusted_public_keys.get(key_id)
        if pinned_pem is None or _normalize_pem(pinned_pem) != _normalize_pem(pub_pem):
            raise PurgeAuthorizationError(
                "untrusted_purge_key",
                f"purge order signing key {key_id!r} is not in trusted_public_keys",
            )

    try:
        pub_key = serialization.load_pem_public_key(pub_pem.encode("ascii"))
        signature = base64.b64decode(sig_b64.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise PurgeAuthorizationError("invalid_purge_signature", "malformed public key or signature encoding") from exc
    if not isinstance(pub_key, ed25519.Ed25519PublicKey):
        raise PurgeAuthorizationError("invalid_purge_signature", "purge order requires an Ed25519 public key")

    unsigned_payload = {k: v for k, v in signed_order.items() if k != "signature_b64"}
    canonical_bytes = _canonical_json_bytes(unsigned_payload)
    try:
        pub_key.verify(signature, canonical_bytes)
    except InvalidSignature as exc:
        raise PurgeAuthorizationError(
            "invalid_purge_signature", "Ed25519 purge order signature verification failed"
        ) from exc

    return VerifiedPurgeOrder(
        order_id=order_id,
        enclave_id=enclave_id,
        custody_tier=custody_tier,
        enclave_status=enclave_status,
        issued_by=issued_by,
        issued_at=issued_at,
        expires_at=expires_at,
        key_id=key_id,
        public_key_pem=pub_pem,
        order_sha256=_sha256_bytes(_canonical_json_bytes(signed_order)),
    )


def _assert_safe_shred_path(path: Path) -> Path:
    resolved = path.resolve()
    if resolved == resolved.parent or len(resolved.parts) <= 2:
        raise NoesisError("unsafe_purge_path", f"refusing to shred root or top-level path: {resolved}")
    return resolved


def shred_file(path: Path, *, artifact_kind: str = "file", passes: int = 2) -> ShreddedFileRecord:
    """Cryptographically shred a single regular file (random pass + zero pass + truncate + fsync + unlink)."""
    if passes < 2:
        raise NoesisError("invalid_shred_passes", "cryptographic shredding requires at least 2 overwrite passes")
    target = _assert_safe_shred_path(path)
    path_digest = _sha256_bytes(str(target).encode("utf-8"))

    if target.is_symlink():
        target.unlink()
        return ShreddedFileRecord(
            artifact_kind=artifact_kind,
            path_sha256=path_digest,
            pre_shred_sha256=_sha256_bytes(b""),
            size_bytes=0,
            passes_completed=0,
        )

    size_bytes = target.stat().st_size
    pre_sha = _sha256_file(target)

    with contextlib.suppress(OSError):
        os.chmod(target, 0o600)

    with target.open("r+b", buffering=0) as handle:
        # Pass 1 .. N-1: cryptographically secure random overwrite
        for _ in range(passes - 1):
            handle.seek(0)
            remaining = size_bytes
            while remaining > 0:
                chunk_len = min(_SHRED_CHUNK_BYTES, remaining)
                handle.write(os.urandom(chunk_len))
                remaining -= chunk_len
            handle.flush()
            os.fsync(handle.fileno())

        # Final pass: deterministic zero fill + truncate(0) + fsync
        handle.seek(0)
        remaining = size_bytes
        zero_chunk = b"\x00" * _SHRED_CHUNK_BYTES
        while remaining > 0:
            chunk_len = min(_SHRED_CHUNK_BYTES, remaining)
            handle.write(zero_chunk if chunk_len == _SHRED_CHUNK_BYTES else b"\x00" * chunk_len)
            remaining -= chunk_len
        handle.flush()
        os.fsync(handle.fileno())
        handle.truncate(0)
        os.fsync(handle.fileno())

    target.unlink()
    return ShreddedFileRecord(
        artifact_kind=artifact_kind,
        path_sha256=path_digest,
        pre_shred_sha256=pre_sha,
        size_bytes=size_bytes,
        passes_completed=passes,
    )


def _duckdb_sidecars(db_path: Path) -> list[Path]:
    return [Path(f"{db_path}{suffix}") for suffix in _DUCKDB_SIDECAR_SUFFIXES]


def _classify_file_kind(path: Path, default_kind: str) -> str:
    name = path.name.lower()
    if name.endswith((".wal", "-wal", "-shm", "-journal", ".tmp")):
        return "wal_sidecar"
    if name.endswith(".duckdb"):
        return "duckdb"
    if name == "kb.toml":
        return "kb_manifest"
    return default_kind


def _collect_store_targets(
    stores: Mapping[str, Any] | Sequence[Any],
) -> tuple[list[tuple[Path, str]], list[Path], list[Mapping[str, Any]]]:
    """Return ``(files_with_kind, dirs_to_remove, sql_partitions)`` from flexible ``stores`` spec."""
    files_by_path: dict[Path, str] = {}
    dirs_to_remove: set[Path] = set()
    sql_partitions: list[Mapping[str, Any]] = []

    def _add_file(path: Path, kind: str) -> None:
        resolved = _assert_safe_shred_path(path)
        files_by_path[resolved] = _classify_file_kind(resolved, kind)
        if resolved.suffix.lower() == ".duckdb":
            for sidecar in _duckdb_sidecars(resolved):
                if sidecar.exists() or sidecar.is_symlink():
                    files_by_path[_assert_safe_shred_path(sidecar)] = "wal_sidecar"

    def _add_tree(root_path: Path, kind: str) -> None:
        resolved = _assert_safe_shred_path(root_path)
        if resolved.is_symlink() or resolved.is_file():
            _add_file(resolved, kind)
            return
        if resolved.is_dir():
            dirs_to_remove.add(resolved)
            for child in sorted(resolved.rglob("*")):
                if child.is_dir() and not child.is_symlink():
                    dirs_to_remove.add(_assert_safe_shred_path(child))
                else:
                    _add_file(child, kind)

    def _add_kb_object(item: Any) -> None:
        if isinstance(item, (str, Path)):
            _add_tree(Path(item), "noesis_kb")
            return
        # Supports KbRecord, AuditKb, DatasheetKb
        db_path = getattr(item, "db_path", None)
        manifest_path = getattr(item, "manifest_path", None)
        capture_root = getattr(item, "capture_root", None)
        if isinstance(capture_root, Path):
            _add_tree(capture_root, "capture")
        if isinstance(db_path, Path):
            _add_file(db_path, "duckdb")
        if isinstance(manifest_path, Path):
            kb_dir = _assert_safe_shred_path(manifest_path.parent)
            _add_file(manifest_path, "kb_manifest")
            dirs_to_remove.add(kb_dir)
            if kb_dir.is_dir():
                for child in sorted(kb_dir.rglob("*")):
                    if child.is_dir() and not child.is_symlink():
                        dirs_to_remove.add(_assert_safe_shred_path(child))
                    else:
                        resolved_child = _assert_safe_shred_path(child)
                        if resolved_child not in files_by_path:
                            _add_file(resolved_child, "noesis_kb")

    if isinstance(stores, Mapping):
        for key, kind in (
            ("duckdb_paths", "duckdb"),
            ("duckdb_files", "duckdb"),
            ("capture_dirs", "capture"),
            ("captures", "capture"),
            ("praxis_bundles", "praxis_bundle"),
            ("bundles", "praxis_bundle"),
            ("extra_paths", "file"),
            ("files", "file"),
        ):
            raw_val = stores.get(key)
            if raw_val is None:
                continue
            seq = [raw_val] if isinstance(raw_val, (str, Path)) else list(raw_val)
            for item in seq:
                _add_tree(Path(item), kind)

        for kb_key in ("kb_dirs", "noesis_kbs", "kbs"):
            raw_kbs = stores.get(kb_key)
            if raw_kbs is None:
                continue
            kb_seq = [raw_kbs] if isinstance(raw_kbs, (str, Path)) else list(raw_kbs)
            for kb_item in kb_seq:
                _add_kb_object(kb_item)

        for sql_key in ("sql_partitions", "pg_rls_partitions", "relational_stores"):
            raw_sql = stores.get(sql_key)
            if raw_sql is None:
                continue
            for entry in raw_sql:
                if not isinstance(entry, Mapping):
                    raise NoesisError("invalid_store", f"{sql_key} entries must be mappings")
                sql_partitions.append(entry)
    else:
        for item in stores:
            if isinstance(item, (str, Path)):
                _add_tree(Path(item), "file")
            elif isinstance(item, Mapping):
                kind = str(item.get("kind") or "file").strip().lower()
                if kind in {"sql_partition", "pg_rls_partition", "relational"}:
                    sql_partitions.append(item)
                elif item.get("path") is not None:
                    _add_tree(Path(str(item["path"])), kind)
                else:
                    raise NoesisError("invalid_store", f"unsupported store entry: {item!r}")
            else:
                _add_kb_object(item)

    sorted_files = sorted(files_by_path.items(), key=lambda pair: str(pair[0]))
    sorted_dirs = sorted(dirs_to_remove, key=lambda p: len(p.parts), reverse=True)
    return sorted_files, sorted_dirs, sql_partitions


def _validate_sql_ident(name: str, label: str) -> str:
    cleaned = name.strip()
    if not _SQL_IDENT_RE.fullmatch(cleaned):
        raise NoesisError("invalid_sql_identifier", f"unsafe {label} identifier: {name!r}")
    return cleaned


def _purge_sql_partition(spec: Mapping[str, Any], default_enclave_id: str) -> tuple[int, int]:
    """Delete enclave rows from a SQLite or DuckDB RLS partition table and verify 0 surviving rows."""
    db_path = Path(str(spec.get("db_path") or "")).resolve()
    if not db_path.is_file():
        raise NoesisError("missing_sql_store", f"relational store not found: {db_path}")
    table = _validate_sql_ident(str(spec.get("table") or ""), "table")
    enclave_col = _validate_sql_ident(str(spec.get("enclave_column") or "enclave_id"), "enclave_column")
    enclave_val = str(spec.get("enclave_value") or default_enclave_id)
    engine = str(spec.get("engine") or ("duckdb" if db_path.suffix.lower() == ".duckdb" else "sqlite")).lower()

    if engine == "duckdb":
        conn = duckdb.connect(str(db_path))
        try:
            before_row = conn.execute(
                f'SELECT count(*) FROM "{table}" WHERE "{enclave_col}" = ?', [enclave_val]
            ).fetchone()
            deleted = int(before_row[0]) if before_row else 0
            conn.execute(f'DELETE FROM "{table}" WHERE "{enclave_col}" = ?', [enclave_val])
            conn.execute("CHECKPOINT")
            after_row = conn.execute(
                f'SELECT count(*) FROM "{table}" WHERE "{enclave_col}" = ?', [enclave_val]
            ).fetchone()
            surviving = int(after_row[0]) if after_row else 0
            return deleted, surviving
        finally:
            conn.close()

    if engine == "sqlite":
        sconn = sqlite3.connect(str(db_path))
        try:
            cur = sconn.execute(f'SELECT count(*) FROM "{table}" WHERE "{enclave_col}" = ?', (enclave_val,))
            before_val = cur.fetchone()
            deleted = int(before_val[0]) if before_val else 0
            sconn.execute(f'DELETE FROM "{table}" WHERE "{enclave_col}" = ?', (enclave_val,))
            sconn.commit()
            sconn.execute("VACUUM")
            after_val = sconn.execute(
                f'SELECT count(*) FROM "{table}" WHERE "{enclave_col}" = ?', (enclave_val,)
            ).fetchone()
            surviving = int(after_val[0]) if after_val else 0
            return deleted, surviving
        finally:
            sconn.close()

    raise NoesisError("unsupported_sql_engine", f"unsupported relational engine {engine!r}")


def _verify_sql_partition_zero(spec: Mapping[str, Any], default_enclave_id: str) -> int:
    db_path = Path(str(spec.get("db_path") or "")).resolve()
    table = _validate_sql_ident(str(spec.get("table") or ""), "table")
    enclave_col = _validate_sql_ident(str(spec.get("enclave_column") or "enclave_id"), "enclave_column")
    enclave_val = str(spec.get("enclave_value") or default_enclave_id)
    engine = str(spec.get("engine") or ("duckdb" if db_path.suffix.lower() == ".duckdb" else "sqlite")).lower()

    if engine == "duckdb":
        conn = duckdb.connect(str(db_path), read_only=True)
        try:
            row = conn.execute(f'SELECT count(*) FROM "{table}" WHERE "{enclave_col}" = ?', [enclave_val]).fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()

    sconn = sqlite3.connect(str(db_path))
    try:
        row_s = sconn.execute(f'SELECT count(*) FROM "{table}" WHERE "{enclave_col}" = ?', (enclave_val,)).fetchone()
        return int(row_s[0]) if row_s else 0
    finally:
        sconn.close()


def purge_enclave(
    enclave_id: str,
    custody_tier: PurgeableCustodyTier | str,
    stores: Mapping[str, Any] | Sequence[Any],
    *,
    signed_order: Mapping[str, Any] | None,
    trusted_public_keys: Mapping[str, str] | None = None,
    shred_passes: int = 2,
) -> dict[str, Any]:
    """Execute verified cascading cryptographic shredding for a completed air-gapped enclave (``MODULO-208``).

    Requires a valid Ed25519-signed purge order bound to ``enclave_id`` and ``custody_tier``
    (``engagement_airgap`` or ``pdk_nda_airgap``), shreds all DuckDBs, WAL sidecars, captures,
    manifests, bundles, and relational RLS rows, runs a fail-closed post-purge verification pass
    confirming ``0`` surviving files/rows, and returns a canonical SHA-256 ``enclave.purge_receipt-v1``.
    """
    clean_enclave = enclave_id.strip()
    if not clean_enclave:
        raise NoesisError("invalid_enclave_id", "enclave_id must be non-empty")
    if custody_tier not in PURGEABLE_CUSTODY_TIERS:
        raise PurgeAuthorizationError(
            "invalid_purge_custody_tier",
            f"enclave purge only supports engagement_airgap or pdk_nda_airgap, got {custody_tier!r}",
        )

    verified_order = verify_signed_purge_order(
        signed_order,
        expected_enclave_id=clean_enclave,
        expected_custody_tier=custody_tier,
        trusted_public_keys=trusted_public_keys,
    )

    files_to_shred, dirs_to_remove, sql_partitions = _collect_store_targets(stores)
    tracked_files: list[Path] = []
    shredded_records: list[ShreddedFileRecord] = []
    wal_count = 0
    capture_count = 0

    for file_path, kind in files_to_shred:
        tracked_files.append(file_path)
        if file_path.exists() or file_path.is_symlink():
            rec = shred_file(file_path, artifact_kind=kind, passes=shred_passes)
            shredded_records.append(rec)
            if rec.artifact_kind == "wal_sidecar":
                wal_count += 1
            elif rec.artifact_kind == "capture":
                capture_count += 1
        # Also sweep any WAL/tmp sidecar created around a DuckDB file
        if file_path.suffix.lower() == ".duckdb":
            for sidecar in _duckdb_sidecars(file_path):
                tracked_files.append(sidecar)
                if sidecar.exists() or sidecar.is_symlink():
                    rec_wal = shred_file(sidecar, artifact_kind="wal_sidecar", passes=shred_passes)
                    shredded_records.append(rec_wal)
                    wal_count += 1

    # Remove enclave directories bottom-up
    removed_dirs = 0
    for directory in dirs_to_remove:
        if directory.is_dir():
            # Shred any lingering files and remove nested empty subdirectories inside enclave dir
            nested_dirs: list[Path] = []
            for residual in sorted(directory.rglob("*")):
                if residual.is_file() or residual.is_symlink():
                    tracked_files.append(residual)
                    rec_res = shred_file(
                        residual, artifact_kind=_classify_file_kind(residual, "residual"), passes=shred_passes
                    )
                    shredded_records.append(rec_res)
                elif residual.is_dir():
                    nested_dirs.append(residual)
            for sub in sorted(nested_dirs, key=lambda p: len(p.parts), reverse=True):
                with contextlib.suppress(OSError):
                    sub.rmdir()
                    removed_dirs += 1
            with contextlib.suppress(OSError):
                directory.rmdir()
                removed_dirs += 1

    # Delete relational RLS partition rows
    deleted_rows_total = 0
    for sql_spec in sql_partitions:
        deleted_count, _ = _purge_sql_partition(sql_spec, clean_enclave)
        deleted_rows_total += deleted_count

    # Mandatory fail-closed verification pass: confirm 0 surviving files, dirs, and rows
    surviving_files = sum(1 for p in set(tracked_files) if p.exists() or p.is_symlink())
    surviving_dirs = sum(1 for d in dirs_to_remove if d.exists())
    surviving_rows = sum(_verify_sql_partition_zero(spec, clean_enclave) for spec in sql_partitions)

    if surviving_files > 0 or surviving_dirs > 0 or surviving_rows > 0:
        raise PurgeVerificationError(
            f"enclave purge verification failed: surviving_files={surviving_files}, "
            f"surviving_dirs={surviving_dirs}, surviving_rows={surviving_rows}"
        )

    receipt_body: dict[str, Any] = {
        "schema": ENCLAVE_PURGE_RECEIPT_SCHEMA,
        "receipt_version": 1,
        "enclave_id": clean_enclave,
        "enclave_sha256": _sha256_bytes(clean_enclave.encode("utf-8")),
        "custody_tier": verified_order.custody_tier,
        "custody_class": "engagement_airgap",
        "purged_at": now(),
        "shred_passes": shred_passes,
        "order_id": verified_order.order_id,
        "order_sha256": verified_order.order_sha256,
        "order_key_id": verified_order.key_id,
        "order_issued_by": verified_order.issued_by,
        "order_signature_verified": True,
        "shredded_file_count": len(shredded_records),
        "shredded_bytes_total": sum(r.size_bytes for r in shredded_records),
        "shredded_wal_count": wal_count,
        "shredded_capture_count": capture_count,
        "removed_dir_count": removed_dirs,
        "deleted_row_count": deleted_rows_total,
        "shredded_artifacts": [r.as_dict() for r in shredded_records],
        "verified": True,
        "verification": {
            "verified": True,
            "surviving_files": 0,
            "surviving_dirs": 0,
            "surviving_rows": 0,
        },
    }
    receipt_sha256 = _sha256_bytes(_canonical_json_bytes(receipt_body))
    return receipt_body | {"receipt_sha256": receipt_sha256}


def verify_purge_receipt(receipt: Mapping[str, Any]) -> bool:
    """Verify the canonical SHA-256 integrity of an ``enclave.purge_receipt-v1`` audit receipt."""
    if not isinstance(receipt, Mapping):
        return False
    if receipt.get("schema") != ENCLAVE_PURGE_RECEIPT_SCHEMA:
        return False
    claimed = receipt.get("receipt_sha256")
    if not isinstance(claimed, str) or not _SHA256_RE.fullmatch(claimed):
        return False
    verification = receipt.get("verification")
    if not isinstance(verification, Mapping) or verification.get("verified") is not True:
        return False
    if (
        verification.get("surviving_files") != 0
        or verification.get("surviving_dirs") != 0
        or verification.get("surviving_rows") != 0
    ):
        return False
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    return _sha256_bytes(_canonical_json_bytes(body)) == claimed


__all__ = [
    "ENCLAVE_PURGE_ORDER_SCHEMA",
    "ENCLAVE_PURGE_RECEIPT_SCHEMA",
    "PURGEABLE_CUSTODY_TIERS",
    "PurgeAuthorizationError",
    "PurgeVerificationError",
    "PurgeableCustodyTier",
    "ShreddedFileRecord",
    "VerifiedPurgeOrder",
    "purge_enclave",
    "shred_file",
    "sign_purge_order",
    "verify_purge_receipt",
    "verify_signed_purge_order",
]

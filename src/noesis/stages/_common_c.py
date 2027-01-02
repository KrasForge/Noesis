"""Shared pure-stdlib helpers for packaged Noesis stage facades (Modes 8-10)."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from typing import Any

from ..errors import NoesisError

READ_SCOPES: frozenset[str] = frozenset(
    {"knowledge:read", "knowledge:intake:write", "knowledge:reviews:write", "knowledge:admin"}
)
WRITE_SCOPES: frozenset[str] = frozenset({"knowledge:intake:write", "knowledge:reviews:write", "knowledge:admin"})
ADMIN_SCOPES: frozenset[str] = frozenset({"knowledge:admin"})
WORKER_SCOPES: frozenset[str] = frozenset({"operator", "knowledge:maintenance:admin", "knowledge:admin"})
DELETE_SCOPES: frozenset[str] = frozenset(
    {"knowledge:maintenance:admin", "knowledge:retention:execute", "knowledge:admin"}
)

Clock = Callable[[], int]


def now_ms(clock: Clock | None = None) -> int:
    """Return current epoch milliseconds from an optional injected clock."""
    if clock is not None:
        return int(clock())
    return time.time_ns() // 1_000_000


def canonical_json(value: Any) -> str:
    """Serialize ``value`` deterministically for hashing and equality checks."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(value: Any) -> str:
    """Return SHA-256 hex digest of the canonical JSON representation of ``value``."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def bounded_json(value: Any, *, limit: int = 200_000) -> Any:
    """Validate JSON-serializability and byte size, returning a detached copy."""
    try:
        encoded = canonical_json(value)
    except (TypeError, ValueError) as exc:
        raise NoesisError("invalid_input", f"value must be JSON-serializable: {exc}") from exc
    if len(encoded.encode("utf-8")) > limit:
        raise NoesisError("payload_too_large", f"payload exceeds {limit} bytes")
    return json.loads(encoded)


def require_text(value: Any, field: str, *, limit: int = 2000) -> str:
    """Validate a non-empty string field within ``limit`` characters."""
    if not isinstance(value, str):
        raise NoesisError("invalid_input", f"{field} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise NoesisError("invalid_input", f"{field} must not be empty")
    if len(cleaned) > limit:
        raise NoesisError("invalid_input", f"{field} exceeds {limit} characters")
    return cleaned


def require_namespace(namespace: Any) -> str:
    """Validate a non-empty namespace identifier."""
    return require_text(namespace, "namespace", limit=128)


def require_principal(principal_id: Any) -> str:
    """Validate a non-empty principal identifier."""
    return require_text(principal_id, "principal_id", limit=256)


def require_positive_int(value: Any, field: str) -> int:
    """Validate a strictly positive integer, rejecting booleans."""
    if type(value) is not int or value < 1:
        raise NoesisError("invalid_revision", f"{field} must be a positive integer")
    return value


def require_scopes(
    scopes: set[str] | frozenset[str],
    allowed: set[str] | frozenset[str],
    message: str = "required scope is missing",
) -> None:
    """Raise ``unauthorized`` when ``scopes`` does not intersect ``allowed``."""
    if not (scopes & allowed):
        raise NoesisError("unauthorized", message)


def check_access(
    record: Mapping[str, Any],
    principal_id: str,
    scopes: set[str] | frozenset[str],
    *,
    write: bool = False,
) -> None:
    """Enforce owner + scope access control for stage records."""
    required = WRITE_SCOPES if write else READ_SCOPES
    require_scopes(scopes, required, "intake scope is required")
    owner = record.get("owner")
    if owner != principal_id and not (scopes & ADMIN_SCOPES):
        raise NoesisError("unauthorized", "only the record owner or an admin may access this record")

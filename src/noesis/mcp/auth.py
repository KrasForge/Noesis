"""Who may call. ``NOESIS_MCP_AUTH_TOKENS_FILE`` is the file the older servers use as well:

{"<token>": {"client_id": "modulo", "scopes": ["knowledge:read", "knowledge:reviews:write"]}}

ADR-009 adds per-KB scopes (``noesis:kb:<kb_id>:read``, ``noesis:kb:<kb_id>:write``,
``noesis:kb:public_*``, ``noesis:kb:admin``) while preserving 100% backward compatibility with
legacy ``knowledge:*`` scopes.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Literal

from fastmcp.server.auth import AccessToken, TokenVerifier

from ..errors import NoesisError

READ, REVIEW, MONITOR = "knowledge:read", "knowledge:reviews:write", "knowledge:subscriptions:write"
INTAKE_WRITE = "knowledge:intake:write"
EMBEDDINGS = "embeddings:create"
KB_ADMIN = "noesis:kb:admin"
KB_PUBLIC_WILDCARD = "noesis:kb:public_*"
KB_READ_LEGACY = "noesis:read"
EVERYTHING = frozenset({READ, REVIEW, MONITOR, INTAKE_WRITE, KB_ADMIN})
FILE, OPEN = "NOESIS_MCP_AUTH_TOKENS_FILE", "NOESIS_MCP_ALLOW_UNAUTHENTICATED"

MODULO_ENCLAVES: frozenset[str] = frozenset(
    {"engagement_airgap", "pdk_nda_airgap", "personal_vault", "internal_eng"}
)
NAMESPACE_ADMIN = "namespace:admin"
OPERATOR_SCOPE = "operator"

_RESTRICTED_CUSTODY = frozenset(
    {"engagement_airgap", "owner_private", "pdk_nda_airgap", "personal_vault"}
)


class KbAuthorizationError(PermissionError):
    """Raised fail-closed (HTTP 403 / PermissionError) when a token lacks scope for a target KB."""

    status_code: int = 403

    def __init__(self, kb_id: str, action: str, required: str) -> None:
        self.kb_id = kb_id
        self.action = action
        self.required = required
        super().__init__(f"403 forbidden: token lacks scope {required!r} for KB {kb_id!r} ({action})")


def kb_read_scope(kb_id: str) -> str:
    return f"noesis:kb:{kb_id}:read"


def kb_write_scope(kb_id: str) -> str:
    return f"noesis:kb:{kb_id}:write"


def _has_any_kb_scope(scopes: Sequence[str]) -> bool:
    return any(scope.startswith("noesis:kb:") for scope in scopes)


def has_kb_scope(
    scopes: Sequence[str],
    kb_id: str,
    action: Literal["read", "write", "admin"] = "read",
    *,
    custody_class: str | None = None,
) -> bool:
    """Evaluate ADR-009 per-KB scope rules fail-closed."""
    scope_set = set(scopes)
    if KB_ADMIN in scope_set:
        return True

    if action == "admin":
        return False

    if action == "write":
        return kb_write_scope(kb_id) in scope_set

    # action == "read"
    if kb_read_scope(kb_id) in scope_set or kb_write_scope(kb_id) in scope_set:
        return True

    # Wildcard public scope only grants read access to public_reference (or public_* non-restricted) KBs
    if (
        KB_PUBLIC_WILDCARD in scope_set
        and custody_class not in _RESTRICTED_CUSTODY
        and (custody_class == "public_reference" or kb_id.startswith("public_"))
    ):
        return True

    # Backward compatibility: legacy `knowledge:read` or `noesis:read` ONLY when token is NOT
    # explicitly restricted to specific `noesis:kb:*` scopes, and NEVER for restricted custody classes.
    return (
        not _has_any_kb_scope(scopes)
        and custody_class not in _RESTRICTED_CUSTODY
        and (READ in scope_set or KB_READ_LEGACY in scope_set)
    )


def require_kb_scope(
    scopes: Sequence[str],
    kb_id: str,
    action: Literal["read", "write", "admin"] = "read",
    *,
    custody_class: str | None = None,
) -> None:
    """Assert that ``scopes`` permit ``action`` on ``kb_id``, else raise ``KbAuthorizationError`` (403)."""
    if not has_kb_scope(scopes, kb_id, action, custody_class=custody_class):
        required = (
            KB_ADMIN if action == "admin" else kb_write_scope(kb_id) if action == "write" else kb_read_scope(kb_id)
        )
        raise KbAuthorizationError(kb_id, action, required)


class NamespaceAuthorizationError(PermissionError):
    """Raised fail-closed (HTTP 403 / PermissionError) when a token lacks scope for a namespace/enclave."""

    status_code: int = 403

    def __init__(self, namespace: str, action: str, required: str) -> None:
        self.namespace = namespace
        self.action = action
        self.required = required
        super().__init__(
            f"403 unauthorized: token lacks scope {required!r} for namespace {namespace!r} ({action})"
        )


def namespace_read_scope(namespace: str) -> str:
    return f"namespace:{namespace}:read"


def namespace_write_scope(namespace: str) -> str:
    return f"namespace:{namespace}:write"


def _is_valid_namespace_token(namespace: str) -> bool:
    if not isinstance(namespace, str):
        return False
    cleaned = namespace.strip()
    if not cleaned or cleaned != namespace:
        return False
    return not any(ch in cleaned for ch in (":", "*", " ", "\t", "\r", "\n"))


def has_namespace_scope(
    scopes: Sequence[str],
    namespace: str,
    action: Literal["read", "write"] = "read",
) -> bool:
    """Evaluate ``namespace:<enclave>:{read,write}`` scope rules fail-closed."""
    if not _is_valid_namespace_token(namespace):
        return False
    if action not in ("read", "write"):
        return False
    scope_set = set(scopes)
    if OPERATOR_SCOPE in scope_set or NAMESPACE_ADMIN in scope_set:
        return True
    if action == "write":
        return namespace_write_scope(namespace) in scope_set
    # action == "read"
    return (
        namespace_read_scope(namespace) in scope_set
        or namespace_write_scope(namespace) in scope_set
    )


def require_namespace_scope(
    scopes: Sequence[str],
    namespace: str,
    action: Literal["read", "write"] = "read",
) -> None:
    """Assert that ``scopes`` permit ``action`` on ``namespace``, else raise ``NamespaceAuthorizationError`` (403)."""
    if not has_namespace_scope(scopes, namespace, action):
        required = namespace_write_scope(namespace) if action == "write" else namespace_read_scope(namespace)
        raise NamespaceAuthorizationError(namespace, action, required)


class Tokens(TokenVerifier):
    def __init__(self, callers: Mapping[str, tuple[str, list[str]]]) -> None:
        super().__init__()
        self._callers = {hashlib.sha256(token.encode()).digest(): caller for token, caller in callers.items()}

    async def verify_token(self, token: str) -> AccessToken | None:
        found = self._callers.get(
            hashlib.sha256(token.encode()).digest()
        )  # digests: the time says nothing about a token
        return AccessToken(token=token, client_id=found[0], scopes=found[1]) if found else None


def load(path: Path) -> Tokens:
    try:
        if stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise NoesisError("insecure_tokens", f"{path} can be read by others; chmod 600")
        raw = json.loads(path.read_text(encoding="utf-8"))
        callers = {
            str(token): (str(one["client_id"]), [str(scope) for scope in one["scopes"]]) for token, one in raw.items()
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise NoesisError("invalid_tokens", f"{path} is no token file ({type(error).__name__})") from error
    if not callers or any(len(token) < 16 for token in callers):
        raise NoesisError("invalid_tokens", f"{path} needs at least one token, each of 16 characters or more")
    return Tokens(callers)


def for_http(host: str) -> Tokens | None:
    """Without tokens nobody is served, except on this machine and only if that is asked for."""
    if path := os.environ.get(FILE, "").strip():
        return load(Path(path))
    try:
        local = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = False
    if os.environ.get(OPEN, "").strip() != "1":
        raise NoesisError("no_tokens", f"set {FILE}; or {OPEN}=1 to serve without tokens on this machine only")
    if not local:
        raise NoesisError("no_tokens", f"{OPEN} works only with a loopback address, not {host}")
    return None

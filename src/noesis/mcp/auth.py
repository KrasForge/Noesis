"""Who may call. ``NOESIS_MCP_AUTH_TOKENS_FILE`` is the file the older servers use as well:

{"<token>": {"client_id": "modulo", "scopes": ["knowledge:read", "knowledge:reviews:write"]}}
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path

from fastmcp.server.auth import AccessToken, TokenVerifier

from ..errors import NoesisError

READ, REVIEW, MONITOR = "knowledge:read", "knowledge:reviews:write", "knowledge:subscriptions:write"
INTAKE_WRITE = "knowledge:intake:write"
EMBEDDINGS = "embeddings:create"
EVERYTHING = frozenset({READ, REVIEW, MONITOR, INTAKE_WRITE})
FILE, OPEN = "NOESIS_MCP_AUTH_TOKENS_FILE", "NOESIS_MCP_ALLOW_UNAUTHENTICATED"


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

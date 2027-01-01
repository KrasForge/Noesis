"""Shared enclave-isolated DuckDB stage store, spill ceiling, and artifact rollup (NOESIS-3205).

Pure-packaged facade base for Modes 1-3 (Awareness, Exploration, Deep Research) with zero
``src/kb`` imports. Each enclave isolates domain tables under
``<data_dir>/enclaves/<namespace>/stages.duckdb``, routes every response through
``noesis.mcp.spill.spill`` (2048-byte inline ceiling), and rolls exit-gate fields into
``intake_sessions.artifacts`` on every mutation.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import duckdb

from ..control import Control, IntakeLedger
from ..errors import NoesisError
from ..kb.text import sha256
from ..mcp.spill import LIMIT, spill

DEFAULT_NAMESPACE = "internal_eng"
SPILL_LIMIT = LIMIT

_NAMESPACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})

_COMMAND_DDL = """
CREATE TABLE IF NOT EXISTS stage_commands(
    namespace TEXT NOT NULL,
    stage TEXT NOT NULL,
    owner TEXT NOT NULL,
    command_key TEXT NOT NULL,
    action TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY(namespace, stage, owner, command_key)
);
"""


def validate_namespace(namespace: str | None) -> str:
    """Validate and normalize an enclave namespace slug without allowing path traversal."""
    if namespace is None:
        return DEFAULT_NAMESPACE
    cleaned = str(namespace).strip()
    if not cleaned:
        return DEFAULT_NAMESPACE
    if cleaned in {".", ".."} or ".." in cleaned or not _NAMESPACE_RE.match(cleaned):
        raise NoesisError("invalid_namespace", f"namespace {namespace!r} is not a valid enclave identifier")
    return cleaned


def enclave_dir(data_dir: Path | str, namespace: str | None) -> Path:
    """Return ``<data_dir>/enclaves/<namespace>`` for a validated namespace."""
    return Path(data_dir) / "enclaves" / validate_namespace(namespace)


def stage_db_path(data_dir: Path | str, namespace: str | None) -> Path:
    """Return ``<data_dir>/enclaves/<namespace>/stages.duckdb`` for a validated namespace."""
    return enclave_dir(data_dir, namespace) / "stages.duckdb"


def enclave_artifacts_dir(data_dir: Path | str, namespace: str | None) -> Path:
    """Return the per-enclave spill directory under ``<data_dir>/enclaves/<namespace>/artifacts``."""
    return enclave_dir(data_dir, namespace) / "artifacts"


def now_ms() -> int:
    """Return current UTC epoch time in milliseconds."""
    return int(time.time() * 1000)


def canonical_json(value: Any) -> str:
    """Serialize *value* deterministically for hashing and DuckDB storage."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(value: Any) -> str:
    """Compute a SHA-256 hex digest over the canonical JSON encoding of *value*."""
    return sha256(canonical_json(value))


def clean_text(value: Any, *, field: str, max_len: int = 4000, required: bool = True) -> str:
    """Validate and strip a string field."""
    if not isinstance(value, str):
        raise NoesisError("invalid_field", f"{field} must be a string")
    stripped = value.strip()
    if required and not stripped:
        raise NoesisError("invalid_field", f"{field} must not be empty")
    if len(stripped) > max_len:
        raise NoesisError("invalid_field", f"{field} exceeds {max_len} characters")
    return stripped


def clean_bounded_list(value: Any, *, field: str, max_items: int) -> list[Any]:
    """Validate a list/sequence field bounded by *max_items*."""
    if value is None:
        return []
    if isinstance(value, str | bytes) or not isinstance(value, Sequence):
        raise NoesisError("invalid_field", f"{field} must be a list")
    items = list(value)
    if len(items) > max_items:
        raise NoesisError("limit_exceeded", f"{field} allows at most {max_items} items")
    return items


def clean_url(value: Any, *, field: str = "url") -> str:
    """Validate an http/https URL with a non-empty host."""
    raw = clean_text(value, field=field, max_len=2048, required=True)
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in _ALLOWED_URL_SCHEMES or not parsed.netloc:
        raise NoesisError("invalid_url", f"{field} must be an http or https URL with a host")
    return raw


class StageStore:
    """Base store managing per-enclave DuckDB isolation, spill handles, and artifact rollups."""

    def __init__(
        self,
        data_dir: Path | str,
        namespace: str | None = DEFAULT_NAMESPACE,
        *,
        control: Control | None = None,
        ledger: IntakeLedger | None = None,
        artifacts_dir: Path | None = None,
        ddl: str = "",
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.namespace = validate_namespace(namespace)
        self.enclave_path = enclave_dir(self.data_dir, self.namespace)
        self.db_path = stage_db_path(self.data_dir, self.namespace)
        self.artifacts_dir = (
            Path(artifacts_dir) if artifacts_dir is not None else enclave_artifacts_dir(self.data_dir, self.namespace)
        )
        self.control = control
        if ledger is not None:
            self.ledger: IntakeLedger | None = ledger
        elif control is not None:
            self.ledger = IntakeLedger(control)
        else:
            self.ledger = None
        self._clock_ms = clock_ms or now_ms
        self._lock = threading.RLock()
        self.enclave_path.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.conn: duckdb.DuckDBPyConnection = duckdb.connect(str(self.db_path))
        self.conn.execute(_COMMAND_DDL)
        if ddl:
            self.conn.execute(ddl)

    def close(self) -> None:
        """Close the underlying enclave DuckDB connection."""
        with self._lock:
            self.conn.close()

    def __enter__(self) -> StageStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def now_ms(self) -> int:
        return int(self._clock_ms())

    def require_namespace(self, namespace: str | None) -> str:
        """Verify an optional caller-supplied namespace matches this store's enclave."""
        if namespace is None:
            return self.namespace
        normalized = validate_namespace(namespace)
        if normalized != self.namespace:
            raise NoesisError(
                "enclave_mismatch",
                f"store is bound to enclave {self.namespace!r}, cannot access {normalized!r}",
            )
        return normalized

    def respond(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Pass *payload* through ``noesis.mcp.spill.spill`` enforcing the 2048-byte ceiling."""
        raw = dict(payload)
        raw.setdefault("namespace", self.namespace)
        return spill(self.artifacts_dir, raw)

    def load_command(
        self,
        *,
        stage: str,
        owner: str,
        command_key: str,
        payload_hash: str,
    ) -> dict[str, Any] | None:
        """Return a cached command response on exact replay, or raise on payload conflict."""
        row = self.conn.execute(
            "SELECT payload_sha256, response_json FROM stage_commands "
            "WHERE namespace = ? AND stage = ? AND owner = ? AND command_key = ?",
            [self.namespace, stage, owner, command_key],
        ).fetchone()
        if row is None:
            return None
        stored_hash, response_json = row
        if str(stored_hash) != payload_hash:
            raise NoesisError(
                "idempotency_conflict",
                f"command_key {command_key!r} was already used with a different payload",
            )
        cached = json.loads(str(response_json))
        if isinstance(cached, dict):
            cached["idempotent"] = True
            return cached
        return {"result": cached, "idempotent": True}

    def save_command(
        self,
        *,
        stage: str,
        owner: str,
        command_key: str,
        action: str,
        payload_hash: str,
        response: Mapping[str, Any],
    ) -> None:
        """Persist a command response for idempotent replay inside this enclave."""
        self.conn.execute(
            "INSERT INTO stage_commands("
            "namespace, stage, owner, command_key, action, payload_sha256, response_json, created_at_ms"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                self.namespace,
                stage,
                owner,
                command_key,
                action,
                payload_hash,
                canonical_json(dict(response)),
                self.now_ms(),
            ],
        )

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        """Fetch an intake session from the attached ledger, asserting enclave ownership."""
        if self.ledger is None:
            return None
        session = self.ledger.get(session_id)
        session_ns = str(session.get("namespace") or DEFAULT_NAMESPACE)
        if session_ns != self.namespace:
            raise NoesisError(
                "enclave_mismatch",
                f"session {session_id!r} belongs to enclave {session_ns!r}, not {self.namespace!r}",
            )
        return session

    def roll_artifacts(
        self,
        session_id: str,
        exit_fields: Mapping[str, Any],
        *,
        expected_revision: int | None = None,
        note: str | None = None,
        actor: str = "local",
        metadata: Mapping[str, Any] | None = None,
        references: Sequence[Any] | None = None,
    ) -> dict[str, Any] | None:
        """Roll domain exit-gate fields into ``intake_sessions.artifacts`` via ``mutate_stage``."""
        if self.ledger is None:
            return None
        session = self.get_session(session_id)
        assert session is not None
        filtered = {k: v for k, v in dict(exit_fields).items() if k != "exit_gate"}
        return self.ledger.mutate_stage(
            session_id,
            expected_revision=expected_revision,
            artifact=filtered,
            metadata=metadata,
            references=references,
            note=note,
            actor=actor,
        )


__all__ = [
    "DEFAULT_NAMESPACE",
    "SPILL_LIMIT",
    "StageStore",
    "canonical_json",
    "clean_bounded_list",
    "clean_text",
    "clean_url",
    "digest",
    "enclave_artifacts_dir",
    "enclave_dir",
    "now_ms",
    "stage_db_path",
    "validate_namespace",
]

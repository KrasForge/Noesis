"""ADR-0014 MCP W3C ``_meta.traceparent`` extractor, zero-content span middleware, and custody-gated exporter.

Implements ``NOESIS-3401``:
- Strict W3C Trace Context (``traceparent`` / ``tracestate``) extraction from JSON-RPC ``params._meta``
  with HTTP header fallback, generating child spans named ``<mcp.method> <tool_name>``.
- Disjoint four-state ``mcp.tool.outcome`` classification: ``ok``, ``tool_error``, ``abstain``, ``protocol_error``.
- ``OBS-INV-01``: zero raw prompt, argument, response, or document text in span attributes; only SHA-256 digests
  (``aristoteles.artifact.sha256``), ``aristoteles.techne.spill_bytes``, ``aristoteles.custody.class``, and
  canonical ``aristoteles.*`` / ``gen_ai.*`` / ``mcp.*`` attributes.
- ``OBS-INV-02``: spans tagged ``engagement_airgap``, ``owner_private``, or ``tlp_restricted`` (or any non-public
  custody class) are never forwarded to remote ``OTEL_EXPORTER_OTLP_ENDPOINT`` collectors.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import json
import logging
import math
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

import mcp.types as mt
from fastmcp.exceptions import NotFoundError, ToolError
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools.base import ToolResult
from pydantic import ValidationError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .. import __version__
from ..errors import NoesisError
from . import auth

logger = logging.getLogger("noesis.mcp.tracing")

Outcome = Literal["ok", "tool_error", "abstain", "protocol_error"]
SpanKind = Literal["SERVER", "CLIENT", "INTERNAL"]
SpanStatus = Literal["OK", "ERROR", "UNSET"]
AttributeValue = str | int | float | bool | tuple[str, ...]

VALID_OUTCOMES: frozenset[str] = frozenset({"ok", "tool_error", "abstain", "protocol_error"})
VALID_CUSTODY_CLASSES: frozenset[str] = frozenset(
    {"public_reference", "topical_corpus", "engagement_airgap", "owner_private", "tlp_restricted"}
)
VALID_SPAN_ROLES: frozenset[str] = frozenset(
    {"root", "node", "llm_turn", "mcp_call", "verification", "synthesis", "commit"}
)
VALID_FINISH_REASONS: frozenset[str] = frozenset({"stop", "tool_calls", "length", "content_filter"})
RESTRICTED_CUSTODY_CLASSES: frozenset[str] = frozenset({"engagement_airgap", "owner_private", "tlp_restricted"})
REMOTE_EXPORTABLE_CUSTODY_CLASSES: frozenset[str] = frozenset({"public_reference", "topical_corpus"})
MODULO_ENCLAVE_TO_CUSTODY_CLASS: dict[str, str] = {
    "engagement_airgap": "engagement_airgap",
    "pdk_nda_airgap": "engagement_airgap",
    "personal_vault": "owner_private",
    "internal_eng": "topical_corpus",
}


def map_custody_class(value: str | None) -> str | None:
    """Map a canonical custody class or Modulo enclave name into ``VALID_CUSTODY_CLASSES``."""
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if normalized in VALID_CUSTODY_CLASSES:
        return normalized
    return MODULO_ENCLAVE_TO_CUSTODY_CLASS.get(normalized)


_ABSTAIN_VERDICTS: frozenset[str] = frozenset({"abstain", "unknown_or_timeout"})
_ERROR_STATUSES: frozenset[str] = frozenset({"error", "failed"})

_TRACEPARENT_RE = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(?:-.+)?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
_HEX2_RE = re.compile(r"^[0-9a-f]{2}$")
_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16

#: Content-bearing keys explicitly forbidden under OBS-INV-01 and registry/aristoteles_otel.yaml.
FORBIDDEN_CONTENT_KEYS: frozenset[str] = frozenset(
    {
        "gen_ai.prompt",
        "gen_ai.completion",
        "gen_ai.input.messages",
        "gen_ai.output.messages",
        "gen_ai.system_instructions",
        "mcp.tool.arguments",
        "mcp.tool.result",
        "mcp.tool.output",
        "prompt",
        "completion",
        "claim",
        "query",
        "response",
        "body",
        "text",
        "document",
        "content",
        "quote",
        "evidence",
    }
)

#: Canonical ADR-0014 §2.2 + registry/aristoteles_otel.yaml attribute schema (key -> expected type tag).
CANONICAL_ATTRIBUTE_SCHEMA: Mapping[str, Literal["string", "int", "double", "bool", "string[]"]] = {
    # OTel GenAI semantic conventions (§2.2 / registry.gen_ai)
    "gen_ai.system": "string",
    "gen_ai.request.model": "string",
    "gen_ai.usage.input_tokens": "int",
    "gen_ai.usage.output_tokens": "int",
    "gen_ai.usage.cache_read_input_tokens": "int",
    "gen_ai.response.finish_reasons": "string[]",
    # MCP semantic conventions (§2.1 / registry.mcp)
    "mcp.method": "string",
    "mcp.tool.name": "string",
    "mcp.tool.outcome": "string",
    "mcp.tool.args_sha256": "string",
    # Aristoteles semantic conventions (§2.2 / registry.aristoteles)
    "aristoteles.praxis.process_id": "string",
    "aristoteles.praxis.node_id": "string",
    "aristoteles.praxis.attempt_id": "int",
    "aristoteles.praxis.span_role": "string",
    "aristoteles.techne.profile": "string",
    "aristoteles.techne.phase": "string",
    "aristoteles.techne.prefix_cache_hit": "bool",
    "aristoteles.techne.spill_bytes": "int",
    "aristoteles.techne.scrubber_redactions": "int",
    "aristoteles.oikos.flock_wait_ms": "int",
    "aristoteles.custody.class": "string",
    "aristoteles.artifact.sha256": "string",
    "aristoteles.usage.cost_usd": "double",
    "aristoteles.phylax.canary_triggered": "bool",
}

_PROPAGATION_META_ALIASES: Mapping[str, str] = {
    "aristoteles.praxis.process_id": "aristoteles.praxis.process_id",
    "process_id": "aristoteles.praxis.process_id",
    "aristoteles.praxis.node_id": "aristoteles.praxis.node_id",
    "node_id": "aristoteles.praxis.node_id",
    "aristoteles.praxis.attempt_id": "aristoteles.praxis.attempt_id",
    "attempt_id": "aristoteles.praxis.attempt_id",
    "aristoteles.techne.profile": "aristoteles.techne.profile",
    "profile": "aristoteles.techne.profile",
    "aristoteles.techne.phase": "aristoteles.techne.phase",
    "phase": "aristoteles.techne.phase",
    "aristoteles.techne.scrubber_redactions": "aristoteles.techne.scrubber_redactions",
    "scrubber_redactions": "aristoteles.techne.scrubber_redactions",
    "aristoteles.oikos.flock_wait_ms": "aristoteles.oikos.flock_wait_ms",
    "flock_wait_ms": "aristoteles.oikos.flock_wait_ms",
    "aristoteles.custody.class": "aristoteles.custody.class",
    "custody_class": "aristoteles.custody.class",
}


class AuthorizationToolError(ToolError):
    """Subclass of ``ToolError`` for HTTP 401/403 authorization failures (classified as ``protocol_error``)."""

    def __init__(self, message: str, *, status_code: int = 403) -> None:
        self.status_code = status_code
        super().__init__(message)


def new_trace_id() -> str:
    """Return a non-zero 128-bit W3C trace ID as 32 lowercase hex characters."""
    while True:
        candidate = secrets.token_hex(16)
        if candidate != _ZERO_TRACE_ID:
            return candidate


def new_span_id() -> str:
    """Return a non-zero 64-bit W3C span ID as 16 lowercase hex characters."""
    while True:
        candidate = secrets.token_hex(8)
        if candidate != _ZERO_SPAN_ID:
            return candidate


def sha256_canonical(value: Any) -> str:
    """Compute a deterministic SHA-256 hex digest of any JSON-serializable value (never stores plaintext)."""
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def format_span_name(method: str, tool_name: str, *, server_name: str = "noesis") -> str:
    """Format canonical MCP span name ``<mcp.method> <tool_name>`` (e.g. ``tools/call noesis/verify``)."""
    clean_method = method.strip() or "tools/call"
    clean_tool = tool_name.strip()
    if not clean_tool:
        return clean_method
    if "/" in clean_tool or not server_name:
        return f"{clean_method} {clean_tool}"
    return f"{clean_method} {server_name}/{clean_tool}"


def normalize_tool_name(tool_name: str, *, server_name: str = "noesis") -> str:
    """Return qualified tool name (e.g. ``noesis/verify_claim``) without double-prefixing."""
    clean_tool = tool_name.strip()
    if "/" in clean_tool or not server_name:
        return clean_tool
    return f"{server_name}/{clean_tool}"


def _sanitize_tracestate(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 512:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return None
    return cleaned


@dataclass(frozen=True)
class TraceContext:
    """W3C Trace Context Level 1 representation."""

    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    trace_flags: str = "01"
    tracestate: str | None = None
    version: str = "00"

    def __post_init__(self) -> None:
        if not _HEX2_RE.fullmatch(self.version) or self.version == "ff":
            raise ValueError(f"invalid W3C traceparent version: {self.version!r}")
        if not _HEX32_RE.fullmatch(self.trace_id) or self.trace_id == _ZERO_TRACE_ID:
            raise ValueError(f"invalid W3C trace_id: {self.trace_id!r}")
        if not _HEX16_RE.fullmatch(self.span_id) or self.span_id == _ZERO_SPAN_ID:
            raise ValueError(f"invalid W3C span_id: {self.span_id!r}")
        if self.parent_span_id is not None and (
            not _HEX16_RE.fullmatch(self.parent_span_id) or self.parent_span_id == _ZERO_SPAN_ID
        ):
            raise ValueError(f"invalid W3C parent_span_id: {self.parent_span_id!r}")
        if not _HEX2_RE.fullmatch(self.trace_flags):
            raise ValueError(f"invalid W3C trace_flags: {self.trace_flags!r}")

    @property
    def sampled(self) -> bool:
        return bool(int(self.trace_flags, 16) & 0x01)

    def to_traceparent(self) -> str:
        return f"{self.version}-{self.trace_id}-{self.span_id}-{self.trace_flags}"

    def to_meta(self) -> dict[str, str]:
        meta: dict[str, str] = {"traceparent": self.to_traceparent()}
        if self.tracestate:
            meta["tracestate"] = self.tracestate
        return meta

    def to_headers(self) -> dict[str, str]:
        return self.to_meta()

    def child(self) -> TraceContext:
        return TraceContext(
            trace_id=self.trace_id,
            span_id=new_span_id(),
            parent_span_id=self.span_id,
            trace_flags=self.trace_flags,
            tracestate=self.tracestate,
            version="00",
        )

    @classmethod
    def new_root(cls, *, sampled: bool = True, tracestate: str | None = None) -> TraceContext:
        return cls(
            trace_id=new_trace_id(),
            span_id=new_span_id(),
            parent_span_id=None,
            trace_flags="01" if sampled else "00",
            tracestate=_sanitize_tracestate(tracestate),
            version="00",
        )


def parse_traceparent(raw: str | None, *, tracestate: str | None = None) -> TraceContext | None:
    """Strictly parse a W3C ``traceparent`` string; returns ``None`` if absent or invalid."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    match = _TRACEPARENT_RE.fullmatch(text)
    if match is None:
        return None
    version, trace_id, parent_id, flags = match.groups()
    if version == "ff":
        return None
    if version == "00" and len(text) != 55:
        return None
    if trace_id == _ZERO_TRACE_ID or parent_id == _ZERO_SPAN_ID:
        return None
    return TraceContext(
        trace_id=trace_id,
        span_id=parent_id,
        parent_span_id=None,
        trace_flags=flags,
        tracestate=_sanitize_tracestate(tracestate),
        version="00" if version == "00" else version,
    )


def _meta_to_dict(raw: Any) -> dict[str, Any]:
    """Normalize a raw ``_meta`` object (Mapping, Pydantic model, or JSON-RPC envelope) to a plain dict."""
    if raw is None:
        return {}
    if isinstance(raw, Mapping):
        params = raw.get("params")
        if isinstance(params, Mapping):
            nested = params.get("_meta")
            if isinstance(nested, Mapping):
                return dict(nested)
            nested_alt = params.get("meta")
            if isinstance(nested_alt, Mapping):
                return dict(nested_alt)
        direct_meta = raw.get("_meta")
        if isinstance(direct_meta, Mapping):
            return dict(direct_meta)
        direct_alt = raw.get("meta")
        if isinstance(direct_alt, Mapping):
            return dict(direct_alt)
        return dict(raw)
    model_dump = getattr(raw, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(by_alias=True, exclude_none=True)
        if isinstance(dumped, Mapping):
            return dict(dumped)
    return {}


def extract_trace_context(
    params_meta: Any | None = None,
    http_headers: Mapping[str, str] | None = None,
) -> TraceContext | None:
    """Extract parent ``TraceContext`` from JSON-RPC ``params._meta`` with HTTP ``traceparent`` fallback."""
    meta = _meta_to_dict(params_meta)
    meta_tp = meta.get("traceparent")
    meta_ts = meta.get("tracestate")
    parsed = parse_traceparent(meta_tp if isinstance(meta_tp, str) else None, tracestate=_sanitize_tracestate(meta_ts))
    if parsed is not None:
        return parsed

    if http_headers:
        lowered = {str(k).lower(): str(v) for k, v in http_headers.items()}
        hdr_tp = lowered.get("traceparent")
        hdr_ts = lowered.get("tracestate")
        return parse_traceparent(hdr_tp, tracestate=_sanitize_tracestate(hdr_ts))
    return None


def _is_valid_attr_value(expected: Literal["string", "int", "double", "bool", "string[]"], value: Any) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "double":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))
    if expected == "bool":
        return isinstance(value, bool)
    if expected == "string[]":
        return isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value)
    return False


def _coerce_attr_value(
    expected: Literal["string", "int", "double", "bool", "string[]"], value: Any
) -> AttributeValue | None:
    if not _is_valid_attr_value(expected, value):
        return None
    if expected == "double":
        return float(value)
    if expected == "string[]":
        return tuple(str(item) for item in value)
    return value  # type: ignore[no-any-return]


def sanitize_attributes(raw_attributes: Mapping[str, Any]) -> dict[str, AttributeValue]:
    """Enforce ``OBS-INV-01`` and canonical schema typing by keeping only allowlisted, valid attributes."""
    clean: dict[str, AttributeValue] = {}
    for key, value in raw_attributes.items():
        if key in FORBIDDEN_CONTENT_KEYS:
            continue
        expected = CANONICAL_ATTRIBUTE_SCHEMA.get(key)
        if expected is None:
            continue
        coerced = _coerce_attr_value(expected, value)
        if coerced is None:
            continue
        if key == "aristoteles.custody.class":
            mapped_custody = map_custody_class(coerced if isinstance(coerced, str) else None)
            if mapped_custody is None:
                continue
            coerced = mapped_custody
        if key == "mcp.tool.outcome" and coerced not in VALID_OUTCOMES:
            continue
        if key == "aristoteles.praxis.span_role" and coerced not in VALID_SPAN_ROLES:
            continue
        if key == "gen_ai.response.finish_reasons" and (
            not isinstance(coerced, tuple) or any(item not in VALID_FINISH_REASONS for item in coerced)
        ):
            continue
        if key in {"aristoteles.artifact.sha256", "mcp.tool.args_sha256"} and (
            not isinstance(coerced, str) or not _SHA256_RE.fullmatch(coerced)
        ):
            continue
        if (
            key
            in {
                "aristoteles.techne.spill_bytes",
                "aristoteles.techne.scrubber_redactions",
                "aristoteles.oikos.flock_wait_ms",
                "aristoteles.praxis.attempt_id",
            }
            and isinstance(coerced, int)
            and coerced < 0
        ):
            continue
        clean[key] = coerced
    return clean


def extract_propagation_attributes(params_meta: Any | None = None) -> dict[str, AttributeValue]:
    """Extract only allowlisted ``aristoteles.*`` metadata keys from incoming ``_meta``."""
    meta = _meta_to_dict(params_meta)
    candidate: dict[str, Any] = {}
    for raw_key, canonical_key in _PROPAGATION_META_ALIASES.items():
        if raw_key in meta and canonical_key not in candidate:
            candidate[canonical_key] = meta[raw_key]
    return sanitize_attributes(candidate)


def resolve_custody_class(*candidates: str | None) -> str:
    """Select the effective custody class fail-closed (never downgrades a restricted class)."""
    valid = [m for c in candidates if (m := map_custody_class(c)) is not None]
    for restricted_priority in ("engagement_airgap", "tlp_restricted", "owner_private"):
        if restricted_priority in valid:
            return restricted_priority
    for non_restricted in ("topical_corpus", "public_reference"):
        if non_restricted in valid:
            return non_restricted
    return "public_reference"


def _extract_verdict(payload: Mapping[str, Any]) -> str | None:
    verdict = payload.get("verdict")
    if isinstance(verdict, str):
        return verdict
    summary = payload.get("summary")
    if isinstance(summary, Mapping) and isinstance(summary.get("verdict"), str):
        return str(summary["verdict"])
    answer = payload.get("answer")
    if isinstance(answer, Mapping) and isinstance(answer.get("verdict"), str):
        return str(answer["verdict"])
    status = payload.get("status")
    if isinstance(status, str) and status.strip().lower() in _ABSTAIN_VERDICTS:
        return status
    return None


def _extract_custody_from_payload(payload: Mapping[str, Any] | None) -> str | None:
    if not isinstance(payload, Mapping):
        return None
    candidates: list[str] = []
    keys = ("custody_class", "custody_tier", "target_custody_tier", "enclave", "namespace")
    for source in (payload, payload.get("summary")):
        if not isinstance(source, Mapping):
            continue
        for key in keys:
            mapped = map_custody_class(source.get(key))
            if mapped is not None:
                candidates.append(mapped)
    return resolve_custody_class(*candidates) if candidates else None


def _extract_payload_from_tool_result(result: ToolResult) -> Mapping[str, Any] | None:
    if isinstance(result.structured_content, Mapping):
        return result.structured_content
    for block in result.content:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            try:
                parsed = json.loads(text)
            except ValueError:
                continue
            if isinstance(parsed, Mapping):
                return parsed
    return None


def classify_outcome(
    *,
    payload: Mapping[str, Any] | None = None,
    is_error: bool = False,
    exception: BaseException | None = None,
    http_status: int | None = None,
) -> Outcome:
    """Classify an MCP tool call into one of the 4 disjoint ``mcp.tool.outcome`` states."""
    if http_status is not None and http_status != 200:
        return "protocol_error"
    if exception is not None:
        return classify_exception(exception)
    if is_error:
        return "tool_error"
    if payload is not None:
        if payload.get("isError") is True or payload.get("is_error") is True:
            return "tool_error"
        status_val = payload.get("status")
        if isinstance(status_val, str) and status_val.strip().lower() in _ERROR_STATUSES:
            return "tool_error"
        verdict = _extract_verdict(payload)
        if verdict is not None and verdict.strip().lower() in _ABSTAIN_VERDICTS:
            return "abstain"
    return "ok"


def _exception_http_status(exc: BaseException) -> int | None:
    if isinstance(exc, AuthorizationToolError):
        return exc.status_code
    if isinstance(exc, auth.KbAuthorizationError):
        return exc.status_code
    if isinstance(exc, urllib.error.HTTPError):
        return int(exc.code)
    cause = exc.__cause__
    if isinstance(cause, auth.KbAuthorizationError):
        return cause.status_code
    if isinstance(exc, ToolError):
        lowered = str(exc).lower()
        if lowered.startswith("401") or "unauthorized" in lowered:
            return 401
        if lowered.startswith(("403", "missing_scope:")) or "forbidden" in lowered:
            return 403
    return None


def classify_exception(exc: BaseException) -> Outcome:
    """Classify an exception raised during MCP dispatch into ``protocol_error`` or ``tool_error``."""
    if _exception_http_status(exc) is not None:
        return "protocol_error"
    if isinstance(
        exc,
        (
            auth.KbAuthorizationError,
            PermissionError,
            ValidationError,
            NotFoundError,
            TimeoutError,
            asyncio.TimeoutError,
            ConnectionError,
            urllib.error.URLError,
            OSError,
            json.JSONDecodeError,
        ),
    ):
        return "protocol_error"
    if isinstance(exc, ToolError):
        if isinstance(exc.__cause__, (auth.KbAuthorizationError, PermissionError, TimeoutError, ConnectionError)):
            return "protocol_error"
        return "tool_error"
    if isinstance(exc, NoesisError):
        return "tool_error"
    return "protocol_error"


def _error_type_tag(exc: BaseException) -> str:
    """Return a bounded, zero-plaintext error type tag for OTLP ``status.message``."""
    http_code = _exception_http_status(exc)
    if http_code is not None:
        return f"HTTP_{http_code}"
    if isinstance(exc, NoesisError):
        return exc.code
    if isinstance(exc.__cause__, NoesisError):
        return exc.__cause__.code
    return type(exc).__name__


@dataclass(frozen=True)
class SpanRecord:
    """Immutable zero-content OTLP-compatible span record."""

    name: str
    trace_id: str
    span_id: str
    parent_span_id: str | None
    kind: SpanKind
    start_time_ns: int
    end_time_ns: int
    status: SpanStatus
    attributes: Mapping[str, AttributeValue] = field(default_factory=dict)
    trace_flags: str = "01"
    tracestate: str | None = None
    status_message: str | None = None

    def __post_init__(self) -> None:
        sanitized = sanitize_attributes(self.attributes)
        object.__setattr__(self, "attributes", sanitized)
        redactions = sanitized.get("aristoteles.techne.scrubber_redactions")
        canary = sanitized.get("aristoteles.phylax.canary_triggered")
        if ((isinstance(redactions, int) and redactions > 0) or canary is True) and self.status != "ERROR":
            object.__setattr__(self, "status", "ERROR")

    @property
    def custody_class(self) -> str:
        val = self.attributes.get("aristoteles.custody.class")
        return val if isinstance(val, str) else ""

    @property
    def outcome(self) -> str | None:
        val = self.attributes.get("mcp.tool.outcome")
        return val if isinstance(val, str) else None

    def to_dict(self) -> dict[str, Any]:
        attrs: dict[str, Any] = {k: list(v) if isinstance(v, tuple) else v for k, v in sorted(self.attributes.items())}
        return {
            "name": self.name,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "trace_flags": self.trace_flags,
            "tracestate": self.tracestate,
            "kind": self.kind,
            "start_time_ns": self.start_time_ns,
            "end_time_ns": self.end_time_ns,
            "status": self.status,
            "status_message": self.status_message,
            "attributes": attrs,
        }

    def to_otlp_span(self) -> dict[str, Any]:
        """Serialize into standard OTLP/HTTP JSON ``Span`` structure."""
        kind_code = {"INTERNAL": 1, "SERVER": 2, "CLIENT": 3}[self.kind]
        status_code = {"UNSET": 0, "OK": 1, "ERROR": 2}[self.status]
        otlp_attrs: list[dict[str, Any]] = []
        for key, value in sorted(self.attributes.items()):
            otlp_attrs.append({"key": key, "value": _otlp_any_value(value)})
        status_obj: dict[str, Any] = {"code": status_code}
        if self.status_message:
            status_obj["message"] = self.status_message
        span: dict[str, Any] = {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "kind": kind_code,
            "startTimeUnixNano": str(self.start_time_ns),
            "endTimeUnixNano": str(self.end_time_ns),
            "attributes": otlp_attrs,
            "status": status_obj,
        }
        if self.parent_span_id is not None:
            span["parentSpanId"] = self.parent_span_id
        if self.tracestate:
            span["traceState"] = self.tracestate
        return span


def _otlp_any_value(value: AttributeValue) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, tuple):
        return {"arrayValue": {"values": [{"stringValue": item} for item in value]}}
    return {"stringValue": value}


def validate_span_conformance(span: SpanRecord) -> list[str]:
    """Validate a ``SpanRecord`` against ADR-0014 §2.1, §2.2, and ``OBS-INV-01`` schema rules."""
    errors: list[str] = []
    if not _HEX32_RE.fullmatch(span.trace_id) or span.trace_id == _ZERO_TRACE_ID:
        errors.append(f"invalid trace_id: {span.trace_id!r}")
    if not _HEX16_RE.fullmatch(span.span_id) or span.span_id == _ZERO_SPAN_ID:
        errors.append(f"invalid span_id: {span.span_id!r}")
    if span.parent_span_id is not None and (
        not _HEX16_RE.fullmatch(span.parent_span_id) or span.parent_span_id == _ZERO_SPAN_ID
    ):
        errors.append(f"invalid parent_span_id: {span.parent_span_id!r}")
    if span.end_time_ns < span.start_time_ns:
        errors.append("end_time_ns precedes start_time_ns")

    for key, val in span.attributes.items():
        if key in FORBIDDEN_CONTENT_KEYS:
            errors.append(f"OBS-INV-01 violation: forbidden content key {key!r}")
            continue
        expected = CANONICAL_ATTRIBUTE_SCHEMA.get(key)
        if expected is None:
            errors.append(f"unregistered attribute key: {key!r}")
            continue
        if not _is_valid_attr_value(expected, val):
            errors.append(f"attribute {key!r} has wrong type {type(val).__name__}, expected {expected}")

    custody = span.attributes.get("aristoteles.custody.class")
    if not isinstance(custody, str) or custody not in VALID_CUSTODY_CLASSES:
        errors.append(f"missing or invalid aristoteles.custody.class: {custody!r}")

    if "mcp.method" in span.attributes:
        method = span.attributes["mcp.method"]
        tool_name = span.attributes.get("mcp.tool.name")
        if isinstance(method, str) and isinstance(tool_name, str):
            expected_name = f"{method} {tool_name}"
            if span.name != expected_name:
                errors.append(f"span name {span.name!r} does not match '<mcp.method> <tool_name>' ({expected_name!r})")
        outcome = span.attributes.get("mcp.tool.outcome")
        if not isinstance(outcome, str) or outcome not in VALID_OUTCOMES:
            errors.append(f"missing or invalid mcp.tool.outcome: {outcome!r}")
        args_digest = span.attributes.get("mcp.tool.args_sha256")
        if not isinstance(args_digest, str) or not _SHA256_RE.fullmatch(args_digest):
            errors.append(f"missing or invalid mcp.tool.args_sha256: {args_digest!r}")
        digest = span.attributes.get("aristoteles.artifact.sha256")
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            errors.append(f"missing or invalid aristoteles.artifact.sha256: {digest!r}")
        spill_bytes = span.attributes.get("aristoteles.techne.spill_bytes")
        if not isinstance(spill_bytes, int) or isinstance(spill_bytes, bool) or spill_bytes < 0:
            errors.append(f"missing or invalid aristoteles.techne.spill_bytes: {spill_bytes!r}")

    span_role = span.attributes.get("aristoteles.praxis.span_role")
    if span_role is not None and (not isinstance(span_role, str) or span_role not in VALID_SPAN_ROLES):
        errors.append(f"invalid aristoteles.praxis.span_role: {span_role!r}")

    finish_reasons = span.attributes.get("gen_ai.response.finish_reasons")
    if finish_reasons is not None and (
        not isinstance(finish_reasons, tuple) or any(item not in VALID_FINISH_REASONS for item in finish_reasons)
    ):
        errors.append(f"invalid gen_ai.response.finish_reasons: {finish_reasons!r}")

    redactions = span.attributes.get("aristoteles.techne.scrubber_redactions")
    if isinstance(redactions, int) and redactions > 0 and span.status != "ERROR":
        errors.append("scrubber_redactions > 0 requires span.status == 'ERROR'")
    if span.attributes.get("aristoteles.phylax.canary_triggered") is True and span.status != "ERROR":
        errors.append("canary_triggered == True requires span.status == 'ERROR'")
    return errors


def validate_trace_conformance(spans: Sequence[SpanRecord], *, require_complete_tree: bool = False) -> list[str]:
    """Validate a collection of spans for Weaver schema conformance and unbroken trace/parent links."""
    errors: list[str] = []
    trace_spans: dict[str, dict[str, str | None]] = {}
    process_traces: dict[str, set[str]] = {}

    for span in spans:
        errors.extend(f"{span.name} ({span.span_id}): {msg}" for msg in validate_span_conformance(span))
        if span.parent_span_id == span.span_id:
            errors.append(f"span {span.span_id!r} cannot be its own parent_span_id")
        trace_spans.setdefault(span.trace_id, {})[span.span_id] = span.parent_span_id
        proc_id = span.attributes.get("aristoteles.praxis.process_id")
        if isinstance(proc_id, str) and proc_id:
            process_traces.setdefault(proc_id, set()).add(span.trace_id)

    for proc_id, trace_ids in process_traces.items():
        if len(trace_ids) > 1:
            errors.append(f"process_id {proc_id!r} fragmented across {len(trace_ids)} trace_ids")

    for trace_id, span_parents in trace_spans.items():
        known = set(span_parents)
        local_roots = [sid for sid, pid in span_parents.items() if pid is None]
        external_roots = [(sid, pid) for sid, pid in span_parents.items() if pid is not None and pid not in known]
        if require_complete_tree:
            unlinked = [sid for sid, pid in span_parents.items() if pid is None or pid not in known]
            if len(unlinked) > 1:
                for sid in unlinked[1:]:
                    errors.append(f"trace {trace_id} has disconnected span {sid!r} (parent={span_parents[sid]!r})")
        else:
            if len(local_roots) > 1:
                for sid in local_roots[1:]:
                    errors.append(f"trace {trace_id} has multiple root spans ({sid!r})")
            if local_roots and external_roots:
                for sid, pid in external_roots:
                    errors.append(f"trace {trace_id} has disconnected span {sid!r} (parent={pid!r})")
            elif len({pid for _, pid in external_roots}) > 1:
                for sid, pid in external_roots[1:]:
                    errors.append(f"trace {trace_id} has disconnected span {sid!r} (parent={pid!r})")
        for sid in known:
            seen: set[str] = {sid}
            cursor = span_parents[sid]
            while cursor is not None and cursor in span_parents:
                if cursor in seen:
                    errors.append(f"cycle detected in parent_span_id chain for trace {trace_id}")
                    break
                seen.add(cursor)
                cursor = span_parents[cursor]
    return errors


def is_remote_export_allowed(span: SpanRecord) -> bool:
    """Enforce ``OBS-INV-02`` fail-closed: only ``public_reference`` and ``topical_corpus`` may leave host."""
    custody = span.attributes.get("aristoteles.custody.class")
    mapped = map_custody_class(custody if isinstance(custody, str) else None)
    return mapped in REMOTE_EXPORTABLE_CUSTODY_CLASSES


@runtime_checkable
class SpanExporter(Protocol):
    """Minimal exporter interface for zero-daemon local recording and custody-gated OTLP export."""

    def emit(self, span: SpanRecord) -> None: ...


class InMemorySpanRecorder:
    """Thread-safe in-memory span recorder for tests and local flight recording."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._spans: list[SpanRecord] = []

    def emit(self, span: SpanRecord) -> None:
        with self._lock:
            self._spans.append(span)

    @property
    def spans(self) -> list[SpanRecord]:
        with self._lock:
            return list(self._spans)

    def by_trace_id(self, trace_id: str) -> list[SpanRecord]:
        with self._lock:
            return [span for span in self._spans if span.trace_id == trace_id]

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()


class LocalFileSpanExporter:
    """Append-only local NDJSON span writer with ``0600`` permissions (supports all custody classes)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def emit(self, span: SpanRecord) -> None:
        line = json.dumps(span.to_dict(), sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n"
        encoded = line.encode("utf-8")
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            try:
                os.write(fd, encoded)
            finally:
                os.close(fd)
            os.chmod(self.path, 0o600)


OtlpTransport = Callable[[str, bytes, Mapping[str, str]], int]


def _default_otlp_transport(url: str, body: bytes, headers: Mapping[str, str]) -> int:
    req = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    with urllib.request.urlopen(req, timeout=2.0) as resp:
        return int(resp.status)


class OtlpHttpSpanExporter:
    """Custody-gated OTLP/HTTP JSON exporter enforcing ``OBS-INV-02`` fail-closed."""

    def __init__(
        self,
        endpoint: str,
        *,
        service_name: str = "noesis",
        transport: OtlpTransport | None = None,
    ) -> None:
        base = endpoint.strip().rstrip("/")
        self.url = base if base.endswith("/v1/traces") else f"{base}/v1/traces"
        self.service_name = service_name
        self._transport: OtlpTransport = transport or _default_otlp_transport
        self._lock = threading.Lock()
        self.exported_count = 0
        self.dropped_restricted_count = 0
        self.export_error_count = 0

    def emit(self, span: SpanRecord) -> None:
        if not is_remote_export_allowed(span):
            with self._lock:
                self.dropped_restricted_count += 1
            logger.debug(
                "OBS-INV-02 dropped span %s from remote OTLP export (custody=%s)",
                span.span_id,
                span.custody_class or "unset",
            )
            return
        payload = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": self.service_name}},
                            {"key": "service.version", "value": {"stringValue": __version__}},
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "noesis.mcp.tracing", "version": __version__},
                            "spans": [span.to_otlp_span()],
                        }
                    ],
                }
            ]
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        try:
            status = self._transport(self.url, body, headers)
            if 200 <= status < 300:
                with self._lock:
                    self.exported_count += 1
            else:
                with self._lock:
                    self.export_error_count += 1
        except (OSError, urllib.error.URLError, ValueError):
            with self._lock:
                self.export_error_count += 1


class CompositeSpanExporter:
    """Fan-out exporter combining local recording with optional custody-gated remote OTLP export."""

    def __init__(self, exporters: Sequence[SpanExporter] = ()) -> None:
        self._exporters: tuple[SpanExporter, ...] = tuple(exporters)

    def emit(self, span: SpanRecord) -> None:
        for exporter in self._exporters:
            exporter.emit(span)

    @property
    def exporters(self) -> tuple[SpanExporter, ...]:
        return self._exporters


def build_default_exporter(
    local_sink: SpanExporter | None = None,
    *,
    env: Mapping[str, str] | None = None,
    service_name: str = "noesis",
) -> CompositeSpanExporter:
    """Assemble exporter pipeline from environment (``OTEL_EXPORTER_OTLP_ENDPOINT``, ``NOESIS_OTEL_TRACES_FILE``)."""
    source_env = os.environ if env is None else env
    exporters: list[SpanExporter] = []
    if local_sink is not None:
        exporters.append(local_sink)
    traces_file = source_env.get("NOESIS_OTEL_TRACES_FILE", "").strip()
    if traces_file:
        exporters.append(LocalFileSpanExporter(Path(traces_file).expanduser()))
    endpoint = source_env.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if endpoint:
        exporters.append(OtlpHttpSpanExporter(endpoint, service_name=service_name))
    return CompositeSpanExporter(exporters)


_CURRENT_TRACE: contextvars.ContextVar[TraceContext | None] = contextvars.ContextVar(
    "noesis_mcp_trace_context", default=None
)
_CURRENT_PROPAGATION: contextvars.ContextVar[Mapping[str, AttributeValue] | None] = contextvars.ContextVar(
    "noesis_mcp_trace_propagation", default=None
)
_CURRENT_EXPORTER: contextvars.ContextVar[SpanExporter | None] = contextvars.ContextVar(
    "noesis_mcp_trace_exporter", default=None
)


def current_trace_context() -> TraceContext | None:
    """Return the active W3C ``TraceContext`` for the current async task / thread, if any."""
    return _CURRENT_TRACE.get()


def current_propagation_attributes() -> dict[str, AttributeValue]:
    """Return active allowlisted propagation attributes (e.g. ``process_id``, ``custody_class``)."""
    active = _CURRENT_PROPAGATION.get()
    return dict(active) if active else {}


def outgoing_trace_meta(parent: TraceContext | None = None) -> dict[str, str]:
    """Return W3C ``_meta`` dict (``traceparent`` + optional ``tracestate``) for outgoing delegation."""
    ctx = parent or _CURRENT_TRACE.get()
    return ctx.to_meta() if ctx is not None else {}


def outgoing_trace_headers(parent: TraceContext | None = None) -> dict[str, str]:
    """Return W3C HTTP headers (``traceparent`` + optional ``tracestate``) for outgoing delegation."""
    return outgoing_trace_meta(parent)


@contextlib.contextmanager
def activate_trace_context(
    context: TraceContext,
    *,
    propagation: Mapping[str, Any] | None = None,
    exporter: SpanExporter | None = None,
) -> Iterator[TraceContext]:
    """Bind ``TraceContext``, optional propagation attributes, and optional exporter for this scope."""
    trace_token = _CURRENT_TRACE.set(context)
    prop_token = _CURRENT_PROPAGATION.set(sanitize_attributes(propagation)) if propagation is not None else None
    exp_token = _CURRENT_EXPORTER.set(exporter) if exporter is not None else None
    try:
        yield context
    finally:
        if exp_token is not None:
            _CURRENT_EXPORTER.reset(exp_token)
        if prop_token is not None:
            _CURRENT_PROPAGATION.reset(prop_token)
        _CURRENT_TRACE.reset(trace_token)


class OutgoingCallSpan:
    """Handle for recording zero-content outcomes on an outgoing delegated call (e.g. Chora / Logos)."""

    def __init__(self, context: TraceContext | None, *, args_sha256: str | None = None) -> None:
        self.context = context
        self.meta: dict[str, str] = context.to_meta() if context is not None else {}
        self.headers: dict[str, str] = dict(self.meta)
        self._outcome: Outcome = "ok"
        self._args_sha256: str = (
            args_sha256 if args_sha256 and _SHA256_RE.fullmatch(args_sha256) else sha256_canonical({})
        )
        self._artifact_sha256: str = sha256_canonical({})
        self._spill_bytes: int = 0
        self._http_status: int | None = None
        self._error_type: str | None = None
        self._response_custody: str | None = None

    def record_response(self, payload: Mapping[str, Any] | None, *, http_status: int = 200) -> None:
        self._http_status = http_status
        self._outcome = classify_outcome(payload=payload, http_status=http_status)
        self._artifact_sha256 = sha256_canonical(payload if payload is not None else {})
        self._response_custody = _extract_custody_from_payload(payload)

    def record_http_status(self, status_code: int) -> None:
        self._http_status = status_code
        if status_code != 200:
            self._outcome = "protocol_error"
            self._error_type = f"HTTP_{status_code}"

    def record_exception(self, exc: BaseException) -> None:
        self._outcome = classify_exception(exc)
        self._http_status = _exception_http_status(exc)
        self._error_type = _error_type_tag(exc)


@contextlib.contextmanager
def trace_outgoing_call(
    tool_name: str,
    *,
    method: str = "tools/call",
    custody_class: str | None = None,
    exporter: SpanExporter | None = None,
    args_payload: Any | None = None,
) -> Iterator[OutgoingCallSpan]:
    """Open a child ``CLIENT`` span for outgoing delegation (Chora / Logos) when a trace is active."""
    parent = _CURRENT_TRACE.get()
    if parent is None:
        yield OutgoingCallSpan(None)
        return

    child_ctx = parent.child()
    active_exporter = exporter or _CURRENT_EXPORTER.get()
    active_prop = current_propagation_attributes()
    call = OutgoingCallSpan(
        child_ctx,
        args_sha256=sha256_canonical(args_payload if args_payload is not None else {}),
    )
    start_ns = time.time_ns()
    trace_token = _CURRENT_TRACE.set(child_ctx)
    try:
        yield call
    except BaseException as exc:
        call.record_exception(exc)
        raise
    finally:
        _CURRENT_TRACE.reset(trace_token)
        end_ns = time.time_ns()
        if active_exporter is not None:
            inherited_custody = active_prop.get("aristoteles.custody.class")
            effective_custody = resolve_custody_class(
                call._response_custody,
                custody_class,
                inherited_custody if isinstance(inherited_custody, str) else None,
            )
            qualified_tool = normalize_tool_name(tool_name, server_name="")
            attrs: dict[str, Any] = dict(active_prop)
            attrs.update(
                {
                    "mcp.method": method,
                    "mcp.tool.name": qualified_tool,
                    "mcp.tool.outcome": call._outcome,
                    "mcp.tool.args_sha256": call._args_sha256,
                    "aristoteles.artifact.sha256": call._artifact_sha256,
                    "aristoteles.techne.spill_bytes": call._spill_bytes,
                    "aristoteles.custody.class": effective_custody,
                }
            )
            status: SpanStatus = "ERROR" if call._outcome in ("tool_error", "protocol_error") else "OK"
            status_message = call._error_type if status == "ERROR" else None
            active_exporter.emit(
                SpanRecord(
                    name=format_span_name(method, qualified_tool, server_name=""),
                    trace_id=child_ctx.trace_id,
                    span_id=child_ctx.span_id,
                    parent_span_id=child_ctx.parent_span_id,
                    trace_flags=child_ctx.trace_flags,
                    tracestate=child_ctx.tracestate,
                    kind="CLIENT",
                    start_time_ns=start_ns,
                    end_time_ns=end_ns,
                    status=status,
                    status_message=status_message,
                    attributes=attrs,
                )
            )


CustodyResolver = Callable[[str, Mapping[str, Any] | None], str | None]


class McpTracingMiddleware(Middleware):
    """FastMCP middleware extracting ``_meta.traceparent`` and emitting zero-content ADR-0014 spans."""

    def __init__(
        self,
        exporter: SpanExporter | None = None,
        *,
        server_name: str = "noesis",
        custody_resolver: CustodyResolver | None = None,
    ) -> None:
        self.exporter: SpanExporter = exporter if exporter is not None else build_default_exporter()
        self.server_name = server_name
        self.custody_resolver = custody_resolver

    def _extract_incoming_meta(self, context: MiddlewareContext[Any]) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        fastmcp_ctx = context.fastmcp_context
        if fastmcp_ctx is not None:
            req_ctx = getattr(fastmcp_ctx, "request_context", None)
            if req_ctx is not None:
                merged.update(_meta_to_dict(getattr(req_ctx, "meta", None)))
        msg_meta = _meta_to_dict(getattr(context.message, "meta", None))
        merged.update(msg_meta)
        return merged

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        method = context.method or "tools/call"
        raw_tool_name = context.message.name
        qualified_tool = normalize_tool_name(raw_tool_name, server_name=self.server_name)
        span_name = format_span_name(method, qualified_tool, server_name="")

        params_meta = self._extract_incoming_meta(context)
        http_headers = get_http_headers(include_all=True)
        parent = extract_trace_context(params_meta, http_headers)
        span_ctx = parent.child() if parent is not None else TraceContext.new_root()

        prop_attrs = extract_propagation_attributes(params_meta)
        meta_custody = prop_attrs.get("aristoteles.custody.class")
        resolved_custody = (
            self.custody_resolver(raw_tool_name, context.message.arguments)
            if self.custody_resolver is not None
            else None
        )
        initial_custody = resolve_custody_class(
            resolved_custody,
            meta_custody if isinstance(meta_custody, str) else None,
        )
        prop_with_custody: dict[str, AttributeValue] = dict(prop_attrs)
        prop_with_custody["aristoteles.custody.class"] = initial_custody

        args_sha256 = sha256_canonical(context.message.arguments or {})
        start_ns = time.time_ns()
        with activate_trace_context(span_ctx, propagation=prop_with_custody, exporter=self.exporter):
            try:
                result = await call_next(context)
            except BaseException as exc:
                end_ns = time.time_ns()
                outcome = classify_exception(exc)
                attrs: dict[str, Any] = dict(prop_with_custody)
                attrs.update(
                    {
                        "mcp.method": method,
                        "mcp.tool.name": qualified_tool,
                        "mcp.tool.outcome": outcome,
                        "mcp.tool.args_sha256": args_sha256,
                        "aristoteles.artifact.sha256": args_sha256,
                        "aristoteles.techne.spill_bytes": 0,
                        "aristoteles.custody.class": initial_custody,
                    }
                )
                self.exporter.emit(
                    SpanRecord(
                        name=span_name,
                        trace_id=span_ctx.trace_id,
                        span_id=span_ctx.span_id,
                        parent_span_id=span_ctx.parent_span_id,
                        trace_flags=span_ctx.trace_flags,
                        tracestate=span_ctx.tracestate,
                        kind="SERVER",
                        start_time_ns=start_ns,
                        end_time_ns=end_ns,
                        status="ERROR",
                        status_message=_error_type_tag(exc),
                        attributes=attrs,
                    )
                )
                raise

        end_ns = time.time_ns()
        payload = _extract_payload_from_tool_result(result)
        outcome = classify_outcome(payload=payload, is_error=bool(result.is_error))
        artifact_sha256, spill_bytes = _extract_artifact_metrics(payload)
        effective_custody = resolve_custody_class(
            _extract_custody_from_payload(payload),
            initial_custody,
        )
        attrs_ok: dict[str, Any] = dict(prop_with_custody)
        attrs_ok.update(
            {
                "mcp.method": method,
                "mcp.tool.name": qualified_tool,
                "mcp.tool.outcome": outcome,
                "mcp.tool.args_sha256": args_sha256,
                "aristoteles.artifact.sha256": artifact_sha256,
                "aristoteles.techne.spill_bytes": spill_bytes,
                "aristoteles.custody.class": effective_custody,
            }
        )
        status: SpanStatus = "ERROR" if outcome in ("tool_error", "protocol_error") else "OK"
        self.exporter.emit(
            SpanRecord(
                name=span_name,
                trace_id=span_ctx.trace_id,
                span_id=span_ctx.span_id,
                parent_span_id=span_ctx.parent_span_id,
                trace_flags=span_ctx.trace_flags,
                tracestate=span_ctx.tracestate,
                kind="SERVER",
                start_time_ns=start_ns,
                end_time_ns=end_ns,
                status=status,
                attributes=attrs_ok,
            )
        )
        return result


def _extract_artifact_metrics(payload: Mapping[str, Any] | None) -> tuple[str, int]:
    if isinstance(payload, Mapping) and payload.get("schema") == "noesis.artifact-v1":
        raw_sha = payload.get("sha256")
        raw_bytes = payload.get("byte_size")
        if isinstance(raw_sha, str) and _SHA256_RE.fullmatch(raw_sha):
            spill_bytes = int(raw_bytes) if isinstance(raw_bytes, int) and not isinstance(raw_bytes, bool) else 0
            return raw_sha, max(0, spill_bytes)
    return sha256_canonical(payload if payload is not None else {}), 0


class HttpProtocolErrorTracingMiddleware:
    """ASGI wrapper recording ``protocol_error`` spans for HTTP 401/403/4xx/5xx rejections before MCP dispatch."""

    def __init__(
        self,
        app: ASGIApp,
        exporter: SpanExporter,
        *,
        server_name: str = "noesis",
    ) -> None:
        self.app = app
        self.exporter = exporter
        self.server_name = server_name

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        if not (path.startswith("/mcp") or path.startswith("/api/")):
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", ())}
        status_code: int | None = None
        start_ns = time.time_ns()

        async def _send(message: Message) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 200))
            await send(message)

        await self.app(scope, receive, _send)

        if status_code is not None and status_code >= 400:
            end_ns = time.time_ns()
            parent = extract_trace_context(None, headers)
            span_ctx = parent.child() if parent is not None else TraceContext.new_root()
            tool_name = f"{self.server_name}/http_transport"
            req_digest = sha256_canonical({"path": path, "status": status_code})
            self.exporter.emit(
                SpanRecord(
                    name=format_span_name("http/request", tool_name, server_name=""),
                    trace_id=span_ctx.trace_id,
                    span_id=span_ctx.span_id,
                    parent_span_id=span_ctx.parent_span_id,
                    trace_flags=span_ctx.trace_flags,
                    tracestate=span_ctx.tracestate,
                    kind="SERVER",
                    start_time_ns=start_ns,
                    end_time_ns=end_ns,
                    status="ERROR",
                    status_message=f"HTTP_{status_code}",
                    attributes={
                        "mcp.method": "http/request",
                        "mcp.tool.name": tool_name,
                        "mcp.tool.outcome": "protocol_error",
                        "mcp.tool.args_sha256": req_digest,
                        "aristoteles.artifact.sha256": req_digest,
                        "aristoteles.techne.spill_bytes": 0,
                        "aristoteles.custody.class": "public_reference",
                    },
                )
            )

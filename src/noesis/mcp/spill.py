"""Results over 2 KiB go to a file, and the caller gets a handle (HARNESS-03).

The handle has the most important fields, the shape of the rest and the address ``artifact://<sha256>``. That is an MCP
resource; ``artifact://<sha256>/<first>/<last>`` reads some of its lines. The files are named after their content.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from ..errors import NoesisError
from ..kb.text import sha256

LIMIT = 2048
MAX_LINES = 400
#: Shown in the handle, so that a caller seldom has to read the file.
TOP = (
    "verdict",
    "classification",
    "degraded_numeracy",
    "reason",
    "effective_origins",
    "min_independent_origins",
    "answer_id",
    "claim",
    "bundle_sha256",
    "total",
    "truncated",
    "count",
    "counts",
    "cursor",
    "change",
    "area",
    "dataset",
    "status",
    "kb_id",
    "custody_class",
    "viewport_sha256",
    "viewport_uri",
    "entity_count",
    "assertion_count",
    "path_count",
    "cutset_size",
    "page_count",
    "engagement_id",
    "document_count",
    "span_count",
    "normative_clause_count",
    "match_count",
    "mismatch_count",
    "clause_count",
    "matched_advisory_count",
    "reachable_count",
    "unreachable_count",
    "airgap_registry_sha256",
    "reason_code",
    "blocked",
    "allowed",
    "entry_count",
    "engagement_count",
    "custody_mode",
    "custody_tier",
    "tlp_level",
    "pdk_name",
    "errata_count",
    "strapping_count",
    "footprint_count",
    "takeaway_count",
    "decision_count",
    "card_count",
    "edge_count",
    "enclave_id",
    "receipt_sha256",
    "shredded_file_count",
    "deleted_row_count",
    "verified",
    "csr_sha256",
    "node_count",
    "model_sha256",
    "input_provenance_merkle_root",
    "chora_status",
    "missing_parameters",
    "trajectories_executed",
    "backend",
    "witness_sha256",
    "compliant",
    "conflict_count",
    "derived_fact_count",
    "uncovered_count",
    "covered_count",
    "violation_count",
    "claim_assertion_id",
    "fragility_classification",
    "facts_sha256",
    "receipt_id",
    "target_license",
    "linking_mode",
    "postmortem_id",
    "crash_signature",
    "crash_signature_sha256",
    "target_sha256",
    "schedule_sha256",
    "transcript_sha256",
    "laplace_binary_sha256",
    "ansi_bytes_stripped",
    "query_signature",
    "query_signature_sha256",
    "correlation_count",
    "ecosystem",
    "package",
    "version",
    "pinned",
    "package_count",
    "symbol_count",
    "approved",
    "error_code",
    "target_tlp",
    "span_resolution_rate",
    "unresolved_contradiction_count",
    "verified_span_count",
    "claim_count",
    "claims_merkle_root",
)


def _shape(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(k)[:48]: type(v).__name__ if not isinstance(v, list) else f"list[{len(v)}]"
            for k, v in list(value.items())[:20]
        }
    return type(value).__name__


def spill(directory: Path, value: dict[str, Any]) -> dict[str, Any]:
    if len(json.dumps(value, ensure_ascii=False).encode()) <= LIMIT:
        return value
    text = json.dumps(value, ensure_ascii=False, indent=1)
    digest = sha256(text)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{digest}.json"
    if not target.exists():
        handle, name = tempfile.mkstemp(dir=directory, prefix=".new-")
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(name, target)
    top = value | value["answer"] if isinstance(value.get("answer"), dict) else value
    summary = {name: top[name] if not isinstance(top[name], str) else top[name][:200] for name in TOP if name in top}
    made = {
        "schema": "noesis.artifact-v1",
        "uri": f"artifact://{digest}",
        "sha256": digest,
        "byte_size": len(text.encode()),
        "lines": text.count("\n") + 1,
        "summary": summary,
        "schema_summary": _shape(value),
    }
    room = LIMIT - len(json.dumps(made, ensure_ascii=False).encode()) - 40
    preview = json.dumps(value, ensure_ascii=False)[: max(0, room // 2)]
    while preview and len(json.dumps(preview, ensure_ascii=False).encode()) > room:
        preview = preview[: len(preview) * 3 // 4]
    return made | {"head_preview": preview}


def fetch(directory: Path, digest: str, first: int | None = None, last: int | None = None) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise NoesisError("unknown_artifact", "an artifact is named by its SHA-256")
    try:
        text = (directory / f"{digest}.json").read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise NoesisError("unknown_artifact", f"there is no artifact {digest}") from error
    if sha256(text) != digest:
        raise NoesisError("artifact_damaged", f"the file of {digest} was changed")
    if first is None or last is None:
        return text
    if not 1 <= first <= last or last - first >= MAX_LINES:
        raise NoesisError("invalid_query", f"lines are counted from 1, at most {MAX_LINES} at a time")
    return "\n".join(text.split("\n")[first - 1 : last])

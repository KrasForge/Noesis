"""Pure-packaged Creation stage facade (Mode 6 / REQ-023).

Adapts ``src/kb/intake_creation.py`` and ``src/kb/authored_reports.py`` into a
stdlib-only SQLite facade that enforces typed ``composition.blocks``
(``cited_fact``, ``quote``, ``derived_figure``, ``author_thesis``,
``open_question``) and always emits ``publication_authorized=False``.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from noesis.stages._common_b import (
    Clock,
    StageError,
    canonical_json,
    ensure_wal_connection,
    now_ms,
    require_publication_forbidden,
    require_text,
    sha256_json,
)

CREATION_CONTRACT = "noesis-intake-creation-v1"
BUILD_CONTRACT = "noesis-intake-creation-build-v1"
AUTHORED_REPORT_CONTRACT = "noesis-authored-report-v1"
SUPPORTED_TYPES: frozenset[str] = frozenset({"post", "documentation", "teaching_material"})
BUILD_TYPES: frozenset[str] = frozenset({"slide_deck", "static_site", "code_package", "dataset_release"})
COMPOSITION_BLOCK_KINDS: frozenset[str] = frozenset(
    {"cited_fact", "quote", "derived_figure", "author_thesis", "open_question"}
)
EVIDENCE_BLOCK_KINDS: frozenset[str] = frozenset({"cited_fact", "quote", "derived_figure"})

_DDL = """
CREATE TABLE IF NOT EXISTS stage_creation_projects (
    project_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    request_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    revision INTEGER NOT NULL,
    state_json TEXT NOT NULL,
    UNIQUE(namespace, owner, request_key)
);
CREATE TABLE IF NOT EXISTS stage_creation_builds (
    build_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    command_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    UNIQUE(project_id, command_key),
    FOREIGN KEY(project_id) REFERENCES stage_creation_projects(project_id) ON DELETE CASCADE
);
"""


def _bibliography_ids(bibliography: Sequence[Mapping[str, Any]] | None) -> set[str]:
    if bibliography is None:
        return set()
    if not isinstance(bibliography, Sequence) or isinstance(bibliography, (str, bytes)):
        raise StageError("invalid_report", "bibliography must be a list of entries")
    ids: set[str] = set()
    for entry in bibliography:
        if not isinstance(entry, Mapping):
            raise StageError("invalid_report", "bibliography entry must be an object")
        entry_id = require_text(entry.get("id"), "bibliography.id", limit=512)
        if entry_id in ids:
            raise StageError("invalid_report", f"duplicate bibliography id: {entry_id}")
        ids.add(entry_id)
    return ids


def validate_composition_blocks(
    blocks: Sequence[Mapping[str, Any]],
    *,
    bibliography: Sequence[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Validate typed ``composition.blocks`` enforcing evidence provenance."""
    if not isinstance(blocks, Sequence) or isinstance(blocks, (str, bytes)) or not blocks:
        raise StageError("invalid_composition", "composition.blocks must be a nonempty list")
    bib_ids = _bibliography_ids(bibliography)
    normalized: list[dict[str, Any]] = []
    for idx, raw in enumerate(blocks):
        if not isinstance(raw, Mapping):
            raise StageError("invalid_composition", f"composition block {idx} must be an object")
        kind = raw.get("kind")
        if not isinstance(kind, str) or kind not in COMPOSITION_BLOCK_KINDS:
            raise StageError(
                "invalid_block_kind",
                f"block {idx} kind must be one of: {', '.join(sorted(COMPOSITION_BLOCK_KINDS))}",
            )
        raw_text = raw.get("text") if raw.get("text") is not None else raw.get("content")
        text = require_text(raw_text, f"composition.blocks[{idx}].text")

        citations_raw = raw.get("citations")
        citations: list[str] = []
        if citations_raw is not None:
            if not isinstance(citations_raw, Sequence) or isinstance(citations_raw, (str, bytes)):
                raise StageError("invalid_composition", f"block {idx} citations must be a list of strings")
            citations = [
                require_text(item, f"composition.blocks[{idx}].citations", limit=512) for item in citations_raw
            ]
        citation = (
            require_text(raw["citation"], f"composition.blocks[{idx}].citation", limit=512)
            if raw.get("citation") is not None
            else None
        )
        source = (
            require_text(raw["source"], f"composition.blocks[{idx}].source", limit=1000)
            if raw.get("source") is not None
            else None
        )
        run_id = (
            require_text(raw["run_id"], f"composition.blocks[{idx}].run_id", limit=512)
            if raw.get("run_id") is not None
            else None
        )

        if kind in EVIDENCE_BLOCK_KINDS:
            if not (citations or citation or source or run_id):
                raise StageError(
                    "uncited_evidence_block",
                    f"evidence block {idx} ({kind}) requires citation, citations, source, or run_id",
                )
            if bib_ids:
                all_cites = list(citations)
                if citation is not None:
                    all_cites.append(citation)
                for cid in all_cites:
                    if cid not in bib_ids:
                        raise StageError(
                            "unknown_citation",
                            f"block {idx} cites unavailable bibliography entry: {cid}",
                        )

        block: dict[str, Any] = {
            "id": require_text(raw["id"], f"composition.blocks[{idx}].id", limit=512)
            if raw.get("id") is not None
            else f"blk:{idx + 1}",
            "kind": kind,
            "text": text,
        }
        if citations:
            block["citations"] = citations
        if citation is not None:
            block["citation"] = citation
        if source is not None:
            block["source"] = source
        if run_id is not None:
            block["run_id"] = run_id
        if kind == "derived_figure" and raw.get("formula") is not None:
            block["formula"] = require_text(raw["formula"], f"composition.blocks[{idx}].formula", limit=2000)
        normalized.append(block)
    return normalized


def validate_authored_report(content: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an authored report adapted from ``src/kb/authored_reports.py``."""
    required = {"title", "sections", "snapshot", "bibliography", "limitations"}
    if not isinstance(content, Mapping) or set(content) != required:
        raise StageError(
            "invalid_report",
            "report requires title, sections, snapshot, bibliography, and limitations",
        )
    title = require_text(content["title"], "title", limit=1000)
    snapshot = content["snapshot"]
    if not isinstance(snapshot, Mapping) or not snapshot:
        raise StageError("invalid_report", "snapshot must be a nonempty mapping")
    bib_ids = _bibliography_ids(content["bibliography"])
    limitations = content["limitations"]
    if not isinstance(limitations, Sequence) or isinstance(limitations, (str, bytes)):
        raise StageError("invalid_report", "limitations must be a list")
    clean_limitations = [require_text(item, "limitation", limit=2000) for item in limitations]

    sections = content["sections"]
    if not isinstance(sections, Sequence) or isinstance(sections, (str, bytes)) or not sections:
        raise StageError("invalid_report", "sections must be a nonempty list")

    identities: set[str] = set()
    deps_map: dict[str, list[str]] = {}
    assertion_count = 0
    for section in sections:
        if not isinstance(section, Mapping):
            raise StageError("invalid_report", "section must be an object")
        sec_id = require_text(section.get("id"), "section.id", limit=1000)
        if sec_id in identities:
            raise StageError("invalid_report", "section and assertion ids must be unique")
        identities.add(sec_id)
        assertions = section.get("assertions")
        if not isinstance(assertions, Sequence) or isinstance(assertions, (str, bytes)):
            raise StageError("invalid_report", "assertions must be a list")
        assertion_count += len(assertions)
        if assertion_count > 10_000:
            raise StageError("invalid_report", "report exceeds 10000 assertions")
        for assertion in assertions:
            if not isinstance(assertion, Mapping) or set(assertion) != {
                "id",
                "text",
                "kind",
                "dependencies",
                "citations",
            }:
                raise StageError(
                    "invalid_report",
                    "assertion requires id, text, kind, dependencies, and citations",
                )
            aid = require_text(assertion["id"], "assertion.id", limit=1000)
            require_text(assertion["text"], "assertion.text")
            if aid in identities:
                raise StageError("invalid_report", "section and assertion ids must be unique")
            identities.add(aid)
            kind = assertion["kind"]
            if kind not in {"sourced", "commentary"}:
                raise StageError("invalid_report", "assertions must explicitly be sourced or commentary")
            cites = assertion["citations"]
            if not isinstance(cites, Sequence) or isinstance(cites, (str, bytes)) or len(cites) > 1000:
                raise StageError("invalid_report", "assertion citations must be a bounded list")
            for cite in cites:
                if not isinstance(cite, str) or cite not in bib_ids:
                    raise StageError("invalid_report", "assertion cites an unavailable bibliography entry")
            if kind == "sourced" and not cites:
                raise StageError("invalid_report", "sourced assertion requires at least one citation")
            deps = assertion["dependencies"]
            if not isinstance(deps, Sequence) or isinstance(deps, (str, bytes)):
                raise StageError("invalid_report", "assertion dependencies must be a list")
            deps_map[aid] = [require_text(dep, "assertion.dependency", limit=1000) for dep in deps]

    # Reject dangling dependencies and cycles.
    for aid, deps in deps_map.items():
        for dep in deps:
            if dep not in deps_map:
                raise StageError("invalid_report", f"assertion {aid!r} depends on unknown assertion {dep!r}")
    visiting: set[str] = set()
    visited: set[str] = set()

    def _visit(node: str) -> None:
        if node in visited:
            return
        if node in visiting:
            raise StageError("invalid_report", "assertion dependencies contain a cycle")
        visiting.add(node)
        for dep in deps_map[node]:
            _visit(dep)
        visiting.remove(node)
        visited.add(node)

    for aid in deps_map:
        _visit(aid)

    return {
        "contract": AUTHORED_REPORT_CONTRACT,
        "title": title,
        "snapshot": dict(snapshot),
        "bibliography": [dict(entry) for entry in content["bibliography"]],
        "sections": [dict(sec) for sec in sections],
        "limitations": clean_limitations,
        "publication_authorized": False,
    }


def authored_report_to_composition(report: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a validated authored report into typed ``composition.blocks``."""
    validated = validate_authored_report(report)
    blocks: list[dict[str, Any]] = []
    for section in validated["sections"]:
        for assertion in section["assertions"]:
            kind = "cited_fact" if assertion["kind"] == "sourced" else "author_thesis"
            block: dict[str, Any] = {
                "id": assertion["id"],
                "kind": kind,
                "text": assertion["text"],
            }
            if assertion["citations"]:
                block["citations"] = list(assertion["citations"])
            blocks.append(block)
    checked = validate_composition_blocks(blocks, bibliography=validated["bibliography"])
    return {
        "blocks": checked,
        "thesis_separated": True,
        "publication_authorized": False,
    }


def render_composition_markdown(title: str, blocks: Sequence[Mapping[str, Any]]) -> str:
    lines = [f"# {title}", ""]
    for block in blocks:
        kind = str(block["kind"])
        text = str(block["text"])
        cites = list(block.get("citations", []))
        if block.get("citation"):
            cites.append(str(block["citation"]))
        cite_suffix = f" [{', '.join(cites)}]" if cites else ""
        lines.append(f"- **[{kind}]** {text}{cite_suffix}")
    return "\n".join(lines) + "\n"


def build_creation_exit_artifact(state: Mapping[str, Any]) -> dict[str, Any]:
    """Project creation project state into a Mode 6 exit artifact."""
    composition = state.get("composition", {})
    blocks = list(composition.get("blocks", [])) if isinstance(composition, Mapping) else []
    return {
        "contract": CREATION_CONTRACT,
        "project_id": state["project_id"],
        "artifact_type": state["artifact_type"],
        "composition": {
            "blocks": blocks,
        },
        "thesis_separated": True,
        "publication_authorized": False,
        "sha256": state["sha256"],
    }


class CreationStage:
    """Durable SQLite facade for Mode 6 (Creation)."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        initialize: bool = True,
        now: Clock | None = None,
        build_adapters: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] | None = None,
    ) -> None:
        self.conn = conn
        self.now: Clock = now or now_ms
        self.build_adapters: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = dict(build_adapters or {})
        unknown = set(self.build_adapters) - BUILD_TYPES
        if unknown:
            raise StageError("invalid_adapter", f"unsupported build adapter types: {', '.join(sorted(unknown))}")
        ensure_wal_connection(conn)
        if initialize:
            self.conn.executescript(_DDL)

    def _load_project(self, namespace: str, project_id: str) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT state_json FROM stage_creation_projects WHERE namespace = ? AND project_id = ?",
            (namespace, project_id),
        ).fetchone()
        if row is None:
            raise StageError("not_found", f"creation project not found: {project_id}")
        loaded: dict[str, Any] = json.loads(row[0])
        return loaded

    def create_project(
        self,
        namespace: str,
        request_key: str,
        *,
        title: str,
        artifact_type: str,
        composition: Mapping[str, Any],
        bibliography: Sequence[Mapping[str, Any]] | None = None,
        publication_authorized: bool | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        """Create a typed composition project; always emits ``publication_authorized=False``."""
        require_publication_forbidden(publication_authorized)
        ns = require_text(namespace, "namespace", limit=256)
        req_key = require_text(request_key, "request_key", limit=256)
        owner = require_text(principal_id, "principal_id", limit=256)
        clean_title = require_text(title, "title", limit=1000)
        if artifact_type not in SUPPORTED_TYPES | BUILD_TYPES:
            raise StageError(
                "invalid_artifact_type",
                f"artifact_type must be one of: {', '.join(sorted(SUPPORTED_TYPES | BUILD_TYPES))}",
            )
        if not isinstance(composition, Mapping) or "blocks" not in composition:
            raise StageError("invalid_composition", "composition must include typed blocks")
        blocks = validate_composition_blocks(composition["blocks"], bibliography=bibliography)
        clean_bib = [dict(entry) for entry in bibliography] if bibliography is not None else []
        req_hash = sha256_json(
            {
                "title": clean_title,
                "artifact_type": artifact_type,
                "blocks": blocks,
                "bibliography": clean_bib,
            }
        )
        prior = self.conn.execute(
            """
            SELECT request_hash, state_json FROM stage_creation_projects
            WHERE namespace = ? AND owner = ? AND request_key = ?
            """,
            (ns, owner, req_key),
        ).fetchone()
        if prior is not None:
            if prior[0] != req_hash:
                raise StageError("idempotency_conflict", "request_key was already used with a different payload")
            cached: dict[str, Any] = json.loads(prior[1])
            cached["publication_authorized"] = False
            cached["idempotent"] = True
            return cached

        project_id = "creation:" + sha256_json([ns, owner, req_key])[:32]
        markdown = render_composition_markdown(clean_title, blocks)
        digest = sha256_json({"title": clean_title, "blocks": blocks, "markdown": markdown})
        state: dict[str, Any] = {
            "contract": CREATION_CONTRACT,
            "project_id": project_id,
            "namespace": ns,
            "owner": owner,
            "revision": 1,
            "title": clean_title,
            "artifact_type": artifact_type,
            "bibliography": clean_bib,
            "composition": {"blocks": blocks},
            "thesis_separated": True,
            "markdown": markdown,
            "sha256": digest,
            "publication_authorized": False,
            "created_at_ms": self.now(),
        }
        state["artifact"] = build_creation_exit_artifact(state)
        self.conn.execute(
            "INSERT INTO stage_creation_projects VALUES (?, ?, ?, ?, ?, ?, ?)",
            (project_id, ns, owner, req_key, req_hash, 1, canonical_json(state)),
        )
        result = dict(state)
        result["idempotent"] = False
        return result

    def update_composition(
        self,
        namespace: str,
        project_id: str,
        *,
        expected_revision: int,
        composition: Mapping[str, Any],
        bibliography: Sequence[Mapping[str, Any]] | None = None,
        publication_authorized: bool | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        """Update typed ``composition.blocks`` with CAS revision enforcement."""
        require_publication_forbidden(publication_authorized)
        ns = require_text(namespace, "namespace", limit=256)
        pid = require_text(project_id, "project_id", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        if type(expected_revision) is not int or expected_revision < 1:
            raise StageError("invalid_revision", "expected_revision must be a positive integer")
        current = self._load_project(ns, pid)
        if current["owner"] != actor:
            raise StageError("forbidden", "only the project owner may update composition")
        if current["revision"] != expected_revision:
            raise StageError(
                "revision_conflict",
                f"expected revision {expected_revision}, found {current['revision']}",
            )
        if not isinstance(composition, Mapping) or "blocks" not in composition:
            raise StageError("invalid_composition", "composition must include typed blocks")
        eff_bib = bibliography if bibliography is not None else current["bibliography"]
        blocks = validate_composition_blocks(composition["blocks"], bibliography=eff_bib)
        next_rev = current["revision"] + 1
        markdown = render_composition_markdown(current["title"], blocks)
        digest = sha256_json({"title": current["title"], "blocks": blocks, "markdown": markdown})
        updated: dict[str, Any] = {
            **current,
            "revision": next_rev,
            "bibliography": [dict(entry) for entry in eff_bib],
            "composition": {"blocks": blocks},
            "thesis_separated": True,
            "markdown": markdown,
            "sha256": digest,
            "publication_authorized": False,
            "updated_at_ms": self.now(),
        }
        updated["artifact"] = build_creation_exit_artifact(updated)
        cur = self.conn.execute(
            """
            UPDATE stage_creation_projects SET revision = ?, state_json = ?
            WHERE namespace = ? AND project_id = ? AND revision = ?
            """,
            (next_rev, canonical_json(updated), ns, pid, expected_revision),
        )
        if cur.rowcount != 1:
            raise StageError("revision_conflict", "concurrent update detected")
        return updated

    def export_project(self, namespace: str, project_id: str, *, principal_id: str) -> dict[str, Any]:
        """Export composition draft; ``publication_authorized`` is always ``False``."""
        ns = require_text(namespace, "namespace", limit=256)
        pid = require_text(project_id, "project_id", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        state = self._load_project(ns, pid)
        if state["owner"] != actor:
            raise StageError("forbidden", "only the project owner may export this project")
        return {
            "contract": CREATION_CONTRACT,
            "project_id": pid,
            "revision": state["revision"],
            "artifact_type": state["artifact_type"],
            "composition": state["composition"],
            "thesis_separated": True,
            "sha256": state["sha256"],
            "authored_report_export": {"markdown": state["markdown"]},
            "publication_authorized": False,
        }

    def record_build(
        self,
        namespace: str,
        project_id: str,
        command_key: str,
        *,
        principal_id: str,
        publication_authorized: bool | None = None,
    ) -> dict[str, Any]:
        """Run an optional build adapter; build is never publication authorization."""
        require_publication_forbidden(publication_authorized)
        ns = require_text(namespace, "namespace", limit=256)
        pid = require_text(project_id, "project_id", limit=256)
        cmd_key = require_text(command_key, "command_key", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        state = self._load_project(ns, pid)
        if state["owner"] != actor:
            raise StageError("forbidden", "only the project owner may build this project")
        req_hash = sha256_json({"project_id": pid, "revision": state["revision"], "sha256": state["sha256"]})
        prior = self.conn.execute(
            "SELECT request_hash, receipt_json FROM stage_creation_builds WHERE project_id = ? AND command_key = ?",
            (pid, cmd_key),
        ).fetchone()
        if prior is not None:
            if prior[0] != req_hash:
                raise StageError(
                    "idempotency_conflict", "command_key was already used with a different project revision"
                )
            cached: dict[str, Any] = json.loads(prior[1])
            cached["publication_authorized"] = False
            cached["idempotent"] = True
            return cached

        artifact_type = state["artifact_type"]
        if artifact_type not in BUILD_TYPES:
            return {
                "contract": BUILD_CONTRACT,
                "status": "unavailable",
                "project_id": pid,
                "artifact_type": artifact_type,
                "publication_authorized": False,
                "idempotent": False,
            }
        adapter = self.build_adapters.get(artifact_type)
        if adapter is None:
            return {
                "contract": BUILD_CONTRACT,
                "status": "unconfigured",
                "project_id": pid,
                "artifact_type": artifact_type,
                "publication_authorized": False,
                "idempotent": False,
            }
        adapter_out = adapter(dict(state))
        build_id = "creation-build:" + sha256_json([pid, cmd_key, req_hash])[:32]
        receipt = {
            "contract": BUILD_CONTRACT,
            "build_id": build_id,
            "status": "built",
            "project_id": pid,
            "artifact_type": artifact_type,
            "output_sha256": sha256_json(adapter_out),
            "publication_authorized": False,
            "recorded_at_ms": self.now(),
        }
        self.conn.execute(
            "INSERT INTO stage_creation_builds VALUES (?, ?, ?, ?, ?)",
            (build_id, pid, cmd_key, req_hash, canonical_json(receipt)),
        )
        return {
            "contract": BUILD_CONTRACT,
            "status": "built",
            "receipt": receipt,
            "publication_authorized": False,
            "idempotent": False,
        }

    def inspect_project(self, namespace: str, project_id: str, *, principal_id: str) -> dict[str, Any]:
        ns = require_text(namespace, "namespace", limit=256)
        pid = require_text(project_id, "project_id", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        state = self._load_project(ns, pid)
        if state["owner"] != actor:
            raise StageError("forbidden", "only the project owner may inspect this project")
        state["publication_authorized"] = False
        return state

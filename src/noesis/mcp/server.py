"""``noesis serve``: 13 tools with parameters instead of one tool for each question about each area."""

from __future__ import annotations

import asyncio
import contextlib
import getpass
import logging
import os
import signal
import ssl
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal

import uvicorn
from fastmcp import FastMCP
from fastmcp.exceptions import ResourceError, ToolError
from fastmcp.server.auth import AuthProvider
from fastmcp.server.dependencies import get_access_token
from mcp.types import ToolAnnotations
from pydantic import Field, ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .. import __version__, embeddings
from ..errors import NoesisError
from ..service import Service, Worker
from ..settings import Settings
from . import auth, tracing
from .intake_stages import register_intake_stage_tools
from .spill import fetch, spill

logger = logging.getLogger("noesis.mcp")
FOLLOW_SECONDS = 30.0

Area = Annotated[str, Field(description="id from list_areas")]
AnyArea = Annotated[str | None, Field(description="id from list_areas")]
ValidAt = Annotated[str | None, Field(description="only what was true by this ISO date or time; default now")]
RecordedAt = Annotated[str | None, Field(description="only what was recorded here by then; default now")]
Filters = Annotated[
    list[dict[str, Any]] | None,
    Field(description='[{"column","op","value"}]; op: eq ne lt le gt ge in contains is_null'),
]
Evidence = Annotated[
    list[dict[str, Any]] | None,
    Field(
        description="passages you judged yourself: [{pub_id,start_char,end_char,quote_sha256,stance: supports|refutes}]"
    ),
]
Quantity = Annotated[
    dict[str, Any] | None,
    Field(
        description='check a number in a table instead: {dataset, where: {key: value}, value: "10.6", comparison: equals|above|below}'
    ),
]
INSTRUCTIONS = (
    "Noesis answers from retained documents and published tables. verify_claim says SUPPORTED, REFUTED or ABSTAIN; ABSTAIN is an "
    "answer, not an error. It recognises only sentences that state the claim plainly. If search_evidence finds a paraphrase, pass "
    "it to verify_claim as evidence. Reprints count as one origin. A result over 2 KiB is a handle: read artifact://<sha256>, or "
    "artifact://<sha256>/<first line>/<last line>."
)


def caller(scope: str | tuple[str, ...]) -> str:
    """The name of who is calling. Raises if they may not."""
    token = get_access_token()
    if token is None:  # stdio, or served without tokens on this machine
        return (
            os.environ.get("NOESIS_MCP_PRINCIPAL", "").strip()
            or f"local:{getpass.getuser() if os.environ.get('USER') else os.getuid()}"
        )
    allowed = (scope,) if isinstance(scope, str) else scope
    if not any(required in token.scopes for required in allowed):
        raise tracing.AuthorizationToolError(
            f"missing_scope: this needs the scope {' or '.join(allowed)}", status_code=403
        )
    return str(token.client_id)


def build(
    service: Service,
    provider: AuthProvider | None = None,
    *,
    background: bool = True,
    span_exporter: tracing.SpanExporter | None = None,
) -> FastMCP:
    @asynccontextmanager
    async def life(_: FastMCP) -> AsyncIterator[None]:
        worker = Worker(service) if background else None
        if worker:
            worker.start()
        try:
            yield
        finally:
            if worker:
                worker.stop()

    server: FastMCP = FastMCP(
        "noesis", version=__version__, instructions=INSTRUCTIONS, auth=provider, lifespan=life, mask_error_details=True
    )

    def _resolve_tool_custody(tool_name: str, arguments: Mapping[str, Any] | None) -> str | None:
        if tool_name in {
            "init_audit_kb",
            "register_airgap_audit_scope",
            "export_engagement_airgap_bloom",
            "check_airgap_exclusion",
            "check_employer_conflict",
            "purge_enclave",
        }:
            return "engagement_airgap"
        if tool_name in {"import_career_dossier", "read_career_dossier", "verify_career_bundle", "rank_vacancies"}:
            return "owner_private"
        if tool_name == "init_d008_datasheet_kb":
            if arguments and arguments.get("custody_mode") == "pdk_nda_airgap":
                return "engagement_airgap"
            return "topical_corpus"
        if tool_name == "distill_session_artifacts":
            tier_map = tracing.MODULO_ENCLAVE_TO_CUSTODY_CLASS
            bundle_arg = arguments.get("session_bundle") if arguments else None
            if not isinstance(bundle_arg, Mapping):
                return "tlp_restricted"
            distill_candidates: list[str | None] = []
            raw_tier = bundle_arg.get("custody_tier")
            if isinstance(raw_tier, str) and raw_tier.strip() in tier_map:
                distill_candidates.append(tier_map[raw_tier.strip()])
            else:
                distill_candidates.append("tlp_restricted")
            raw_tlp = bundle_arg.get("tlp_level") or bundle_arg.get("source_tlp")
            if isinstance(raw_tlp, str) and raw_tlp.strip().upper() in {"TLP:RED", "TLP:AMBER+STRICT"}:
                distill_candidates.append("tlp_restricted")
            return tracing.resolve_custody_class(*distill_candidates)
        if not arguments:
            return None
        candidates: list[str | None] = []
        kb_id = arguments.get("kb_id")
        if isinstance(kb_id, str) and kb_id:
            with contextlib.suppress(NoesisError):
                candidates.append(service.kb_registry.kb_get(kb_id).manifest.custody_class)
        attach_kbs = arguments.get("attach_kbs")
        if isinstance(attach_kbs, list):
            for extra in attach_kbs:
                if isinstance(extra, str) and extra:
                    with contextlib.suppress(NoesisError):
                        candidates.append(service.kb_registry.kb_get(extra).manifest.custody_class)
        manifest = arguments.get("manifest")
        if isinstance(manifest, Mapping):
            manifest_custody = manifest.get("custody_class")
            if isinstance(manifest_custody, str) and manifest_custody:
                candidates.append(manifest_custody)
        direct_custody = arguments.get("custody_class")
        if isinstance(direct_custody, str) and direct_custody:
            candidates.append(direct_custody)
        direct_tier = arguments.get("custody_tier")
        if isinstance(direct_tier, str) and direct_tier:
            tier_to_class = {
                **tracing.MODULO_ENCLAVE_TO_CUSTODY_CLASS,
                "d005_software_security": "topical_corpus",
            }
            if direct_tier in tier_to_class:
                candidates.append(tier_to_class[direct_tier])
        csr_payload = arguments.get("csr_payload")
        if isinstance(csr_payload, Mapping):
            csr_custody = csr_payload.get("custody_class")
            if isinstance(csr_custody, str) and csr_custody:
                candidates.append(csr_custody)
        claim_spec = arguments.get("claim_spec")
        if isinstance(claim_spec, Mapping):
            claim_custody = claim_spec.get("custody_class")
            if isinstance(claim_custody, str) and claim_custody:
                candidates.append(claim_custody)
        return tracing.resolve_custody_class(*candidates) if candidates else None

    server.add_middleware(
        tracing.McpTracingMiddleware(
            exporter=span_exporter,
            server_name="noesis",
            custody_resolver=_resolve_tool_custody,
        )
    )

    def _caller_scopes() -> list[str] | None:
        token = get_access_token()
        return list(token.scopes) if token is not None else None

    def run(scope: str | tuple[str, ...], work: Callable[[str], dict[str, Any]]) -> dict[str, Any]:
        who = caller(scope)
        try:
            return spill(service.settings.artifacts, work(who))
        except PermissionError as error:
            raise tracing.AuthorizationToolError(str(error), status_code=getattr(error, "status_code", 403)) from error
        except NoesisError as error:
            raise ToolError(str(error)) from error

    def run_kb(work: Callable[[list[str] | None], dict[str, Any]]) -> dict[str, Any]:
        token = get_access_token()
        scopes = list(token.scopes) if token is not None else None
        try:
            return spill(service.settings.artifacts, work(scopes))
        except auth.KbAuthorizationError as error:
            raise tracing.AuthorizationToolError(str(error), status_code=error.status_code) from error
        except NoesisError as error:
            raise ToolError(str(error)) from error

    def tool(*, writes: bool = False) -> Callable[[Callable[..., Any]], Any]:
        hints = ToolAnnotations(
            readOnlyHint=not writes, destructiveHint=False, idempotentHint=True, openWorldHint=False
        )
        return server.tool(annotations=hints, output_schema=None)

    @tool()
    def list_areas(
        status: Literal["active", "frozen", "quarantined"] | None = None, tier: Literal["A", "B", "C1"] | None = None
    ) -> dict[str, Any]:
        """Subject areas and their state. frozen: read-only; quarantined: the pack is broken, with the reason."""
        return run(auth.READ, lambda _: service.list_areas(status, tier))

    @tool()
    def describe_area_schema(area: Area, dataset: str | None = None) -> dict[str, Any]:
        """Datasets of an area: columns, units, key, current snapshot, matchers and monitors."""
        return run(auth.READ, lambda _: service.describe_area_schema(area, dataset))

    @tool()
    def query_area_tables(
        area: Area,
        dataset: str,
        columns: list[str] | None = None,
        filters: Filters = None,
        order_by: Annotated[list[str] | None, Field(description='columns; "-x" for descending')] = None,
        limit: Annotated[int, Field(ge=1, le=1000)] = 50,
        valid_at: ValidAt = None,
        recorded_at: RecordedAt = None,
        snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        """Read rows of a published table, with the snapshot to cite."""
        return run(
            auth.READ,
            lambda _: service.query_area_tables(
                area, dataset, columns or (), filters or (), order_by or (), limit, valid_at, recorded_at, snapshot_id
            ),
        )

    @tool()
    def search_evidence(
        query: str,
        area: AnyArea = None,
        limit: Annotated[int, Field(ge=1, le=200)] = 10,
        valid_at: ValidAt = None,
        recorded_at: RecordedAt = None,
    ) -> dict[str, Any]:
        """Find sentences in documents, each with offsets and digest to cite it."""
        return run(auth.READ, lambda _: service.search_evidence(query, area, limit, valid_at, recorded_at))

    @tool()
    def verify_claim(
        claim: Annotated[str, Field(description="one plain sentence")],
        area: AnyArea = None,
        valid_at: ValidAt = None,
        recorded_at: RecordedAt = None,
        evidence: Evidence = None,
        quantity: Quantity = None,
    ) -> dict[str, Any]:
        """Check a claim: SUPPORTED, REFUTED or ABSTAIN, with citations, independent origins and what is missing."""
        return run(
            auth.READ,
            lambda who: service.verify_claim(claim, area, valid_at, recorded_at, evidence or (), quantity, who),
        )

    @tool()
    def get_citation_span(
        pub_id: str,
        start_char: int,
        end_char: int,
        quote_sha256: Annotated[str | None, Field(description="proves the citation if given")] = None,
        context: Annotated[int, Field(ge=0, le=5000)] = 200,
    ) -> dict[str, Any]:
        """Read or prove a passage at exact character offsets."""
        return run(auth.READ, lambda _: service.get_citation_span(pub_id, start_char, end_char, quote_sha256, context))

    @tool()
    def diff_vintage(
        from_recorded_at: str,
        to_recorded_at: str | None = None,
        area: AnyArea = None,
        dataset: str | None = None,
        source_key: Annotated[str | None, Field(description="a document, instead of area and dataset")] = None,
        filters: Filters = None,
        limit: Annotated[int, Field(ge=1, le=200)] = 50,
    ) -> dict[str, Any]:
        """What changed in a table or document between two recorded times."""
        return run(
            auth.READ,
            lambda _: service.diff_vintage(
                from_recorded_at, to_recorded_at, area, dataset, source_key, filters or (), limit
            ),
        )

    @tool()
    def export_evidence_bundle(
        claim: str,
        area: AnyArea = None,
        valid_at: ValidAt = None,
        recorded_at: RecordedAt = None,
        evidence: Evidence = None,
        quantity: Quantity = None,
    ) -> dict[str, Any]:
        """verify_claim as one document that `noesis verify-bundle` checks offline."""
        return run(
            auth.READ,
            lambda who: service.export_evidence_bundle(
                claim, area, valid_at, recorded_at, evidence or (), quantity, who
            ),
        )

    @tool(writes=True)
    def run_entity_match(
        area: Area,
        matcher: str | None = None,
        record_key: Annotated[str | None, Field(description="also return the cluster of this record")] = None,
    ) -> dict[str, Any]:
        """Take over Metron's newest match result of a tier B area; doubtful pairs go to the review queue."""
        return run(auth.REVIEW, lambda _: service.run_entity_match(area, matcher, record_key))

    @tool()
    def list_review_queue(
        area: AnyArea = None,
        kind: Literal["entity_match", "claim_conflict"] | None = None,
        status: Literal["open", "accepted", "rejected", "deferred", "superseded", "all"] = "open",
        limit: Annotated[int, Field(ge=1, le=200)] = 20,
        after: Annotated[int | None, Field(description="all changes after this event, instead of the queue")] = None,
    ) -> dict[str, Any]:
        """What waits for a person to decide."""
        return run(auth.READ, lambda _: service.list_review_queue(area, kind, status, limit, after))

    @tool(writes=True)
    def resolve_review_item(
        item_id: str, decision: Literal["accepted", "rejected", "deferred"], note: str | None = None
    ) -> dict[str, Any]:
        """Record a person's decision. A decided item cannot be decided differently."""
        return run(auth.REVIEW, lambda who: service.resolve_review_item(item_id, decision, note, who))

    @tool(writes=True)
    def manage_monitor(
        action: Literal["list", "create", "pause", "resume", "delete", "run"],
        monitor_id: str | None = None,
        kind: Literal["claim", "dataset", "source"] | None = None,
        area: AnyArea = None,
        spec: Annotated[
            dict[str, Any] | None,
            Field(description="{claim} or {dataset, max_age_hours, max_row_delta} or {source_key}"),
        ] = None,
    ) -> dict[str, Any]:
        """Watch a claim, a dataset or a document for changes."""
        return run(
            auth.READ if action == "list" else auth.MONITOR,
            lambda who: service.manage_monitor(action, monitor_id, kind, area, spec, who),
        )

    @tool()
    def list_monitor_alerts(
        after: Annotated[int, Field(ge=0, description="cursor of the last call")] = 0,
        area: AnyArea = None,
        monitor_id: str | None = None,
        limit: Annotated[int, Field(ge=1, le=200)] = 50,
    ) -> dict[str, Any]:
        """Alerts in order, with a cursor to go on from."""
        return run(auth.READ, lambda _: service.list_monitor_alerts(after, area, monitor_id, limit))

    @tool()
    def route_intake_mode(
        prompt: str | None = None,
        signals: dict[str, Any] | None = None,
        override: str | None = None,
        decimal_packs: list[str] | None = None,
    ) -> dict[str, Any]:
        """Deterministically route a prompt or signal flags to one of the 10 intake modes."""
        return run(
            auth.READ,
            lambda _: service.route_intake_mode(
                prompt, signals=signals, override=override, decimal_packs=decimal_packs
            ),
        )

    @tool()
    def preflight_intake_mode(
        mode: str,
        decimal_packs: list[str] | None = None,
        max_metron_age_hours: float | None = None,
        licenses_accepted: list[str] | dict[str, bool] | None = None,
    ) -> dict[str, Any]:
        """Check ADR-008 decimal packs, license acceptance, Metron freshness and token scopes before starting."""
        token = get_access_token()
        scopes = list(token.scopes) if token is not None else None
        return run(
            auth.READ,
            lambda _: service.preflight_intake_mode(
                mode,
                decimal_packs=decimal_packs,
                token_scopes=scopes,
                max_metron_age_hours=max_metron_age_hours,
                licenses_accepted=licenses_accepted,
            ),
        )

    @tool(writes=True)
    def start_intake_mode(
        mode: str,
        intent: str = "",
        time_budget_min: int | None = None,
        origin_session_id: str | None = None,
        decimal_packs: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Open a time-boxed intake session in SQLite; spawns a child session when origin_session_id is given."""
        return run(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: service.start_intake_mode(
                mode,
                intent=intent,
                time_budget_min=time_budget_min,
                origin_session_id=origin_session_id,
                decimal_packs=decimal_packs,
                owner=who,
                metadata=metadata,
            ),
        )

    @tool(writes=True)
    def command_intake_mode(
        session_id: str,
        action: Literal["pause", "resume", "park", "extend", "promote", "complete"],
        artifact: dict[str, Any] | None = None,
        extend_minutes: int | None = None,
        promote_to_mode: str | None = None,
        promote_intent: str | None = None,
        promote_budget_min: int | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        """Pause, resume, park, extend, promote, or complete an intake session with exit-artifact enforcement."""
        return run(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: service.command_intake_mode(
                session_id,
                action,
                artifact=artifact,
                extend_minutes=extend_minutes,
                promote_to_mode=promote_to_mode,
                promote_intent=promote_intent,
                promote_budget_min=promote_budget_min,
                note=note,
                actor=who,
                scopes=_caller_scopes(),
            ),
        )

    @tool()
    def export_modulo_intake_handoff(session_id: str) -> dict[str, Any]:
        """Export an intake session handoff payload for Modulo Knowledge and Inbox hubs."""
        return run(
            auth.READ,
            lambda _: service.export_modulo_intake_handoff(session_id, scopes=_caller_scopes()),
        )

    @tool()
    def verify_quantitative_claim(
        asset: str,
        series_id: str,
        period_start: str,
        claimed_value: str | int | float,
        claim_timestamp: str,
        comparison: Literal["equals", "above", "below"] = "equals",
        tolerance: float | None = None,
        claim: str | None = None,
        where: dict[str, Any] | None = None,
        value_column: str = "value",
        series_column: str = "series_id",
        period_column: str = "period_start",
        released_column: str = "released_at",
        honesty_metadata: dict[str, Any] | None = None,
        statistical: bool = True,
    ) -> dict[str, Any]:
        """Cross-check a numeric claim against bitemporal Metron vintages with INV-04 and INV-05 honesty checks."""
        return run(
            auth.READ,
            lambda _: service.verify_quantitative_claim(
                asset,
                series_id,
                period_start,
                claimed_value,
                claim_timestamp,
                comparison=comparison,
                tolerance=tolerance,
                claim=claim,
                where=where,
                value_column=value_column,
                series_column=series_column,
                period_column=period_column,
                released_column=released_column,
                honesty_metadata=honesty_metadata,
                statistical=statistical,
            ),
        )

    @tool(writes=True)
    def kb_manage_corpora(
        action: Literal["list", "create", "status", "verify", "snapshot_export", "public_garden_export"],
        kb_id: str | None = None,
        manifest: dict[str, Any] | None = None,
        output_path: str | None = None,
        include_private: bool = False,
        public_garden: bool = False,
    ) -> dict[str, Any]:
        """List, create, inspect, verify, or export isolated ADR-009 knowledge bases."""
        return run_kb(
            lambda scopes: service.kb_manage_corpora(
                action,
                kb_id,
                manifest=manifest,
                output_path=output_path,
                include_private=include_private,
                public_garden=public_garden,
                token_scopes=scopes,
            )
        )

    @tool()
    def kg_resolve_entity(
        query: str,
        kb_id: str = "main",
        attach_kbs: list[str] | None = None,
        limit: Annotated[int, Field(ge=1, le=200)] = 20,
    ) -> dict[str, Any]:
        """Resolve surface strings, QIDs, LEIs, RORs, or PURLs in kb_id and attached KBs."""
        return run_kb(
            lambda scopes: service.kg_resolve_entity(
                query,
                kb_id=kb_id,
                attach_kbs=attach_kbs,
                limit=limit,
                token_scopes=scopes,
            )
        )

    @tool()
    def kg_query_subgraph(
        kb_id: str = "main",
        query: str | None = None,
        seed_entities: list[str] | None = None,
        mode: Literal["ppr", "k_hop"] = "ppr",
        hops: Annotated[int, Field(ge=1, le=6)] = 2,
        top_k: Annotated[int, Field(ge=1, le=200)] = 20,
        valid_at: ValidAt = None,
        recorded_at: RecordedAt = None,
        attach_kbs: list[str] | None = None,
    ) -> dict[str, Any]:
        """Run bitemporal k-hop or HippoRAG-2 PPR retrieval inside kb_id with CHORAVP1 layout."""
        return run_kb(
            lambda scopes: service.kg_query_subgraph(
                kb_id=kb_id,
                query=query,
                seed_entities=seed_entities or (),
                mode=mode,
                hops=hops,
                top_k=top_k,
                valid_at=valid_at,
                recorded_at=recorded_at,
                attach_kbs=attach_kbs,
                token_scopes=scopes,
            )
        )

    @tool()
    def kg_audit_path(
        source_entity: str,
        target_entity: str,
        kb_id: str = "main",
        max_hops: Annotated[int, Field(ge=1, le=8)] = 4,
        valid_at: ValidAt = None,
        recorded_at: RecordedAt = None,
        attach_kbs: list[str] | None = None,
    ) -> dict[str, Any]:
        """Audit supporting/refuting paths with Logos Datalog closure and minimal epistemic cutsets."""
        return run_kb(
            lambda scopes: service.kg_audit_path(
                source_entity,
                target_entity,
                kb_id=kb_id,
                max_hops=max_hops,
                valid_at=valid_at,
                recorded_at=recorded_at,
                attach_kbs=attach_kbs,
                token_scopes=scopes,
            )
        )

    @tool()
    def kg_compile_wiki(
        kb_id: str = "main",
        decimal_division: str | None = None,
        cluster_id: str | None = None,
        query: str | None = None,
        seed_entities: list[str] | None = None,
        valid_at: ValidAt = None,
        recorded_at: RecordedAt = None,
        attach_kbs: list[str] | None = None,
        export_format: Literal["dir", "zip", "pack-v2"] | None = None,
        output_path: str | None = None,
        public_garden: bool = False,
        include_content: bool = False,
    ) -> dict[str, Any]:
        """Compile kb_id or a filtered subgraph into a deterministic Modulo Markdown wiki."""
        return run_kb(
            lambda scopes: service.kg_compile_wiki(
                kb_id=kb_id,
                decimal_division=decimal_division,
                cluster_id=cluster_id,
                query=query,
                seed_entities=seed_entities or (),
                valid_at=valid_at,
                recorded_at=recorded_at,
                attach_kbs=attach_kbs,
                export_format=export_format,
                output_path=output_path,
                public_garden=public_garden,
                include_content=include_content,
                token_scopes=scopes,
            )
        )

    @tool(writes=True)
    def init_audit_kb(
        engagement_id: str,
        spec_files: list[str] | None = None,
        title: str | None = None,
        overwrite: bool = False,
        live_network: bool = False,
        allow_public_garden_export: bool = False,
    ) -> dict[str, Any]:
        """Initialize an isolated engagement_airgap audit KB and ingest target specs with INV-01 spans."""
        return run_kb(
            lambda scopes: service.init_audit_kb(
                engagement_id,
                spec_files or (),
                title=title,
                overwrite=overwrite,
                live_network=live_network,
                allow_public_garden_export=allow_public_garden_export,
                token_scopes=scopes,
            )
        )

    @tool()
    def spec_claim_crosswalk(
        kb_id: str,
        symbols: list[dict[str, Any]],
        min_score: Annotated[float, Field(ge=0.0, le=1.0)] = 0.25,
    ) -> dict[str, Any]:
        """Match normative spec clauses in an engagement_airgap KB against code symbols with INV-01 spans."""
        return run_kb(
            lambda scopes: service.spec_claim_crosswalk(
                kb_id,
                symbols,
                min_score=min_score,
                token_scopes=scopes,
            )
        )

    @tool()
    def triage_reachable_cves(
        dependencies: list[dict[str, Any]],
        advisories: list[dict[str, Any]],
        call_edges: list[dict[str, Any]],
        entrypoints: list[str] | None = None,
    ) -> dict[str, Any]:
        """Join dependencies, d005_software_security advisories, and call edges for call-reachable CVE triage."""
        return run(
            auth.READ,
            lambda _: service.triage_reachable_cves(
                dependencies,
                advisories,
                call_edges,
                entrypoints=entrypoints,
            ),
        )

    @tool(writes=True)
    def register_airgap_audit_scope(
        engagement_id: str,
        contract_addresses: list[str] | None = None,
        bytecode_hashes: list[str] | None = None,
        repo_remotes: list[str] | None = None,
        deployers: list[str] | None = None,
        employers: list[str] | None = None,
        status: Literal["active", "historical"] = "active",
    ) -> dict[str, Any]:
        """Register the hashed scope of an engagement_airgap audit; employers are the client's names, domains and ids."""
        return run_kb(
            lambda scopes: service.register_airgap_audit_scope(
                engagement_id,
                contract_addresses=contract_addresses or (),
                bytecode_hashes=bytecode_hashes or (),
                repo_remotes=repo_remotes or (),
                deployers=deployers or (),
                employers=employers or (),
                status=status,
                token_scopes=scopes,
            )
        )

    @tool(writes=True)
    def export_engagement_airgap_bloom(
        output_path: str | None = None,
        false_positive_rate: Annotated[float, Field(gt=0.0, lt=1.0)] = 1e-6,
        min_bits: Annotated[int, Field(ge=64, le=67_108_864)] = 4096,
    ) -> dict[str, Any]:
        """Emit a deterministic 0600 engagement_airgap.bloom artifact with SHA-256 hashes and zero plaintext."""
        return run_kb(
            lambda scopes: service.export_engagement_airgap_bloom(
                output_path=output_path,
                false_positive_rate=false_positive_rate,
                min_bits=min_bits,
                token_scopes=scopes,
            )
        )

    @tool()
    def check_airgap_exclusion(
        candidate: dict[str, Any] | str,
        bloom_path: str | None = None,
        use_registry: bool = False,
        raise_on_block: bool = False,
    ) -> dict[str, Any]:
        """Screen a MEV candidate at Gate G0, enforcing fail-closed CUSTODY_BLOCKED_AUDIT_SCOPE on match or corruption."""
        return run(
            auth.READ,
            lambda _: service.check_airgap_exclusion(
                candidate,
                bloom_path=bloom_path,
                use_registry=use_registry,
                raise_on_block=raise_on_block,
            ),
        )

    @tool(writes=True)
    def init_d008_datasheet_kb(
        kb_or_pdk_id: str,
        datasheet_files: list[str] | None = None,
        custody_mode: Literal["open_pdk_local", "pdk_nda_airgap"] = "open_pdk_local",
        pdk_name: str | None = None,
        title: str | None = None,
        overwrite: bool = False,
        live_network: bool = False,
        allow_public_garden_export: bool | None = None,
    ) -> dict[str, Any]:
        """Initialize an air-gapped d008_datasheets_pdk KB with 0600 DuckDB and INV-01 character/page spans."""
        return run_kb(
            lambda scopes: service.init_d008_datasheet_kb(
                kb_or_pdk_id,
                datasheet_files or (),
                custody_mode=custody_mode,
                pdk_name=pdk_name,
                title=title,
                overwrite=overwrite,
                live_network=live_network,
                allow_public_garden_export=allow_public_garden_export,
                token_scopes=scopes,
            )
        )

    @tool()
    def datasheet_pin_errata_crosswalk(
        kb_id: str,
        design_pins_or_queries: list[dict[str, Any] | str],
    ) -> dict[str, Any]:
        """Crosswalk design pins or queries against d008_datasheets_pdk limits, strapping, errata, and footprints."""
        return run_kb(
            lambda scopes: service.datasheet_pin_errata_crosswalk(
                kb_id,
                design_pins_or_queries,
                token_scopes=scopes,
            )
        )

    @tool()
    def distill_session_artifacts(
        session_bundle: dict[str, Any],
        target_custody_tier: str | None = None,
        target_tlp: str | None = None,
        model_profile: str | None = None,
        allow_cloud_llm: bool = False,
    ) -> dict[str, Any]:
        """Distill grounded takeaways, decisions, FSRS cards, and bitemporal KG edges preserving custody verbatim."""
        return run(
            auth.READ,
            lambda _: service.distill_session_artifacts(
                session_bundle,
                target_custody_tier=target_custody_tier,
                target_tlp=target_tlp,
                model_profile=model_profile,
                allow_cloud_llm=allow_cloud_llm,
            ),
        )

    @tool(writes=True)
    def purge_enclave(
        enclave_id: str,
        custody_tier: Literal["engagement_airgap", "pdk_nda_airgap"],
        stores: dict[str, Any] | list[Any],
        signed_order: dict[str, Any] | None = None,
        trusted_public_keys: dict[str, str] | None = None,
        shred_passes: Annotated[int, Field(ge=2, le=7)] = 2,
    ) -> dict[str, Any]:
        """Cryptographically shred a completed air-gapped enclave with a signed order and emit purge_receipt-v1."""
        return run_kb(
            lambda scopes: service.purge_enclave(
                enclave_id,
                custody_tier,
                stores,
                signed_order=signed_order,
                trusted_public_keys=trusted_public_keys,
                shred_passes=shred_passes,
                token_scopes=scopes,
            )
        )

    @tool()
    def export_bitemporal_csr(
        kb_id: str,
        valid_at: str,
        known_at: str,
        custody_class: str | None = None,
        edge_types: list[str] | None = None,
        weight_attr: str = "confidence",
    ) -> dict[str, Any]:
        """Export a read-only point-in-time chora.csr-v1 slice filtered by (valid_at, known_at)."""
        return run_kb(
            lambda scopes: service.export_bitemporal_csr(
                kb_id,
                valid_at=valid_at,
                known_at=known_at,
                custody_class=custody_class,
                edge_types=edge_types,
                weight_attr=weight_attr,
                token_scopes=scopes,
            )
        )

    @tool()
    def analyze_bitemporal_kg_via_chora(
        csr_payload: dict[str, Any] | None = None,
        kb_id: str | None = None,
        valid_at: str | None = None,
        known_at: str | None = None,
        custody_class: str | None = None,
        edge_types: list[str] | None = None,
        weight_attr: str = "confidence",
        operators: list[Literal["pagerank", "centrality", "wcc"]] | None = None,
        chora_endpoint: str | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        """Run Chora CSR PageRank, bottleneck centrality, WCC, and CHORAVP1 layout on a read-only CSR slice."""
        ops = tuple(operators) if operators else ("pagerank", "centrality", "wcc")
        if kb_id is not None and csr_payload is None:
            return run_kb(
                lambda scopes: service.analyze_bitemporal_kg_via_chora(
                    None,
                    kb_id=kb_id,
                    valid_at=valid_at,
                    known_at=known_at,
                    custody_class=custody_class,
                    edge_types=edge_types,
                    weight_attr=weight_attr,
                    operators=ops,
                    chora_endpoint=chora_endpoint,
                    traceparent=traceparent,
                    token_scopes=scopes,
                )
            )
        return run(
            auth.READ,
            lambda _: service.analyze_bitemporal_kg_via_chora(
                csr_payload,
                operators=ops,
                chora_endpoint=chora_endpoint,
                traceparent=traceparent,
            ),
        )

    @tool()
    def audit_quantitative_claim(
        claim_spec: dict[str, Any],
        kb_spans: dict[str, Any] | list[dict[str, Any]] | None = None,
        allow_caller_assumed: bool = False,
    ) -> dict[str, Any]:
        """Lower a paper/filing quantitative claim to chora.model-v1 and emit signed VERIFIED/REFUTED/ABSTAIN receipt."""
        return run(
            auth.READ,
            lambda _: service.audit_quantitative_claim(
                claim_spec,
                kb_spans=kb_spans,
                allow_caller_assumed=allow_caller_assumed,
            ),
        )

    @tool()
    def run_bitemporal_kg_deduction(
        kb_id: str,
        valid_at: str | None,
        known_at: str,
        templates: list[Literal["ownership_rollup.dl", "bitemporal_conflict.dl"]] | None = None,
        custody_class: str | None = None,
        functional_predicates: list[str] | None = None,
        control_threshold: Annotated[float, Field(gt=0.0, le=1.0)] = 0.25,
        logos_endpoint: str | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        """Run Logos Souffle ownership rollup and bitemporal conflict deduction over read-only TSV facts."""
        selected = tuple(templates) if templates else ("ownership_rollup.dl", "bitemporal_conflict.dl")
        return run_kb(
            lambda scopes: service.run_bitemporal_kg_deduction(
                kb_id,
                valid_at=valid_at,
                known_at=known_at,
                templates=selected,
                custody_class=custody_class,
                functional_predicates=functional_predicates,
                control_threshold=control_threshold,
                logos_endpoint=logos_endpoint,
                traceparent=traceparent,
                token_scopes=scopes,
            )
        )

    @tool()
    def compute_epistemic_fragility_cutset(
        kb_id: str,
        claim_assertion_id: str,
        valid_at: str,
        known_at: str,
        custody_class: str | None = None,
        max_hops: Annotated[int, Field(ge=1, le=10)] = 6,
        support_paths: list[list[str]] | None = None,
        logos_endpoint: str | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        """Compute minimal supporting assertion_id cutset invalidating a claim via Logos Clingo ASP."""
        return run_kb(
            lambda scopes: service.compute_epistemic_fragility_cutset(
                kb_id,
                claim_assertion_id,
                valid_at=valid_at,
                known_at=known_at,
                custody_class=custody_class,
                max_hops=max_hops,
                support_paths=support_paths,
                logos_endpoint=logos_endpoint,
                traceparent=traceparent,
                token_scopes=scopes,
            )
        )

    @tool()
    def check_spdx_license_compliance(
        dependencies: list[dict[str, Any]],
        target_license: str,
        linking_mode: Literal["static", "dynamic", "network"] = "static",
        dependency_edges: list[dict[str, Any]] | None = None,
        root_package: str | None = None,
        normative_rules: list[dict[str, Any]] | None = None,
        custody_class: str = "topical_corpus",
        logos_endpoint: str | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        """Check transitive SPDX dependency licenses against target distribution via ADR-008 Z3 lowering."""
        return run(
            auth.READ,
            lambda _: service.check_spdx_license_compliance(
                dependencies,
                target_license,
                linking_mode=linking_mode,
                dependency_edges=dependency_edges,
                root_package=root_package,
                normative_rules=normative_rules,
                custody_class=custody_class,
                logos_endpoint=logos_endpoint,
                traceparent=traceparent,
            ),
        )

    @tool()
    def check_regulatory_crosswalk(
        frameworks: list[str],
        evidence_artifacts: list[dict[str, Any]],
        retention_mandates: list[dict[str, Any]] | None = None,
        controls: list[dict[str, Any]] | None = None,
        normative_rules: list[dict[str, Any]] | None = None,
        as_of: str | None = None,
        custody_class: str = "topical_corpus",
        logos_endpoint: str | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        """Lower regulatory control obligations and retention/purge mandates into Logos Z3 compliance checks."""
        return run(
            auth.READ,
            lambda _: service.check_regulatory_crosswalk(
                frameworks,
                evidence_artifacts,
                retention_mandates=retention_mandates,
                controls=controls,
                normative_rules=normative_rules,
                as_of=as_of,
                custody_class=custody_class,
                logos_endpoint=logos_endpoint,
                traceparent=traceparent,
            ),
        )

    @tool(writes=True)
    def ingest_laplace_postmortem(
        kb_id: str,
        receipt: dict[str, Any],
        slice_v1: dict[str, Any],
        custody_tier: Literal["d005_software_security", "engagement_airgap"] = "d005_software_security",
        transcript_sha256: str | None = None,
        audit_id: str | None = None,
        engagement_id: str | None = None,
        target_name: str | None = None,
        valid_from: str | None = None,
        valid_to: str | None = None,
        recorded_at: str | None = None,
        origin_cluster_id: str | None = None,
        include_sanitized_slice: bool = False,
    ) -> dict[str, Any]:
        """Ingest a LAPLACE-INV-02 verified postmortem and normalized crash signature into a custody-isolated KB."""
        return run_kb(
            lambda scopes: service.ingest_laplace_postmortem(
                kb_id,
                receipt=receipt,
                slice_v1=slice_v1,
                custody_tier=custody_tier,
                transcript_sha256=transcript_sha256,
                audit_id=audit_id,
                engagement_id=engagement_id,
                target_name=target_name,
                valid_from=valid_from,
                valid_to=valid_to,
                recorded_at=recorded_at,
                origin_cluster_id=origin_cluster_id,
                include_sanitized_slice=include_sanitized_slice,
                token_scopes=scopes,
            )
        )

    @tool()
    def correlate_laplace_crash_signatures(
        kb_id: str,
        slice_v1_or_signature: dict[str, Any] | str,
        custody_tier: Literal["d005_software_security", "engagement_airgap"] = "d005_software_security",
        limit: Annotated[int, Field(ge=1, le=200)] = 10,
        min_score: Annotated[float, Field(ge=0.0, le=1.0)] = 0.2,
        engagement_id: str | None = None,
        valid_at: ValidAt = None,
        known_at: RecordedAt = None,
    ) -> dict[str, Any]:
        """Correlate recurring Laplace fault signatures across audits strictly within allowed custody tiers."""
        return run_kb(
            lambda scopes: service.correlate_laplace_crash_signatures(
                kb_id,
                slice_v1_or_signature=slice_v1_or_signature,
                custody_tier=custody_tier,
                limit=limit,
                min_score=min_score,
                engagement_id=engagement_id,
                valid_at=valid_at,
                known_at=known_at,
                token_scopes=scopes,
            )
        )

    @tool(writes=True)
    def index_lockfile_apis(
        kb_id: str,
        lockfile_paths: list[str] | None = None,
        api_docs: list[str | dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Parse lockfiles and API/ADR/OpenWiki docs into d005_software_packages tables with INV-01 spans."""
        return run_kb(
            lambda scopes: service.index_lockfile_apis(
                kb_id,
                lockfile_paths or (),
                api_docs=api_docs,
                token_scopes=scopes,
            )
        )

    @tool()
    def lookup_pinned_api(
        kb_id: str,
        ecosystem: str,
        package: str,
        version: str,
        symbol: str | None = None,
        max_bytes: Annotated[int, Field(ge=512, le=2048)] = 2048,
    ) -> dict[str, Any]:
        """Return sub-2 KiB lockfile-pinned API signatures, deprecations, and INV-01 SHA-256 character spans."""
        return run_kb(
            lambda scopes: service.lookup_pinned_api(
                kb_id,
                ecosystem=ecosystem,
                package=package,
                version=version,
                symbol=symbol,
                max_bytes=max_bytes,
                token_scopes=scopes,
            )
        )

    @tool()
    def verify_epistemic_publish_gate(
        manuscript_claims: list[dict[str, Any]],
        kb_id: str | None = None,
        target_tlp: str = "TLP:CLEAR",
        valid_at: ValidAt = None,
        known_at: RecordedAt = None,
        source_documents: dict[str, str] | None = None,
        custody_class: str | None = None,
        custody_tier: str | None = None,
        raise_on_error: bool = False,
    ) -> dict[str, Any]:
        """Run #049 epistemic publish gate verifying 100% SHA-256 citation spans, zero conflicts, and TLP custody."""
        if kb_id is not None:
            return run_kb(
                lambda scopes: service.verify_epistemic_publish_gate(
                    manuscript_claims,
                    kb_id=kb_id,
                    target_tlp=target_tlp,
                    valid_at=valid_at,
                    known_at=known_at,
                    source_documents=source_documents,
                    custody_class=custody_class,
                    custody_tier=custody_tier,
                    raise_on_error=raise_on_error,
                    token_scopes=scopes,
                )
            )
        return run(
            auth.READ,
            lambda _: service.verify_epistemic_publish_gate(
                manuscript_claims,
                kb_id=None,
                target_tlp=target_tlp,
                valid_at=valid_at,
                known_at=known_at,
                source_documents=source_documents,
                custody_class=custody_class,
                custody_tier=custody_tier,
                raise_on_error=raise_on_error,
            ),
        )

    @tool(writes=True)
    def import_career_dossier(notes: list[dict[str, Any]]) -> dict[str, Any]:
        """Store the owner's shareable career notes in kb_career_dossier. Notes of the personal vault are refused."""
        return run_kb(lambda scopes: service.import_career_dossier(notes, token_scopes=scopes))

    @tool()
    def read_career_dossier() -> dict[str, Any]:
        """The owner's career notes as numbered passages with the bytes to cite. Needs a token for this knowledge base."""
        return run_kb(lambda scopes: service.read_career_dossier(token_scopes=scopes))

    @tool()
    def check_employer_conflict(vacancy: dict[str, Any]) -> dict[str, Any]:
        """Whether an employer is a client under NDA. Blocks if that cannot be decided."""
        return run(auth.READ, lambda _: service.check_employer_conflict(vacancy))

    @tool()
    def verify_career_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
        """Check each statement of an application against the dossier and sign the result (#049, CAREER-INV-03)."""
        return run_kb(lambda scopes: service.verify_career_bundle(bundle, token_scopes=scopes))

    @tool()
    def rank_vacancies(
        vacancies: list[dict[str, Any]], most: Annotated[int, Field(ge=1, le=100)] = 20
    ) -> dict[str, Any]:
        """Order vacancies by how well the dossier covers them, with models that run here."""
        return run_kb(lambda scopes: service.rank_vacancies(vacancies, most=most, token_scopes=scopes))

    def artifact(sha256: str, first: int | None = None, last: int | None = None) -> str:
        try:
            caller(auth.READ)
            return fetch(service.settings.artifacts, sha256, first, last)
        except (NoesisError, ToolError) as error:
            raise ResourceError(str(error)) from error

    @server.resource("artifact://{sha256}", mime_type="application/json")
    def whole_artifact(sha256: str) -> str:
        """A result that was too large for the reply."""
        return artifact(sha256)

    @server.resource("artifact://{sha256}/{first}/{last}", mime_type="text/plain")
    def lines_of_artifact(sha256: str, first: int, last: int) -> str:
        """Some lines of it, counted from 1."""
        return artifact(sha256, first, last)

    @server.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "version": __version__})

    @server.custom_route("/api/v1/embeddings", methods=["POST"])
    async def create_embeddings(request: Request) -> JSONResponse:
        token_value = ""
        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer "):
            token_value = header[7:].strip()
        elif api_key := request.headers.get("x-api-key", "").strip():
            token_value = api_key
        access = await provider.verify_token(token_value) if (provider is not None and token_value) else None
        if access is None or auth.EMBEDDINGS not in access.scopes:
            return JSONResponse({"detail": {"code": "embeddings_denied", "required": auth.EMBEDDINGS}}, status_code=403)
        try:
            payload = await request.json()
            parsed = embeddings.EmbeddingRequest.model_validate(payload)
        except (ValueError, ValidationError):
            return JSONResponse({"detail": {"code": "invalid_embeddings_request"}}, status_code=422)
        try:
            return JSONResponse(embeddings.embed_texts(parsed.texts))
        except embeddings.EmbeddingError as error:
            return JSONResponse({"detail": error.detail}, status_code=error.status)

    register_intake_stage_tools(
        service=service,
        run=run,
        tool=tool,
        caller_scopes=_caller_scopes,
    )
    return server


@dataclass(frozen=True)
class Tls:
    """Mutual-TLS files (server certificate, server private key, client CA bundle)."""

    cert: Path
    key: Path
    client_ca: Path


def _build_ssl_context(tls: Tls) -> ssl.SSLContext:
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(str(tls.cert), str(tls.key))
        context.load_verify_locations(cafile=str(tls.client_ca))
    except (OSError, ssl.SSLError) as error:
        raise NoesisError("invalid_tls", f"TLS files are not usable: {error}") from error
    return context


def resolve_tls(settings: Settings) -> Tls | None:
    """Return validated mTLS configuration, None if TLS is unconfigured, or fail closed on partial/invalid TLS."""
    files = (settings.tls_cert, settings.tls_key, settings.tls_client_ca)
    if not any(files):
        return None
    if not all(files):
        raise NoesisError(
            "invalid_tls",
            "mTLS requires all three files together: --tls-cert, --tls-key, and --tls-client-ca",
        )
    cert, key, client_ca = files
    assert cert is not None and key is not None and client_ca is not None
    missing = [str(path) for path in (cert, key, client_ca) if not path.is_file()]
    if missing:
        raise NoesisError("invalid_tls", f"missing TLS file(s): {', '.join(missing)}")
    tls = Tls(cert=cert, key=key, client_ca=client_ca)
    _build_ssl_context(tls)
    return tls


class _TlsContextHolder:
    """Holds the active mTLS SSLContext and swaps it atomically when cert, key, or client CA rotates."""

    def __init__(self, tls: Tls) -> None:
        self.tls = tls
        self._current = _build_ssl_context(tls)
        self.outer = _build_ssl_context(tls)
        self.outer.sni_callback = self._select

    def _select(
        self,
        ssl_socket: ssl.SSLSocket | ssl.SSLObject,
        _server_name: str | None,
        _initial: ssl.SSLContext,
    ) -> None:
        ssl_socket.context = self._current

    def reload(self) -> None:
        fresh = _build_ssl_context(self.tls)
        self._current = fresh
        self.outer.load_cert_chain(str(self.tls.cert), str(self.tls.key))


def _tls_stamp(tls: Tls) -> tuple[tuple[int, int], ...]:
    return tuple(
        (stat.st_mtime_ns, stat.st_ino) for stat in (os.stat(tls.cert), os.stat(tls.key), os.stat(tls.client_ca))
    )


async def follow_tls(holder: _TlsContextHolder) -> None:
    seen = _tls_stamp(holder.tls)
    while True:
        await asyncio.sleep(FOLLOW_SECONDS)
        try:
            now = _tls_stamp(holder.tls)
            if now == seen:
                continue
            holder.reload()
            seen = now
            logger.info("reloaded mTLS certificate, key, and client CA")
        except (OSError, NoesisError) as error:
            logger.warning("renewed mTLS files are not usable yet: %s", error)


class _Listener(uvicorn.Server):
    """Two listeners may share one event loop, so neither captures process signals directly."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


async def _health_route(_: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "version": __version__})


async def serve_http(
    service: Service,
    provider: AuthProvider | None,
    *,
    tls: Tls | None = None,
    health_port: int | None = None,
    stop: asyncio.Event | None = None,
    background: bool = True,
    span_exporter: tracing.SpanExporter | None = None,
) -> None:
    settings = service.settings
    if health_port is not None and health_port == settings.port:
        raise NoesisError("invalid_setting", "NOESIS_HEALTH_PORT must differ from NOESIS_MCP_PORT")
    exporter = span_exporter if span_exporter is not None else tracing.build_default_exporter()
    server = build(service, provider, background=background, span_exporter=exporter)
    app = tracing.HttpProtocolErrorTracingMiddleware(server.http_app(transport="http"), exporter, server_name="noesis")
    holder = _TlsContextHolder(tls) if tls else None
    common: dict[str, Any] = {
        "host": settings.host,
        "server_header": False,
        "timeout_graceful_shutdown": 30,
        "ws": "websockets-sansio",
    }
    ssl_files: dict[str, Any] = (
        {
            "ssl_certfile": str(tls.cert),
            "ssl_keyfile": str(tls.key),
            "ssl_ca_certs": str(tls.client_ca),
            "ssl_cert_reqs": ssl.CERT_REQUIRED,
        }
        if tls
        else {}
    )
    config = uvicorn.Config(app, port=settings.port, lifespan="on", **common, **ssl_files)
    config.load()
    if holder is not None:
        config.ssl = holder.outer
    listeners = [_Listener(config)]
    if health_port is not None:
        probe = Starlette(routes=[Route("/health", _health_route, methods=["GET"])])
        listeners.append(_Listener(uvicorn.Config(probe, port=health_port, access_log=False, **common)))
    stop = stop or asyncio.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError, RuntimeError):
            asyncio.get_running_loop().add_signal_handler(number, stop.set)
    follower = asyncio.create_task(follow_tls(holder)) if holder is not None else None
    stopping = asyncio.create_task(stop.wait())
    running: list[asyncio.Task[None]] = []
    for listener in listeners:
        task = asyncio.create_task(listener.serve())
        running.append(task)
        while not listener.started and not task.done():
            await asyncio.sleep(0.02)
        if task.done():
            break
    await asyncio.wait([stopping, *running], return_when=asyncio.FIRST_COMPLETED)
    for listener in listeners:
        listener.should_exit = True
    try:
        await asyncio.gather(*running)
    finally:
        for bg in (stopping, follower):
            if bg is not None:
                bg.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await bg


def serve(service: Service, transport: Literal["stdio", "http"]) -> None:
    settings = service.settings
    try:
        if transport == "http":
            tls = resolve_tls(settings)
            if settings.health_port is not None and settings.health_port == settings.port:
                raise NoesisError("invalid_setting", "NOESIS_HEALTH_PORT must differ from NOESIS_MCP_PORT")
            provider = auth.for_http(settings.host)
            _ = service.warehouse, service.control  # a locked or broken file is an error now, not at the first call
            asyncio.run(serve_http(service, provider, tls=tls, health_port=settings.health_port))
        else:
            _ = service.warehouse, service.control
            server = build(service, None)
            server.run(transport="stdio", show_banner=False)
    finally:
        service.close()

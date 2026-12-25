"""``noesis serve``: 13 tools with parameters instead of one tool for each question about each area."""

from __future__ import annotations

import getpass
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ResourceError, ToolError
from fastmcp.server.auth import AuthProvider
from fastmcp.server.dependencies import get_access_token
from mcp.types import ToolAnnotations
from pydantic import Field, ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse

from .. import __version__, embeddings
from ..errors import NoesisError
from ..service import Service, Worker
from . import auth
from .spill import fetch, spill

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


def caller(scope: str) -> str:
    """The name of who is calling. Raises if they may not."""
    token = get_access_token()
    if token is None:  # stdio, or served without tokens on this machine
        return (
            os.environ.get("NOESIS_MCP_PRINCIPAL", "").strip()
            or f"local:{getpass.getuser() if os.environ.get('USER') else os.getuid()}"
        )
    if scope not in token.scopes:
        raise ToolError(f"missing_scope: this needs the scope {scope}")
    return str(token.client_id)


def build(service: Service, provider: AuthProvider | None = None, *, background: bool = True) -> FastMCP:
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

    def run(scope: str, work: Callable[[str], dict[str, Any]]) -> dict[str, Any]:
        who = caller(scope)
        try:
            return spill(service.settings.artifacts, work(who))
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

    return server


def serve(service: Service, transport: Literal["stdio", "http"]) -> None:
    settings = service.settings
    provider = auth.for_http(settings.host) if transport == "http" else None
    _ = service.warehouse, service.control  # a locked or broken file is an error now, not at the first call
    server = build(service, provider)
    try:
        if transport == "http":
            server.run(transport="http", host=settings.host, port=settings.port, show_banner=False)
        else:
            server.run(transport="stdio", show_banner=False)
    finally:
        service.close()

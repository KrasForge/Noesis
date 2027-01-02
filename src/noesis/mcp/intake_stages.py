"""Mount all WBS 1.1 allowlisted intake ledger and stage tools on the FastMCP server (NOESIS-3205).

Every handler delegates exclusively to packaged ``noesis.control.intake`` and
``noesis.stages.*`` modules with zero imports from ``src/kb/``.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

from fastmcp.exceptions import ToolError

from ..control import intake as intake_control
from ..service import Service
from ..stages._common_b import StageError, canonical_json, ensure_wal_connection, now_ms, sha256_json
from ..stages._store import DEFAULT_NAMESPACE, enclave_dir, validate_namespace
from ..stages.awareness import AwarenessStage
from ..stages.creation import CreationStage
from ..stages.decision_support import DecisionSupportStage
from ..stages.deep_research import DeepResearchStage
from ..stages.exploration import ExplorationStage
from ..stages.externalization import ExternalizationStage
from ..stages.internalization import PracticeStore
from ..stages.internalization import verify_practice_export as _verify_practice_export
from ..stages.iteration import IterationStore
from ..stages.maintenance import MaintenanceStore
from ..stages.problem_solving import ProblemSolvingStage
from . import auth

RunFn = Callable[[str | tuple[str, ...], Callable[[str], dict[str, Any]]], dict[str, Any]]
ToolDecFn = Callable[..., Callable[[Callable[..., Any]], Any]]
ScopesFn = Callable[[], list[str] | None]


def register_intake_stage_tools(
    *,
    service: Service,
    run: RunFn,
    tool: ToolDecFn,
    caller_scopes: ScopesFn,
) -> None:
    """Register the 63 packaged stage and ledger MCP tools complementing server.py's 5 core intake tools."""

    @contextmanager
    def _stage_db(namespace: str | None, db_name: str) -> Iterator[sqlite3.Connection]:
        ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
        db_path = enclave_dir(service.settings.home, ns) / f"{db_name}.sqlite"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            ensure_wal_connection(conn)
            yield conn
            conn.commit()
        except StageError as error:
            conn.rollback()
            raise ToolError(str(error)) from error
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _run_stage(
        scope: str | tuple[str, ...],
        work: Callable[[str], dict[str, Any]],
    ) -> dict[str, Any]:
        def _wrapped(who: str) -> dict[str, Any]:
            try:
                return work(who)
            except StageError as error:
                raise ToolError(str(error)) from error

        return run(scope, _wrapped)

    def _effective_scopes() -> frozenset[str]:
        raw = caller_scopes()
        return frozenset(raw) if raw is not None else frozenset()

    def _awareness(namespace: str | None) -> AwarenessStage:
        return AwarenessStage(
            service.settings.home,
            namespace or DEFAULT_NAMESPACE,
            control=service.control,
            artifacts_dir=service.settings.artifacts,
        )

    def _exploration(namespace: str | None) -> ExplorationStage:
        return ExplorationStage(
            service.settings.home,
            namespace or DEFAULT_NAMESPACE,
            control=service.control,
            artifacts_dir=service.settings.artifacts,
        )

    def _deep_research(namespace: str | None) -> DeepResearchStage:
        return DeepResearchStage(
            service.settings.home,
            namespace or DEFAULT_NAMESPACE,
            control=service.control,
            artifacts_dir=service.settings.artifacts,
        )

    def _guided_runs_db(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS guided_playbook_runs (
                run_id TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                playbook_id TEXT NOT NULL,
                playbook_revision INTEGER NOT NULL,
                owner TEXT NOT NULL,
                status TEXT NOT NULL,
                revision INTEGER NOT NULL,
                step_results_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            )
            """
        )

    # --- Ledger & Mode Catalog Tools (5, complementing server.py's 5 core intake tools) ---

    @tool()
    def discover_intake_modes(mode: str | None = None) -> dict[str, Any]:
        """List canonical intake modes, workflows, exit contracts, and routing priority order."""

        def _work(_: str) -> dict[str, Any]:
            if mode is not None:
                slug = intake_control.normalize_mode(mode)
                return {
                    "mode": intake_control.MODES[slug].as_dict(),
                    "modes": [intake_control.MODES[slug].as_dict()],
                    "registry_order": list(intake_control.MODE_SLUGS),
                    "signal_priority": [entry[0] for entry in intake_control._SIGNAL_PRIORITY],
                }
            return {
                "modes": [intake_control.MODES[slug].as_dict() for slug in intake_control.MODE_SLUGS],
                "registry_order": list(intake_control.MODE_SLUGS),
                "signal_priority": [entry[0] for entry in intake_control._SIGNAL_PRIORITY],
            }

        return run(auth.READ, _work)

    @tool()
    def list_intake_modes(
        mode: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List intake mode sessions visible to the caller, redacting restricted enclaves."""
        scopes = caller_scopes()
        return run(
            auth.READ,
            lambda _: {
                "sessions": (
                    items := service.list_intake_modes(
                        mode=mode, status=status, owner=owner, limit=limit, scopes=scopes
                    )
                ),
                "count": len(items),
            },
        )

    @tool()
    def inspect_intake_mode(session_id: str) -> dict[str, Any]:
        """Inspect a single intake mode session with scope-aware redaction."""
        scopes = caller_scopes()
        return run(auth.READ, lambda _: service.inspect_intake_mode(session_id, scopes=scopes))

    @tool()
    def export_intake_mode(session_id: str) -> dict[str, Any]:
        """Export a portable signed intake mode session bundle."""
        scopes = caller_scopes()
        return run(auth.READ, lambda _: service.export_intake_mode(session_id, scopes=scopes))

    @tool()
    def verify_intake_mode_export(bundle: Mapping[str, Any] | str) -> dict[str, Any]:
        """Verify an exported intake mode bundle offline for digest integrity."""
        return run(auth.READ, lambda _: service.verify_intake_mode_export(bundle))

    # --- Mode 1: Awareness & Reading Inbox Tools (16) ---

    @tool(writes=True)
    def subscribe_intake_feed(
        source_kind: str,
        url: str,
        name: str,
        namespace: str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Subscribe to an intake feed source inside the caller enclave."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _awareness(namespace).subscribe(who, source_kind, url, name, enabled=enabled),
        )

    @tool()
    def list_intake_feed_subscriptions(
        namespace: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List intake feed subscriptions in the enclave."""
        return _run_stage(auth.READ, lambda who: _awareness(namespace).list_subscriptions(who, limit=limit))

    @tool(writes=True)
    def refresh_intake_feed_inbox(
        namespace: str | None = None,
        original_url: str | None = None,
        title: str | None = None,
        content: str = "",
        item_id: str | None = None,
        summary: str = "",
        source_ids: list[str] | None = None,
        cited: bool = False,
        published_at_ms: int | None = None,
    ) -> dict[str, Any]:
        """Ingest a feed item if supplied and return the refreshed enclave inbox list."""

        def _work(who: str) -> dict[str, Any]:
            stage = _awareness(namespace)
            ingested: dict[str, Any] | None = None
            if original_url is not None and title is not None:
                ingested = stage.ingest_item(
                    who,
                    original_url=original_url,
                    title=title,
                    content=content,
                    item_id=item_id,
                    summary=summary,
                    source_ids=source_ids,
                    cited=cited,
                    published_at_ms=published_at_ms,
                )
            inbox = stage.list_items(who)
            return {"ingested": ingested, "inbox": inbox}

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def list_intake_feed_inbox(
        namespace: str | None = None,
        decision: str | None = None,
        unread_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List intake feed inbox items in the enclave."""
        return _run_stage(
            auth.READ,
            lambda who: _awareness(namespace).list_items(
                who, decision=decision, unread_only=unread_only, limit=limit, offset=offset
            ),
        )

    @tool()
    def inspect_intake_feed_item(
        item_id: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Inspect a single intake feed inbox item."""
        return _run_stage(auth.READ, lambda who: _awareness(namespace).inspect_item(who, item_id))

    @tool(writes=True)
    def mark_intake_feed_read(
        item_id: str,
        namespace: str | None = None,
        read: bool = True,
    ) -> dict[str, Any]:
        """Mark an intake feed inbox item read or unread."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW), lambda who: _awareness(namespace).mark_read(who, item_id, read=read)
        )

    @tool(writes=True)
    def annotate_intake_feed_item(
        item_id: str,
        body: str,
        namespace: str | None = None,
        locator: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Attach an annotation to an intake feed inbox item."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _awareness(namespace).annotate_item(who, item_id, body, locator=locator),
        )

    @tool(writes=True)
    def save_intake_feed_signal_rule(
        rule_id: str,
        name: str,
        terms: list[str],
        namespace: str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Create or update an intake feed signal rule."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _awareness(namespace).save_signal_rule(who, rule_id, name, terms, enabled=enabled),
        )

    @tool()
    def list_intake_feed_signal_rules(namespace: str | None = None) -> dict[str, Any]:
        """List saved intake feed signal rules."""
        return _run_stage(auth.READ, lambda who: _awareness(namespace).list_signal_rules(who))

    @tool()
    def preview_intake_feed_signal_rule(
        rule_id: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Preview matches for a single intake feed signal rule."""
        return _run_stage(auth.READ, lambda who: _awareness(namespace).preview_signal_rule(who, rule_id))

    @tool()
    def preview_intake_feed_signals(
        item_id: str,
        namespace: str | None = None,
        compare_novelty: bool = True,
    ) -> dict[str, Any]:
        """Preview awareness triage signals and novelty scoring for an inbox item."""
        return _run_stage(
            auth.READ,
            lambda who: _awareness(namespace).suggest_awareness_item(who, item_id, compare_novelty=compare_novelty),
        )

    @tool(writes=True)
    def decide_intake_feed_item(
        item_id: str,
        decision: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Record a triage decision for an intake feed item."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW), lambda who: _awareness(namespace).decide_item(who, item_id, decision)
        )

    @tool(writes=True)
    def start_awareness_from_inbox(
        session_id: str,
        item_id: str,
        command_key: str,
        decision: str = "keep",
        namespace: str | None = None,
        expected_revision: int | None = None,
        watermark_cursor: str | None = None,
        summary: str = "",
        cited: bool = False,
    ) -> dict[str, Any]:
        """Start or advance an awareness session triage decision directly from an inbox item."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _awareness(namespace).triage_awareness(
                who,
                session_id,
                item_id,
                command_key,
                decision=decision,
                expected_revision=expected_revision,
                watermark_cursor=watermark_cursor,
                summary=summary,
                cited=cited,
                actor=who,
            ),
        )

    @tool(writes=True)
    def triage_awareness_item(
        session_id: str,
        item_id: str,
        command_key: str,
        decision: str,
        namespace: str | None = None,
        expected_revision: int | None = None,
        watermark_cursor: str | None = None,
        summary: str = "",
        cited: bool = False,
    ) -> dict[str, Any]:
        """Triage a single awareness item within an intake session."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _awareness(namespace).triage_awareness(
                who,
                session_id,
                item_id,
                command_key,
                decision=decision,
                expected_revision=expected_revision,
                watermark_cursor=watermark_cursor,
                summary=summary,
                cited=cited,
                actor=who,
            ),
        )

    @tool(writes=True)
    def triage_awareness_batch(
        session_id: str,
        decisions: Mapping[str, str],
        command_key: str,
        namespace: str | None = None,
        expected_revision: int | None = None,
        watermark_cursor: str | None = None,
        summaries: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Triage a batch of awareness items atomically within an intake session."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _awareness(namespace).triage_awareness_batch(
                who,
                session_id,
                decisions,
                command_key,
                expected_revision=expected_revision,
                watermark_cursor=watermark_cursor,
                summaries=summaries,
                actor=who,
            ),
        )

    @tool(writes=True)
    def promote_awareness_item(
        session_id: str,
        item_id: str,
        command_key: str,
        target_mode: str,
        intent: str,
        reason: str,
        namespace: str | None = None,
        expected_revision: int | None = None,
        watermark_cursor: str | None = None,
        summary: str = "",
        cited: bool = False,
    ) -> dict[str, Any]:
        """Promote a triaged awareness item into a downstream intake mode."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _awareness(namespace).promote_awareness_item(
                who,
                session_id,
                item_id,
                command_key,
                target_mode=target_mode,
                intent=intent,
                reason=reason,
                expected_revision=expected_revision,
                watermark_cursor=watermark_cursor,
                summary=summary,
                cited=cited,
                actor=who,
            ),
        )

    # --- Mode 2: Exploration Tools (6) ---

    @tool(writes=True)
    def capture_exploration_page(
        session_id: str,
        command_key: str,
        url: str,
        title: str,
        content: str,
        namespace: str | None = None,
        acquisition: str = "direct",
        extractor: str | None = None,
        from_visit_id: str | None = None,
        expected_revision: int | None = None,
        covered_packs: list[str] | None = None,
        open_questions: list[str] | None = None,
    ) -> dict[str, Any]:
        """Capture an exploration page snapshot into the enclave store."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _exploration(namespace).capture(
                who,
                session_id,
                command_key,
                url=url,
                title=title,
                content=content,
                acquisition=acquisition,
                extractor=extractor,
                from_visit_id=from_visit_id,
                expected_revision=expected_revision,
                covered_packs=covered_packs or (),
                open_questions=open_questions or (),
                actor=who,
            ),
        )

    @tool(writes=True)
    def visit_exploration_feed_item(
        session_id: str,
        command_key: str,
        feed_item_id: str,
        url: str,
        title: str,
        content: str = "",
        namespace: str | None = None,
        from_visit_id: str | None = None,
        expected_revision: int | None = None,
        covered_packs: list[str] | None = None,
        open_questions: list[str] | None = None,
    ) -> dict[str, Any]:
        """Link and visit an inbox feed item inside an exploration session."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _exploration(namespace).link_feed_item(
                who,
                session_id,
                command_key,
                feed_item_id=feed_item_id,
                url=url,
                title=title,
                content=content,
                from_visit_id=from_visit_id,
                expected_revision=expected_revision,
                covered_packs=covered_packs or (),
                open_questions=open_questions or (),
                actor=who,
            ),
        )

    @tool()
    def inspect_exploration_source(
        source_id: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Inspect a captured exploration source."""
        return _run_stage(auth.READ, lambda who: _exploration(namespace).inspect_source(who, source_id))

    @tool(writes=True)
    def annotate_exploration_source(
        source_id: str,
        body: str,
        namespace: str | None = None,
        locator: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Annotate a captured exploration source."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _exploration(namespace).annotate_source(who, source_id, body, locator=locator),
        )

    @tool()
    def suggest_exploration_sources(
        session_id: str,
        source_id: str,
        namespace: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Suggest related sources from an exploration anchor."""
        return _run_stage(
            auth.READ,
            lambda who: _exploration(namespace).suggest_related_sources(who, session_id, source_id, limit=limit),
        )

    @tool(writes=True)
    def decide_exploration_suggestion(
        session_id: str,
        suggestion_id: str,
        decision: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Accept or dismiss a related-source exploration suggestion."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _exploration(namespace).decide_related_source(who, session_id, suggestion_id, decision),
        )

    # --- Mode 3: Deep Research Tools (2) ---

    @tool(writes=True)
    def start_intake_research_topic(
        session_id: str,
        command_key: str,
        title: str,
        intent: str,
        namespace: str | None = None,
        budget: dict[str, Any] | None = None,
        expected_revision: int | None = None,
    ) -> dict[str, Any]:
        """Start a deep research topic bounded by active research limits."""
        return _run_stage(
            (auth.INTAKE_WRITE, auth.REVIEW),
            lambda who: _deep_research(namespace).start_research_topic(
                who,
                session_id,
                command_key,
                title=title,
                intent=intent,
                budget=budget,
                expected_revision=expected_revision,
                actor=who,
            ),
        )

    @tool()
    def inspect_research_project(
        project_id: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Inspect a deep research project in the enclave."""
        return _run_stage(auth.READ, lambda who: _deep_research(namespace).inspect_project(who, project_id))

    # --- Mode 4: Problem-Solving Tools (2) ---

    @tool(writes=True)
    def start_problem_session(
        request_key: str,
        symptom: str,
        environment: str,
        urgency: str,
        success_check: str,
        namespace: str | None = None,
        diagnostic_span: dict[str, Any] | None = None,
        discriminating_experiment: str | None = None,
        references: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Start a structured problem-solving session."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "problem_solving") as conn:
                return ProblemSolvingStage(conn, initialize=True).start_session(
                    ns,
                    request_key,
                    symptom=symptom,
                    environment=environment,
                    urgency=urgency,
                    success_check=success_check,
                    principal_id=who,
                    diagnostic_span=diagnostic_span,
                    discriminating_experiment=discriminating_experiment,
                    references=references,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool(writes=True)
    def record_problem_step(
        session_id: str,
        command_key: str,
        expected_revision: int,
        kind: str,
        summary: str,
        namespace: str | None = None,
        observation: str | None = None,
        next_action: str | None = None,
        passed: bool | None = None,
        diagnostic_span: dict[str, Any] | None = None,
        discriminating_experiment: str | None = None,
        references: Sequence[Mapping[str, Any]] | None = None,
        require_verification_evidence: bool = True,
    ) -> dict[str, Any]:
        """Record a hypothesis, proposal, reported attempt, or verification step."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "problem_solving") as conn:
                return ProblemSolvingStage(conn, initialize=True).record_step(
                    ns,
                    session_id,
                    command_key,
                    expected_revision=expected_revision,
                    kind=kind,
                    summary=summary,
                    observation=observation,
                    next_action=next_action,
                    passed=passed,
                    diagnostic_span=diagnostic_span,
                    discriminating_experiment=discriminating_experiment,
                    references=references,
                    principal_id=who,
                    require_verification_evidence=require_verification_evidence,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    # --- Mode 5: Decision Support Tools (4) ---

    @tool(writes=True)
    def create_research_decision(
        request_key: str,
        weights: dict[str, Any],
        utilities: dict[str, dict[str, Any]],
        rationale: str,
        invalidation_triggers: list[str],
        namespace: str | None = None,
        selected_option: str | None = None,
        scenarios: Sequence[Mapping[str, Any]] | None = None,
        directions: dict[str, str] | None = None,
        assumptions: list[str] | None = None,
        constraints: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create a Decimal-precision decision matrix record."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "decision_support") as conn:
                return DecisionSupportStage(conn, initialize=True).create_decision(
                    ns,
                    request_key,
                    weights=weights,
                    utilities=utilities,
                    rationale=rationale,
                    invalidation_triggers=invalidation_triggers,
                    selected_option=selected_option,
                    scenarios=scenarios,
                    directions=directions,
                    assumptions=assumptions,
                    constraints=constraints,
                    principal_id=who,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def calculate_decision_sensitivity(
        decision_id: str,
        namespace: str | None = None,
        weights: dict[str, Any] | None = None,
        utilities: dict[str, dict[str, Any]] | None = None,
        scenarios: Sequence[Mapping[str, Any]] | None = None,
        directions: dict[str, str] | None = None,
        selected_option: str | None = None,
        invalidation_triggers: list[str] | None = None,
        revision: int | None = None,
    ) -> dict[str, Any]:
        """Compute Pareto frontier and sensitivity receipt for a decision."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "decision_support") as conn:
                return DecisionSupportStage(conn, initialize=True).calculate_sensitivity(
                    ns,
                    decision_id,
                    weights=weights,
                    utilities=utilities,
                    scenarios=scenarios,
                    directions=directions,
                    selected_option=selected_option,
                    invalidation_triggers=invalidation_triggers,
                    revision=revision,
                    principal_id=who,
                )

        return _run_stage(auth.READ, _work)

    @tool(writes=True)
    def revise_research_decision(
        decision_id: str,
        command_key: str,
        expected_revision: int,
        namespace: str | None = None,
        weights: dict[str, Any] | None = None,
        utilities: dict[str, dict[str, Any]] | None = None,
        rationale: str | None = None,
        selected_option: str | None = None,
        clear_selected_option: bool = False,
        invalidation_triggers: list[str] | None = None,
        scenarios: Sequence[Mapping[str, Any]] | None = None,
        directions: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Revise a decision matrix with CAS revision locking."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "decision_support") as conn:
                return DecisionSupportStage(conn, initialize=True).revise_decision(
                    ns,
                    decision_id,
                    command_key,
                    expected_revision=expected_revision,
                    weights=weights,
                    utilities=utilities,
                    rationale=rationale,
                    selected_option=selected_option,
                    clear_selected_option=clear_selected_option,
                    invalidation_triggers=invalidation_triggers,
                    scenarios=scenarios,
                    directions=directions,
                    principal_id=who,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def inspect_research_decision(
        decision_id: str,
        namespace: str | None = None,
        revision: int | None = None,
    ) -> dict[str, Any]:
        """Inspect a research decision and its sensitivity receipts."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "decision_support") as conn:
                return DecisionSupportStage(conn, initialize=True).inspect_decision(
                    ns, decision_id, revision=revision, principal_id=who
                )

        return _run_stage(auth.READ, _work)

    # --- Mode 6: Creation Tools (4) ---

    @tool(writes=True)
    def start_intake_creation(
        request_key: str,
        title: str,
        artifact_type: str,
        composition: Mapping[str, Any],
        namespace: str | None = None,
        bibliography: list[dict[str, Any]] | None = None,
        publication_authorized: bool = False,
    ) -> dict[str, Any]:
        """Start an intake creation project with validated composition blocks."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "creation") as conn:
                return CreationStage(conn, initialize=True).create_project(
                    ns,
                    request_key,
                    title=title,
                    artifact_type=artifact_type,
                    composition=composition,
                    bibliography=bibliography,
                    publication_authorized=publication_authorized,
                    principal_id=who,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool(writes=True)
    def command_intake_creation(
        project_id: str,
        expected_revision: int,
        composition: Mapping[str, Any],
        namespace: str | None = None,
        bibliography: list[dict[str, Any]] | None = None,
        publication_authorized: bool | None = None,
    ) -> dict[str, Any]:
        """Update an intake creation project composition with CAS revision checks."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "creation") as conn:
                return CreationStage(conn, initialize=True).update_composition(
                    ns,
                    project_id,
                    expected_revision=expected_revision,
                    composition=composition,
                    bibliography=bibliography,
                    publication_authorized=publication_authorized,
                    principal_id=who,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def export_intake_creation(
        project_id: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Export an intake creation project as markdown and signed manifest."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "creation") as conn:
                return CreationStage(conn, initialize=True).export_project(ns, project_id, principal_id=who)

        return _run_stage(auth.READ, _work)

    @tool()
    def inspect_intake_creation(
        project_id: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Inspect an intake creation project."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "creation") as conn:
                return CreationStage(conn, initialize=True).inspect_project(ns, project_id, principal_id=who)

        return _run_stage(auth.READ, _work)

    # --- Mode 7: Externalization Tools (6) ---

    @tool(writes=True)
    def promote_problem_playbook(
        problem_state: dict[str, Any],
        request_key: str,
        title: str,
        prerequisites: list[str],
        environment: str,
        steps: list[dict[str, Any]],
        verification: str,
        source_rationale: str,
        namespace: str | None = None,
        artifact_kind: str = "playbook",
        apply_pii_scrub: bool = False,
        site_zip: str | None = None,
        public_garden: bool = False,
        publication_authorized: bool = False,
    ) -> dict[str, Any]:
        """Promote a verified problem-solving state into a reusable playbook."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "externalization") as conn:
                return ExternalizationStage(conn, initialize=True).promote_problem(
                    ns,
                    problem_state,
                    request_key,
                    title=title,
                    prerequisites=prerequisites,
                    environment=environment,
                    steps=steps,
                    verification=verification,
                    source_rationale=source_rationale,
                    artifact_kind=artifact_kind,
                    apply_pii_scrub=apply_pii_scrub,
                    site_zip=site_zip,
                    public_garden=public_garden,
                    publication_authorized=publication_authorized,
                    principal_id=who,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool(writes=True)
    def revise_intake_playbook(
        playbook_id: str,
        request_key: str,
        title: str,
        prerequisites: list[str],
        environment: str,
        steps: list[dict[str, Any]],
        verification: str,
        source_rationale: str,
        namespace: str | None = None,
        artifact_kind: str = "playbook",
        apply_pii_scrub: bool = False,
        publication_authorized: bool = False,
    ) -> dict[str, Any]:
        """Record a new playbook revision from updated verified steps."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "externalization") as conn:
                stage = ExternalizationStage(conn, initialize=True)
                prior = stage.inspect_playbook(ns, playbook_id, principal_id=who)
                revised = stage.promote_work(
                    ns,
                    source_mode="externalization",
                    source_id=playbook_id,
                    source_revision=int(prior.get("revision", 1)),
                    request_key=request_key,
                    title=title,
                    prerequisites=prerequisites,
                    environment=environment,
                    steps=steps,
                    verification=verification,
                    source_rationale=source_rationale,
                    artifact_kind=artifact_kind,
                    apply_pii_scrub=apply_pii_scrub,
                    publication_authorized=publication_authorized,
                    principal_id=who,
                )
                return revised

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def inspect_intake_playbook(
        playbook_id: str,
        namespace: str | None = None,
        revision: int | None = None,
    ) -> dict[str, Any]:
        """Inspect a playbook and its revision history."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "externalization") as conn:
                return ExternalizationStage(conn, initialize=True).inspect_playbook(
                    ns, playbook_id, revision=revision, principal_id=who
                )

        return _run_stage(auth.READ, _work)

    @tool(writes=True)
    def start_guided_playbook_run(
        playbook_id: str,
        request_key: str,
        namespace: str | None = None,
        playbook_revision: int = 1,
    ) -> dict[str, Any]:
        """Start a guided playbook execution run tracked in the enclave DB."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "externalization") as conn:
                _guided_runs_db(conn)
                run_id = f"grun-{sha256_json({'ns': ns, 'pb': playbook_id, 'k': request_key})[:16]}"
                existing = conn.execute("SELECT * FROM guided_playbook_runs WHERE run_id = ?", (run_id,)).fetchone()
                if existing is not None:
                    return dict(zip(existing.keys(), existing, strict=True))
                ts = now_ms()
                conn.execute(
                    """
                    INSERT INTO guided_playbook_runs (
                        run_id, namespace, playbook_id, playbook_revision, owner,
                        status, revision, step_results_json, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, 'active', 1, '[]', ?, ?)
                    """,
                    (run_id, ns, playbook_id, playbook_revision, who, ts, ts),
                )
                return {
                    "run_id": run_id,
                    "namespace": ns,
                    "playbook_id": playbook_id,
                    "playbook_revision": playbook_revision,
                    "owner": who,
                    "status": "active",
                    "revision": 1,
                    "step_results": [],
                    "created_at_ms": ts,
                    "updated_at_ms": ts,
                }

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool(writes=True)
    def command_guided_playbook_run(
        run_id: str,
        expected_revision: int,
        action: str,
        namespace: str | None = None,
        step_results: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Advance, pause, complete, or discard a guided playbook run with CAS locking."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "externalization") as conn:
                _guided_runs_db(conn)
                row = conn.execute(
                    "SELECT * FROM guided_playbook_runs WHERE run_id = ? AND namespace = ?", (run_id, ns)
                ).fetchone()
                if row is None:
                    raise StageError("not_found", f"unknown guided run: {run_id}")
                cur_rev = int(row["revision"])
                if cur_rev != expected_revision:
                    raise StageError("conflict", f"expected revision {expected_revision}, got {cur_rev}")
                status_map = {
                    "step": "active",
                    "pause": "paused",
                    "resume": "active",
                    "complete": "completed",
                    "discard": "discarded",
                }
                if action not in status_map:
                    raise StageError("invalid_action", f"unsupported guided run action: {action}")
                next_status = status_map[action]
                next_steps = canonical_json(step_results if step_results is not None else [])
                ts = now_ms()
                conn.execute(
                    """
                    UPDATE guided_playbook_runs
                    SET status = ?, revision = ?, step_results_json = ?, updated_at_ms = ?
                    WHERE run_id = ? AND namespace = ?
                    """,
                    (next_status, cur_rev + 1, next_steps, ts, run_id, ns),
                )
                return {
                    "run_id": run_id,
                    "namespace": ns,
                    "playbook_id": row["playbook_id"],
                    "playbook_revision": int(row["playbook_revision"]),
                    "owner": row["owner"],
                    "status": next_status,
                    "revision": cur_rev + 1,
                    "step_results": step_results if step_results is not None else [],
                    "updated_at_ms": ts,
                    "actor": who,
                }

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def inspect_guided_playbook_run(
        run_id: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Inspect a guided playbook run or an externalization playbook run."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "externalization") as conn:
                _guided_runs_db(conn)
                row = conn.execute(
                    "SELECT * FROM guided_playbook_runs WHERE run_id = ? AND namespace = ?", (run_id, ns)
                ).fetchone()
                if row is not None:
                    return dict(zip(row.keys(), row, strict=True))
                return ExternalizationStage(conn, initialize=True).inspect_run(ns, run_id, principal_id=who)

        return _run_stage(auth.READ, _work)

    # --- Mode 8: Internalization & Practice Tools (9) ---

    @tool(writes=True)
    def create_practice_pack(
        request_key: str,
        title: str,
        cards: list[dict[str, Any]],
        namespace: str | None = None,
        intervals_days: Sequence[int] = (1, 3, 7, 14, 30),
    ) -> dict[str, Any]:
        """Create a spaced-repetition practice pack in the enclave."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "internalization") as conn:
                return PracticeStore(conn, initialize=True).create_pack(
                    ns,
                    request_key,
                    title,
                    cards,
                    principal_id=who,
                    scopes=_effective_scopes(),
                    intervals_days=intervals_days,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def inspect_practice_pack(
        pack_id: str,
        namespace: str | None = None,
        revision: int | None = None,
    ) -> dict[str, Any]:
        """Inspect a practice pack and its cards."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "internalization") as conn:
                return PracticeStore(conn, initialize=True).inspect_pack(
                    ns, pack_id, revision=revision, principal_id=who, scopes=_effective_scopes()
                )

        return _run_stage(auth.READ, _work)

    @tool(writes=True)
    def revise_practice_pack(
        pack_id: str,
        command_key: str,
        expected_revision: int,
        cards: list[dict[str, Any]],
        namespace: str | None = None,
        title: str | None = None,
        intervals_days: Sequence[int] | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        """Revise a practice pack with CAS revision locking."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "internalization") as conn:
                return PracticeStore(conn, initialize=True).revise_pack(
                    ns,
                    pack_id,
                    command_key,
                    expected_revision,
                    cards,
                    principal_id=who,
                    scopes=_effective_scopes(),
                    title=title,
                    intervals_days=intervals_days,
                    reason=reason,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def list_due_practice(
        namespace: str | None = None,
        as_of_ms: int | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List practice cards currently due for review."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "internalization") as conn:
                return PracticeStore(conn, initialize=True).due(
                    ns, principal_id=who, scopes=_effective_scopes(), as_of_ms=as_of_ms, limit=limit
                )

        return _run_stage(auth.READ, _work)

    @tool(writes=True)
    def start_practice_review(
        pack_id: str,
        card_id: str,
        request_key: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Start a practice review session for a card."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "internalization") as conn:
                return PracticeStore(conn, initialize=True).start_review(
                    ns, pack_id, card_id, request_key, principal_id=who, scopes=_effective_scopes()
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def inspect_practice_review(
        review_id: str,
        namespace: str | None = None,
        revision: int | None = None,
    ) -> dict[str, Any]:
        """Inspect a practice review session."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "internalization") as conn:
                return PracticeStore(conn, initialize=True).inspect_review(
                    ns, review_id, revision=revision, principal_id=who, scopes=_effective_scopes()
                )

        return _run_stage(auth.READ, _work)

    @tool(writes=True)
    def command_practice_review(
        review_id: str,
        command_key: str,
        expected_revision: int,
        action: str,
        payload: dict[str, Any],
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Apply a review command (hint, attempt, grade, complete) with CAS locking."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "internalization") as conn:
                return PracticeStore(conn, initialize=True).command_review(
                    ns,
                    review_id,
                    command_key,
                    expected_revision,
                    action,
                    payload,
                    principal_id=who,
                    scopes=_effective_scopes(),
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def export_practice_pack(
        pack_id: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Export a signed practice pack bundle."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "internalization") as conn:
                return PracticeStore(conn, initialize=True).export_pack(
                    ns, pack_id, principal_id=who, scopes=_effective_scopes()
                )

        return _run_stage(auth.READ, _work)

    @tool()
    def verify_practice_export(bundle: dict[str, Any]) -> dict[str, Any]:
        """Verify an exported practice pack bundle offline."""
        return _run_stage(auth.READ, lambda _: _verify_practice_export(bundle))

    # --- Mode 9: Iteration Tools (5) ---

    @tool(writes=True)
    def start_intake_iteration(
        session_id: str,
        target_id: str,
        base_content: Mapping[str, Any],
        stability_criteria: str,
        namespace: str | None = None,
        target_kind: str = "playbook",
        citations: list[dict[str, Any]] | None = None,
        drift_items: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Start an intake iteration loop against a target artifact."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "iteration") as conn:
                return IterationStore(conn, initialize=True).start(
                    ns,
                    session_id,
                    target_kind=target_kind,
                    target_id=target_id,
                    base_content=base_content,
                    stability_criteria=stability_criteria,
                    principal_id=who,
                    scopes=_effective_scopes(),
                    citations=citations,
                    drift_items=drift_items,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool(writes=True)
    def record_intake_iteration_outcome(
        session_id: str,
        command_key: str,
        expected_revision: int,
        outcome: str,
        namespace: str | None = None,
        drift_items: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Record an observed outcome in an intake iteration session."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "iteration") as conn:
                return IterationStore(conn, initialize=True).record_outcome(
                    ns,
                    session_id,
                    command_key,
                    expected_revision=expected_revision,
                    outcome=outcome,
                    principal_id=who,
                    scopes=_effective_scopes(),
                    drift_items=drift_items,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool(writes=True)
    def propose_intake_playbook_revision(
        session_id: str,
        command_key: str,
        expected_revision: int,
        proposed_content: Mapping[str, Any],
        rationale: str,
        namespace: str | None = None,
        citations: list[dict[str, Any]] | None = None,
        drift_items: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Propose a playbook revision from iteration evidence."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "iteration") as conn:
                return IterationStore(conn, initialize=True).propose(
                    ns,
                    session_id,
                    command_key,
                    expected_revision=expected_revision,
                    proposed_content=proposed_content,
                    rationale=rationale,
                    principal_id=who,
                    scopes=_effective_scopes(),
                    citations=citations,
                    drift_items=drift_items,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool(writes=True)
    def accept_intake_playbook_revision(
        session_id: str,
        command_key: str,
        expected_revision: int,
        namespace: str | None = None,
        citations: list[dict[str, Any]] | None = None,
        drift_items: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Accept a proposed playbook revision and refresh citation lock."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "iteration") as conn:
                return IterationStore(conn, initialize=True).accept(
                    ns,
                    session_id,
                    command_key,
                    expected_revision=expected_revision,
                    principal_id=who,
                    scopes=_effective_scopes(),
                    citations=citations,
                    drift_items=drift_items,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool(writes=True)
    def review_intake_iteration_stability(
        session_id: str,
        command_key: str,
        expected_revision: int,
        stable: bool,
        observation: str,
        namespace: str | None = None,
        citations: list[dict[str, Any]] | None = None,
        drift_items: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Review stability criteria and unresolved drift for an iteration session."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "iteration") as conn:
                return IterationStore(conn, initialize=True).review_stability(
                    ns,
                    session_id,
                    command_key,
                    expected_revision=expected_revision,
                    stable=stable,
                    observation=observation,
                    principal_id=who,
                    scopes=_effective_scopes(),
                    citations=citations,
                    drift_items=drift_items,
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    # --- Mode 10: Maintenance Tools (4) ---

    @tool(writes=True)
    def start_intake_maintenance(
        session_id: str,
        namespace: str | None = None,
        findings: list[dict[str, Any]] | None = None,
        inbox_queue_items: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Start an intake maintenance session in the enclave."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "maintenance") as conn:
                return MaintenanceStore(conn, initialize=True).start(
                    ns,
                    session_id,
                    findings=findings,
                    inbox_queue_items=inbox_queue_items,
                    principal_id=who,
                    scopes=_effective_scopes(),
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def scan_intake_maintenance(namespace: str | None = None) -> dict[str, Any]:
        """Scan enclave targets for maintenance findings."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "maintenance") as conn:
                return MaintenanceStore(conn, initialize=True).scan(ns, principal_id=who, scopes=_effective_scopes())

        return _run_stage(auth.READ, _work)

    @tool(writes=True)
    def record_maintenance_finding(
        session_id: str,
        command_key: str,
        expected_revision: int,
        finding_id: str,
        disposition: str,
        notes: str,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        """Record the disposition of a maintenance finding."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "maintenance") as conn:
                return MaintenanceStore(conn, initialize=True).record_finding(
                    ns,
                    session_id,
                    command_key,
                    expected_revision=expected_revision,
                    finding_id=finding_id,
                    disposition=disposition,
                    notes=notes,
                    principal_id=who,
                    scopes=_effective_scopes(),
                )

        return _run_stage((auth.INTAKE_WRITE, auth.REVIEW), _work)

    @tool()
    def assess_maintenance_health(
        session_id: str,
        namespace: str | None = None,
        noesis_doctor: Mapping[str, Any] | None = None,
        metron_doctor: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Assess overall maintenance health using doctor status inputs."""

        def _work(who: str) -> dict[str, Any]:
            ns = validate_namespace(namespace or DEFAULT_NAMESPACE)
            with _stage_db(ns, "maintenance") as conn:
                return MaintenanceStore(conn, initialize=True).assess_health(
                    ns,
                    session_id,
                    principal_id=who,
                    scopes=_effective_scopes(),
                    noesis_doctor=noesis_doctor,
                    metron_doctor=metron_doctor,
                )

        return _run_stage(auth.READ, _work)

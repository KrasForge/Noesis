"""Unified 10-mode Information Intake state machine backed by ``control_state.sqlite`` (NOESIS-3201).

Every unit of knowledge work runs inside an explicit Intake Session with a hard time box,
ADR-008 decimal pack routing, preflight readiness checks, child-session promotion lineage,
and mandatory per-mode exit artifact gates before completion.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..errors import NoesisError
from ..kb.text import sha256
from ..packs import Pack, Packs
from ..packs.decimal import (
    REPO_ROOT,
    is_decimal_selector_token,
    known_schedule_catalog,
    parse_decimal_selector,
)
from ..times import now, parse
from ..verifier import bundle as evidence_bundle

if TYPE_CHECKING:
    from . import Control

ROUTE_CONTRACT = "noesis-intake-route-v2"
PREFLIGHT_CONTRACT = "noesis-intake-preflight-v2"
SESSION_CONTRACT = "noesis-intake-session-v2"
HANDOFF_CONTRACT = "noesis-modulo-intake-handoff-v2"

INTAKE_TABLES = """
CREATE TABLE IF NOT EXISTS intake_sessions (
  session_id TEXT PRIMARY KEY,
  mode TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'paused', 'parked', 'completed', 'cancelled')),
  owner TEXT NOT NULL,
  intent TEXT NOT NULL,
  time_budget_min INTEGER NOT NULL,
  elapsed_min REAL NOT NULL,
  active_since TEXT,
  origin_session_id TEXT,
  decimal_packs TEXT NOT NULL,
  metadata TEXT NOT NULL,
  artifacts TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  revision INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS intake_sessions_status ON intake_sessions (status, mode, updated_at);
CREATE INDEX IF NOT EXISTS intake_sessions_origin ON intake_sessions (origin_session_id);
CREATE TABLE IF NOT EXISTS intake_events (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  at TEXT NOT NULL,
  detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS intake_events_session ON intake_events (session_id, sequence);
CREATE TRIGGER IF NOT EXISTS intake_events_stay BEFORE UPDATE ON intake_events
  BEGIN SELECT RAISE(ABORT, 'intake events never change'); END;
CREATE TRIGGER IF NOT EXISTS intake_events_remain BEFORE DELETE ON intake_events
  BEGIN SELECT RAISE(ABORT, 'intake events never change'); END;
"""


@dataclass(frozen=True)
class ModeSpec:
    """Canonical specification for one of the 10 Domain III v2.2 intake modes."""

    slug: str
    label: str
    default_minutes: int
    min_minutes: int
    max_minutes: int | None
    extendable: bool
    workflows: tuple[str, ...]
    default_depth: str
    default_toolset: tuple[str, ...]
    decimal_pack_routing: tuple[str, ...]
    required_scopes: tuple[str, ...]
    exit_contract: str
    modulo_hub: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "mode": self.slug,
            "label": self.label,
            "default_minutes": self.default_minutes,
            "min_minutes": self.min_minutes,
            "max_minutes": self.max_minutes,
            "extendable": self.extendable,
            "workflows": list(self.workflows),
            "default_depth": self.default_depth,
            "default_toolset": list(self.default_toolset),
            "decimal_pack_routing": list(self.decimal_pack_routing),
            "required_scopes": list(self.required_scopes),
            "exit_contract": self.exit_contract,
            "modulo_hub": self.modulo_hub,
        }


MODES: dict[str, ModeSpec] = {
    "awareness": ModeSpec(
        slug="awareness",
        label="Awareness",
        default_minutes=15,
        min_minutes=1,
        max_minutes=15,
        extendable=False,
        workflows=("/brief", "/sentinel"),
        default_depth="recon",
        default_toolset=(
            "noesis/list_monitor_alerts",
            "noesis/list_review_queue",
            "noesis/search_evidence",
            "noesis/manage_monitor",
        ),
        decimal_pack_routing=("d070_news_media", "d000..d999"),
        required_scopes=("knowledge:read",),
        exit_contract="Watermark cursor advanced; 0..3 items promoted; zero uncited summaries.",
        modulo_hub="Inbox",
    ),
    "exploration": ModeSpec(
        slug="exploration",
        label="Exploration",
        default_minutes=90,
        min_minutes=60,
        max_minutes=120,
        extendable=True,
        workflows=("/survey",),
        default_depth="recon",
        default_toolset=(
            "noesis/list_areas",
            "noesis/describe_area_schema",
            "noesis/search_evidence",
            "chora/layout_graph",
        ),
        decimal_pack_routing=("d010_bibliography",),
        required_scopes=("knowledge:read",),
        exit_contract="Concept/authority map, ADR-008 pack gap report, and explicit open_questions list.",
        modulo_hub="Knowledge",
    ),
    "deep_research": ModeSpec(
        slug="deep_research",
        label="Deep Research",
        default_minutes=120,
        min_minutes=30,
        max_minutes=None,
        extendable=True,
        workflows=("/research",),
        default_depth="deep",
        default_toolset=(
            "noesis/search_evidence",
            "noesis/verify_claim",
            "noesis/verify_quantitative_claim",
            "noesis/get_citation_span",
            "noesis/export_evidence_bundle",
        ),
        decimal_pack_routing=("d010_bibliography", "d330_economics_markets"),
        required_scopes=("knowledge:read",),
        exit_contract="Verified noesis-evidence-bundle-v1 with >=2 independent origins per high-confidence claim, counter-search logged, ABSTAIN ledger intact.",
        modulo_hub="Knowledge",
    ),
    "decision_support": ModeSpec(
        slug="decision_support",
        label="Decision Support",
        default_minutes=60,
        min_minutes=15,
        max_minutes=180,
        extendable=True,
        workflows=("/decide",),
        default_depth="deep",
        default_toolset=(
            "noesis/verify_claim",
            "noesis/verify_quantitative_claim",
            "noesis/query_area_tables",
            "sim/run_sweep",
            "logos/solve_cutset_or_frontier",
        ),
        decimal_pack_routing=("d330_economics_markets", "d340_law_jurisprudence"),
        required_scopes=("knowledge:read",),
        exit_contract="Trade-off matrix with intervals/Pareto frontier, selected option, and falsifiable invalidation triggers.",
        modulo_hub="Knowledge",
    ),
    "problem_solving": ModeSpec(
        slug="problem_solving",
        label="Problem-Solving",
        default_minutes=45,
        min_minutes=10,
        max_minutes=120,
        extendable=True,
        workflows=("/resolve", "/reconcile-claim"),
        default_depth="recon",
        default_toolset=(
            "noesis/search_evidence",
            "noesis/get_citation_span",
            "noesis/verify_claim",
            "noesis/diff_vintage",
            "capture/get_span",
        ),
        decimal_pack_routing=("d005_software_security", "d620_engineering"),
        required_scopes=("knowledge:read",),
        exit_contract="Exact diagnostic span (locator.v1) or minimum discriminating experiment resolving the blocker.",
        modulo_hub="Knowledge",
    ),
    "creation": ModeSpec(
        slug="creation",
        label="Creation",
        default_minutes=120,
        min_minutes=30,
        max_minutes=240,
        extendable=True,
        workflows=("/compose-dossier",),
        default_depth="deep",
        default_toolset=(
            "compose/inspect_outline",
            "compose/patch_block",
            "compose/audit_citations",
            "noesis/verify_claim",
            "noesis/export_evidence_bundle",
        ),
        decimal_pack_routing=("d010_bibliography",),
        required_scopes=("knowledge:read",),
        exit_contract="Canonical composition.v1 manuscript separating cited_fact/quote/derived_figure from author_thesis.",
        modulo_hub="Knowledge",
    ),
    "externalization": ModeSpec(
        slug="externalization",
        label="Externalization",
        default_minutes=60,
        min_minutes=15,
        max_minutes=180,
        extendable=True,
        workflows=("/publish-release",),
        default_depth="recon",
        default_toolset=(
            "compose/audit_citations",
            "compose/render_preview",
            "compose/stage_publication",
            "modulo/stage_draft",
        ),
        decimal_pack_routing=("d010_bibliography",),
        required_scopes=("knowledge:read",),
        exit_contract="Double-built bit-reproducible release bundle or PII-scrubbed Public garden site.zip.",
        modulo_hub="Knowledge",
    ),
    "internalization": ModeSpec(
        slug="internalization",
        label="Internalization",
        default_minutes=30,
        min_minutes=10,
        max_minutes=90,
        extendable=True,
        workflows=("/internalize",),
        default_depth="recon",
        default_toolset=(
            "noesis/get_citation_span",
            "noesis/export_evidence_bundle",
            "modulo/stage_draft",
        ),
        decimal_pack_routing=("d490_languages",),
        required_scopes=("knowledge:read",),
        exit_contract="Artifact-linked Askesis FSRS spaced-repetition cards (+ optional Brier forecasts).",
        modulo_hub="Knowledge",
    ),
    "iteration": ModeSpec(
        slug="iteration",
        label="Iteration",
        default_minutes=45,
        min_minutes=15,
        max_minutes=120,
        extendable=True,
        workflows=("/audit-drift",),
        default_depth="recon",
        default_toolset=(
            "noesis/diff_vintage",
            "noesis/verify_claim",
            "compose/audit_citations",
        ),
        decimal_pack_routing=("d010_bibliography",),
        required_scopes=("knowledge:read",),
        exit_contract="Semantic diff and refreshed citations.lock.json resolving all drifted or retracted citations.",
        modulo_hub="Inbox",
    ),
    "maintenance": ModeSpec(
        slug="maintenance",
        label="Maintenance",
        default_minutes=45,
        min_minutes=30,
        max_minutes=60,
        extendable=True,
        workflows=("/curate-kb", "/onboard-pack", "/backfill"),
        default_depth="deep",
        default_toolset=(
            "noesis/list_review_queue",
            "noesis/resolve_review_item",
            "noesis/run_entity_match",
            "noesis/list_monitor_alerts",
        ),
        decimal_pack_routing=("d000..d999",),
        required_scopes=("knowledge:read", "knowledge:reviews:write"),
        exit_contract="Modulo Inbox review queues cleared and noesis/metron doctor exit 0.",
        modulo_hub="Inbox",
    ),
}

MODE_SLUGS: tuple[str, ...] = tuple(MODES)
_MODE_ALIASES: dict[str, str] = {
    **{slug: slug for slug in MODES},
    **{spec.label.casefold(): slug for slug, spec in MODES.items()},
    **{slug.replace("_", "-"): slug for slug in MODES},
    **{slug.replace("_", " "): slug for slug in MODES},
}

_COMPOSITION_KINDS = frozenset({"cited_fact", "quote", "derived_figure", "author_thesis", "open_question"})
_EVIDENCE_KINDS = frozenset({"cited_fact", "quote", "derived_figure"})
_PERMISSIVE_LICENSE_RE = re.compile(
    r"(?i)\b(cc0|cc[\s-]*by|mit|apache|bsd|public domain|open government|ogl|dl-de|data licence germany|eurostat|odc-by|isc|unlicense)\b"
)

# Deterministic priority rules for route_intake_mode:
# 1. Broken circuit / failed watch / quarantined pack -> maintenance
# 2. Drifted citation / retracted source / source drift -> iteration
# 3. Concrete anomaly / blocked build / discrepancy -> problem_solving
# 4. Explicit choice among options -> decision_support
# 5. Broad horizon / briefing / sentinel -> awareness
# 6. Targeted empirical question vs unfamiliar domain -> deep_research vs exploration
# 7. Creation / externalization / internalization
_SIGNAL_PRIORITY: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "maintenance",
        "broken_circuit_or_failed_watch",
        (
            "broken_circuit",
            "circuit_tripped",
            "failed_watch",
            "quarantined_pack",
            "entity_match_queue",
            "onboard_pack",
            "backfill",
            "curate_kb",
            "maintenance",
        ),
    ),
    (
        "iteration",
        "drifted_citation_or_retraction",
        (
            "drifted_citation",
            "citation_drift",
            "source_drift",
            "retracted_source",
            "silent_edit",
            "audit_drift",
            "revise_dossier",
            "iterating",
        ),
    ),
    (
        "problem_solving",
        "anomaly_or_blocked_build",
        (
            "concrete_anomaly",
            "blocked_build",
            "urgent_or_broken",
            "technical_failure",
            "discrepancy",
            "reconcile_claim",
            "root_cause",
        ),
    ),
    (
        "decision_support",
        "explicit_choice_among_options",
        (
            "explicit_choice",
            "decision_needed",
            "compare_options",
            "tradeoff",
            "pareto",
        ),
    ),
    (
        "awareness",
        "broad_horizon_or_briefing",
        (
            "broad_horizon",
            "morning_briefing",
            "staying_current",
            "watch_digest",
            "sentinel",
        ),
    ),
    (
        "exploration",
        "unfamiliar_domain_survey",
        (
            "unfamiliar_domain",
            "curiosity_only",
            "survey_topic",
            "map_field",
        ),
    ),
    (
        "deep_research",
        "targeted_empirical_question",
        (
            "targeted_empirical_question",
            "systematic_understanding",
            "adversarial_research",
            "falsify_hypothesis",
            "primary_evidence",
        ),
    ),
    (
        "creation",
        "compose_structured_argument",
        (
            "creating",
            "compose_dossier",
            "draft_manuscript",
            "new_thesis",
        ),
    ),
    (
        "externalization",
        "publish_or_export_deliverable",
        (
            "externalize",
            "publish_release",
            "public_garden",
            "zero_leak_export",
        ),
    ),
    (
        "internalization",
        "spaced_repetition_or_memory",
        (
            "internalize",
            "fsrs_cards",
            "spaced_repetition",
            "brier_forecast",
        ),
    ),
)

_PROMPT_PRIORITY: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "maintenance",
        "maintenance_keywords",
        re.compile(
            r"(?i)\b(circuit[\s_-]*tripped|broken\s+circuit|failed\s+watch|quarantined?\s+pack|"
            r"curate[\s_-]*kb|onboard[\s_-]*pack|backfill|entity[\s_-]*match\s+queue|"
            r"noesis\s+doctor|metron\s+doctor|repair\s+pack|maintenance)\b"
        ),
    ),
    (
        "iteration",
        "iteration_keywords",
        re.compile(
            r"(?i)\b(drifted?\s+citation|citation[\s_-]*lock|citations\.lock|silent\s+edit|"
            r"source\s+drift|audit[\s_-]*drift|retracted?\s+(source|paper|doi)|"
            r"revise\s+(the\s+)?(dossier|thesis|manuscript|model)|peer\s+critique)\b"
        ),
    ),
    (
        "problem_solving",
        "problem_solving_keywords",
        re.compile(
            r"(?i)\b(blocked\s+build|build\s+(is\s+)?fail(ed|ing)|concrete\s+anomaly|anomaly|"
            r"root\s+cause|unblock|bug|stack\s*trace|discrepancy|reconcile[\s_-]*claim|"
            r"spec(ification)?\s+ambiguity|datasheet|troubleshoot|broken)\b"
        ),
    ),
    (
        "decision_support",
        "decision_support_keywords",
        re.compile(
            r"(?i)\b(decide|decision|choose\s+between|trade[\s-]*off|pareto|cutset|"
            r"compare\s+(options|alternatives)|which\s+option|option\s+[ab12]\s+(vs\.?|or)\s+option)\b"
        ),
    ),
    (
        "awareness",
        "awareness_keywords",
        re.compile(
            r"(?i)\b(brief(ing)?|morning\s+(check|digest|orientation|scan)|evening\s+orientation|"
            r"horizon\s+(check|scan)|sentinel|what\s+changed|active\s+watches|stay\s+current|delta\s+digest)\b"
        ),
    ),
    (
        "exploration",
        "exploration_keywords",
        re.compile(
            r"(?i)\b(survey|unfamiliar\s+(domain|field|topic)|map\s+(the\s+)?(field|terminology|landscape)|"
            r"explore|overview\s+of|orientation\s+to|key\s+institutions|open\s+controversies)\b"
        ),
    ),
    (
        "deep_research",
        "deep_research_keywords",
        re.compile(
            r"(?i)\b(deep\s+research|primary\s+(sources?|origins?|evidence)|falsif(y|iable)|"
            r"empirical\s+(question|evidence|study)|verify\s+claim|evidence\s+bundle|"
            r"counter[\s-]*evidence|investigate\s+whether|settle\s+whether)\b"
        ),
    ),
    (
        "creation",
        "creation_keywords",
        re.compile(
            r"(?i)\b(compose[\s_-]*dossier|composition\.v1|draft\s+(a\s+)?(dossier|manuscript|argument|paper)|"
            r"author[\s_-]*thesis|synthesize\s+into\s+a\s+(dossier|manuscript|document))\b"
        ),
    ),
    (
        "externalization",
        "externalization_keywords",
        re.compile(
            r"(?i)\b(publish[\s_-]*release|externaliz(e|ation)|public\s+garden|site\.zip|"
            r"zero[\s-]*leak|reproducible\s+(pdf|html|deck|release)|scrub\s+pii)\b"
        ),
    ),
    (
        "internalization",
        "internalization_keywords",
        re.compile(
            r"(?i)\b(internaliz(e|ation)|fsrs|spaced[\s-]*repetition|flashcards?|askesis|"
            r"brier[\s-]*score|memoriz(e|ation)|retention\s+drills?)\b"
        ),
    ),
)


def normalize_mode(mode: str) -> str:
    """Normalize a mode slug or display label into its canonical snake_case slug."""
    if not isinstance(mode, str) or not mode.strip():
        raise NoesisError("invalid_mode", f"mode must be one of: {', '.join(MODE_SLUGS)}")
    key = mode.strip().casefold()
    resolved = _MODE_ALIASES.get(key)
    if resolved is None:
        raise NoesisError("invalid_mode", f"unknown intake mode {mode!r}; expected one of: {', '.join(MODE_SLUGS)}")
    return resolved


def _json_dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _extract_decimal_tokens(text: str) -> list[str]:
    return sorted(set(re.findall(r"\bd[0-9]{3}(?:_[a-z][a-z0-9_]*)?\b", text)))


def route_intake_mode(
    prompt_or_signals: str | Mapping[str, Any] | None = None,
    *,
    signals: Mapping[str, Any] | None = None,
    override: str | None = None,
    decimal_packs: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Deterministically route a prompt or structured signals to one of the 10 intake modes."""
    prompt_text = ""
    merged_signals: dict[str, Any] = {}
    if isinstance(prompt_or_signals, str):
        prompt_text = prompt_or_signals.strip()
    elif isinstance(prompt_or_signals, Mapping):
        merged_signals.update(prompt_or_signals)
    elif prompt_or_signals is not None:
        raise NoesisError("invalid_route", "prompt_or_signals must be a string, a mapping of signals, or None")

    if signals is not None:
        if not isinstance(signals, Mapping):
            raise NoesisError("invalid_route", "signals must be a JSON object")
        merged_signals.update(signals)

    if isinstance(merged_signals.get("prompt"), str) and not prompt_text:
        prompt_text = str(merged_signals["prompt"]).strip()

    chosen_override = normalize_mode(override) if override is not None else None

    matched_modes: list[tuple[str, str]] = []
    # 1. Evaluate structured signals in deterministic priority order.
    for mode_slug, reason_label, keys in _SIGNAL_PRIORITY:
        for key in keys:
            if merged_signals.get(key) is True or (
                isinstance(merged_signals.get(key), int | float) and merged_signals[key] > 0
            ):
                matched_modes.append((mode_slug, f"signal:{key} ({reason_label})"))
                break

    # 2. Evaluate prompt text in deterministic priority order if no higher-priority signal already decided,
    #    and record all matching reasons for auditability.
    if prompt_text:
        for mode_slug, reason_label, pattern in _PROMPT_PRIORITY:
            if pattern.search(prompt_text):
                matched_modes.append((mode_slug, f"prompt:{reason_label}"))

    # Priority ordering across all matched candidates follows the fixed Domain III v2.2 priority table.
    priority_rank = {mode_slug: idx for idx, (mode_slug, _, _) in enumerate(_SIGNAL_PRIORITY)}
    if matched_modes:
        matched_modes.sort(key=lambda item: priority_rank[item[0]])
        suggested = matched_modes[0][0]
    else:
        suggested = "awareness"

    final_mode = chosen_override or suggested
    spec = MODES[final_mode]
    inferred_packs = list(decimal_packs) if decimal_packs is not None else _extract_decimal_tokens(prompt_text)
    if not inferred_packs:
        inferred_packs = list(spec.decimal_pack_routing)

    return {
        "contract": ROUTE_CONTRACT,
        "mode": final_mode,
        "suggested_mode": suggested,
        "overridden": chosen_override is not None,
        "matched_signals": [reason for _, reason in matched_modes],
        "recommended_decimal_packs": inferred_packs,
        "mode_spec": spec.as_dict(),
    }


def _load_license_state(packs_root: Path | None) -> dict[str, bool]:
    """Read optional ``evidence/licenses.json`` acceptance registry if present."""
    if packs_root is None:
        return {}
    candidates = [
        packs_root / "evidence" / "licenses.json",
        packs_root / "evidence" / "license_acceptances.json",
    ]
    state: dict[str, bool] = {}
    for path in candidates:
        if not path.is_file():
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(raw, Mapping):
            entries = raw.get("accepted") if isinstance(raw.get("accepted"), Mapping) else raw
            if isinstance(entries, Mapping):
                for key, val in entries.items():
                    if isinstance(val, bool):
                        state[str(key)] = val
                    elif isinstance(val, Mapping) and isinstance(val.get("accepted"), bool):
                        state[str(key)] = bool(val["accepted"])
    return state


def _check_pack_licenses(
    matched_packs: Sequence[Pack],
    packs_root: Path | None,
    licenses_accepted: Sequence[str] | Mapping[str, bool] | None,
) -> list[dict[str, Any]]:
    """Return any ``license_not_accepted`` blockers for matched packs."""
    accepted_map = _load_license_state(packs_root)
    if isinstance(licenses_accepted, Mapping):
        for k, v in licenses_accepted.items():
            accepted_map[str(k)] = bool(v)
    elif licenses_accepted is not None:
        for item in licenses_accepted:
            accepted_map[str(item)] = True

    issues: list[dict[str, Any]] = []
    for pack in matched_packs:
        # Explicit pack-level license rejection in registry or per-pack evidence/license.json.
        if accepted_map.get(pack.area) is False or (pack.decimal_id and accepted_map.get(pack.decimal_id) is False):
            issues.append(
                {
                    "code": "license_not_accepted",
                    "area": pack.area,
                    "detail": f"license for pack {pack.area!r} has not been accepted",
                }
            )
            continue

        if packs_root is not None:
            per_pack_license = packs_root / "areas" / pack.area / "evidence" / "license.json"
            if per_pack_license.is_file():
                try:
                    raw = json.loads(per_pack_license.read_text(encoding="utf-8"))
                    if isinstance(raw, Mapping) and raw.get("accepted") is False:
                        issues.append(
                            {
                                "code": "license_not_accepted",
                                "area": pack.area,
                                "detail": f"{pack.area}/evidence/license.json marks license as not accepted",
                            }
                        )
                        continue
                except (OSError, json.JSONDecodeError):
                    issues.append(
                        {
                            "code": "license_not_accepted",
                            "area": pack.area,
                            "detail": f"{pack.area}/evidence/license.json is unreadable",
                        }
                    )
                    continue

        if pack.gate in {"person_research", "osint_gated", "restricted", "licensed", "approval_required"} and not (
            accepted_map.get(pack.area) is True or (pack.decimal_id and accepted_map.get(pack.decimal_id))
        ):
            issues.append(
                {
                    "code": "license_not_accepted",
                    "area": pack.area,
                    "detail": f"pack {pack.area!r} has gate={pack.gate!r} and requires explicit license acceptance",
                }
            )

        for provider in pack.providers:
            if accepted_map.get(provider.id) is False:
                issues.append(
                    {
                        "code": "license_not_accepted",
                        "area": pack.area,
                        "provider": provider.id,
                        "detail": f"provider {provider.id!r} license explicitly unaccepted",
                    }
                )
                continue
            if provider.evidence_doc and packs_root is not None:
                doc_candidates = [
                    packs_root / provider.evidence_doc,
                    packs_root / "areas" / pack.area / provider.evidence_doc,
                    packs_root / "evidence" / provider.evidence_doc,
                ]
                if not any(candidate.is_file() for candidate in doc_candidates):
                    issues.append(
                        {
                            "code": "license_not_accepted",
                            "area": pack.area,
                            "provider": provider.id,
                            "evidence_doc": provider.evidence_doc,
                            "detail": f"missing license evidence document {provider.evidence_doc!r} for provider {provider.id!r}",
                        }
                    )
                    continue
            if (
                provider.license
                and not _PERMISSIVE_LICENSE_RE.search(provider.license)
                and accepted_map.get(provider.id) is not True
                and accepted_map.get(pack.area) is not True
                and not provider.evidence_doc
            ):
                issues.append(
                    {
                        "code": "license_not_accepted",
                        "area": pack.area,
                        "provider": provider.id,
                        "license": provider.license,
                        "detail": f"non-permissive license {provider.license!r} on {provider.id!r} requires acceptance",
                    }
                )
    return issues


def _check_metron_freshness(
    metron_root: Path | None,
    datasets: Sequence[str],
    *,
    max_age_hours: float | None,
    now_iso: str,
) -> dict[str, Any]:
    if metron_root is None:
        return {"status": "unconfigured", "checked": 0, "stale": [], "missing": [], "snapshots": {}}
    if not metron_root.is_dir():
        return {
            "status": "missing_root",
            "checked": 0,
            "stale": [],
            "missing": [str(metron_root)],
            "snapshots": {},
        }

    assets: list[str] = list(datasets)
    if not assets:
        assets = sorted(p.name for p in metron_root.iterdir() if p.is_dir() and (p / "current_manifest.json").is_file())

    now_dt = datetime.fromisoformat(parse(now_iso))
    stale: list[dict[str, Any]] = []
    missing: list[str] = []
    snapshots: dict[str, Any] = {}
    for asset in assets:
        manifest_path = metron_root / asset / "current_manifest.json"
        if not manifest_path.is_file():
            missing.append(asset)
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            current_id = manifest.get("current")
            history = manifest.get("history") or []
            entry = next((h for h in history if h.get("snapshot_id") == current_id), history[-1] if history else None)
            if not isinstance(entry, Mapping) or not entry.get("recorded_at"):
                missing.append(asset)
                continue
            recorded_at = parse(str(entry["recorded_at"]))
            recorded_dt = datetime.fromisoformat(recorded_at)
            age_hours = max(0.0, (now_dt - recorded_dt).total_seconds() / 3600.0)
            info = {
                "snapshot_id": str(entry.get("snapshot_id", "")),
                "recorded_at": recorded_at,
                "age_hours": round(age_hours, 2),
                "rows": entry.get("rows"),
            }
            snapshots[asset] = info
            if max_age_hours is not None and age_hours > max_age_hours:
                stale.append({"asset": asset, **info, "max_age_hours": max_age_hours})
        except (OSError, json.JSONDecodeError, ValueError, NoesisError):
            missing.append(asset)

    status = "stale" if stale else "missing" if missing else "fresh" if snapshots else "empty"
    return {
        "status": status,
        "checked": len(assets),
        "stale": stale,
        "missing": missing,
        "snapshots": snapshots,
    }


def preflight_intake_mode(
    mode: str,
    *,
    decimal_packs: Sequence[str] | None = None,
    metron_root: Path | str | None = None,
    packs_root: Path | str | None = None,
    packs: Packs | None = None,
    token_scopes: Iterable[str] | None = None,
    max_metron_age_hours: float | None = None,
    licenses_accepted: Sequence[str] | Mapping[str, bool] | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    """Verify ADR-008 decimal packs, license acceptances, Metron freshness, and token scopes before starting."""
    mode_slug = normalize_mode(mode)
    spec = MODES[mode_slug]
    blockers: list[dict[str, Any]] = []
    warnings: list[str] = []

    resolved_packs_root = Path(packs_root) if packs_root is not None else (packs.root if packs is not None else None)
    resolved_metron_root = Path(metron_root) if metron_root is not None else None
    requested = list(decimal_packs) if decimal_packs is not None else []

    # 1. ADR-008 decimal pack availability against packs/taxonomy.json and areas/
    roots_for_catalog: tuple[Path, ...] = (
        (resolved_packs_root, REPO_ROOT) if resolved_packs_root is not None else (REPO_ROOT,)
    )
    known_codes, known_ids = known_schedule_catalog(roots_for_catalog)

    loaded_packs: dict[str, Pack] = {}
    if packs is not None:
        loaded_packs = packs.all()
    elif resolved_packs_root is not None and resolved_packs_root.is_dir():
        loaded_packs = Packs(resolved_packs_root, "all", locked=False).all()

    matched_packs: list[Pack] = []
    available_areas: list[str] = []
    missing_packs: list[str] = []
    quarantined_packs: list[dict[str, Any]] = []
    disabled_packs: list[str] = []

    for token in requested:
        raw = token.strip()
        if not raw:
            continue
        if is_decimal_selector_token(raw):
            try:
                selector = parse_decimal_selector(raw)
            except ValueError as error:
                missing_packs.append(raw)
                blockers.append({"code": "invalid_decimal_pack", "token": raw, "detail": str(error)})
                continue
            hits = [p for p in loaded_packs.values() if selector.matches_meta(p.decimal_meta)]
            if hits:
                for p in hits:
                    if p not in matched_packs:
                        matched_packs.append(p)
            else:
                # Check if known in taxonomy even when no local area pack is mounted
                in_taxonomy = (
                    (selector.exact in known_ids)
                    if selector.kind == "exact_id"
                    else any(selector.matches_code(c) for c in known_codes)
                    or any(selector.matches_decimal_id(did) for did in known_ids)
                )
                if not in_taxonomy:
                    missing_packs.append(raw)
                    blockers.append(
                        {
                            "code": "missing_decimal_pack",
                            "token": raw,
                            "detail": f"decimal pack selector {raw!r} not found in taxonomy or packs_root",
                        }
                    )
                elif resolved_packs_root is not None:
                    missing_packs.append(raw)
                    warnings.append(f"decimal selector {raw!r} is in taxonomy but has no mounted pack under packs_root")
        else:
            area_key = raw.replace("-", "_")
            found = loaded_packs.get(area_key)
            if found is None:
                missing_packs.append(raw)
                blockers.append(
                    {
                        "code": "missing_decimal_pack",
                        "token": raw,
                        "detail": f"pack area {raw!r} is not available",
                    }
                )
            elif found not in matched_packs:
                matched_packs.append(found)

    for pack in matched_packs:
        if pack.status == "quarantined":
            quarantined_packs.append({"area": pack.area, "problem": pack.problem})
            blockers.append(
                {
                    "code": "quarantined_pack",
                    "area": pack.area,
                    "detail": pack.problem or "pack is quarantined",
                }
            )
        elif pack.status == "available":
            disabled_packs.append(pack.area)
            warnings.append(f"pack {pack.area!r} is present but switched off in NOESIS_AREAS")
        else:
            available_areas.append(pack.area)

    # 2. License acceptance check
    license_blockers = _check_pack_licenses(matched_packs, resolved_packs_root, licenses_accepted)
    blockers.extend(license_blockers)

    # 3. Metron snapshot freshness check
    dataset_assets = [ds.asset for p in matched_packs if p.status == "active" for ds in p.datasets.values()]
    metron_check = _check_metron_freshness(
        resolved_metron_root,
        dataset_assets,
        max_age_hours=max_metron_age_hours,
        now_iso=now_iso or now(),
    )
    if metron_check["status"] == "stale":
        for stale_item in metron_check["stale"]:
            blockers.append(
                {
                    "code": "stale_metron_snapshot",
                    "asset": stale_item["asset"],
                    "age_hours": stale_item["age_hours"],
                    "max_age_hours": stale_item["max_age_hours"],
                    "detail": f"Metron snapshot for {stale_item['asset']!r} is {stale_item['age_hours']}h old",
                }
            )
    elif metron_check["status"] == "missing_root":
        blockers.append(
            {
                "code": "missing_metron_root",
                "detail": f"Metron root {resolved_metron_root} does not exist",
            }
        )
    elif metron_check["missing"]:
        warnings.append(f"Metron snapshots not yet published for: {', '.join(metron_check['missing'])}")

    # 4. Token scope check
    required_scopes = list(spec.required_scopes)
    missing_scopes: list[str] = []
    if token_scopes is not None:
        granted = set(token_scopes)
        missing_scopes = [scope for scope in required_scopes if scope not in granted]
        for scope in missing_scopes:
            blockers.append(
                {
                    "code": "missing_scope",
                    "scope": scope,
                    "detail": f"mode {mode_slug!r} requires token scope {scope!r}",
                }
            )

    return {
        "contract": PREFLIGHT_CONTRACT,
        "mode": mode_slug,
        "ready": not blockers,
        "blockers": blockers,
        "warnings": warnings,
        "checks": {
            "decimal_packs": {
                "requested": requested,
                "available": sorted(available_areas),
                "disabled": sorted(disabled_packs),
                "quarantined": quarantined_packs,
                "missing": missing_packs,
            },
            "licenses": {
                "ok": not license_blockers,
                "unaccepted": license_blockers,
            },
            "metron": metron_check,
            "scopes": {
                "required": required_scopes,
                "missing": missing_scopes,
                "ok": not missing_scopes,
            },
        },
        "mode_spec": spec.as_dict(),
    }


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _nonempty_seq(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, str | bytes) and len(value) > 0


def validate_exit_artifact(mode: str, artifact: Mapping[str, Any] | None) -> list[str]:
    """Validate mandatory per-mode exit artifact requirements; returns unmet check codes."""
    mode_slug = normalize_mode(mode)
    if not isinstance(artifact, Mapping) or not artifact:
        return [f"missing_exit_artifact:{mode_slug}"]

    unmet: list[str] = []

    if mode_slug == "awareness":
        watermark_ok = artifact.get("watermark_advanced") is True or _nonempty_str(
            artifact.get("watermark_cursor") or artifact.get("watermark")
        )
        if not watermark_ok:
            unmet.append("awareness:watermark_not_advanced")
        promoted = artifact.get("promoted_items", [])
        if not isinstance(promoted, list) or len(promoted) > 3:
            unmet.append("awareness:promoted_items_must_be_0_to_3")
        uncited = artifact.get("uncited_summaries", 0)
        if (
            (isinstance(uncited, bool) and uncited)
            or (isinstance(uncited, int | float) and uncited > 0)
            or (isinstance(uncited, list) and len(uncited) > 0)
        ):
            unmet.append("awareness:uncited_summaries_forbidden")

    elif mode_slug == "exploration":
        if not (artifact.get("concept_map") or artifact.get("authority_map") or artifact.get("choravp1_map")):
            unmet.append("exploration:missing_concept_or_authority_map")
        if not artifact.get("pack_gap_report"):
            unmet.append("exploration:missing_pack_gap_report")
        if not _nonempty_seq(artifact.get("open_questions")):
            unmet.append("exploration:missing_open_questions")

    elif mode_slug == "deep_research":
        raw_bundle = artifact.get("evidence_bundle") or artifact.get("bundle")
        if raw_bundle is None and artifact.get("schema") in {"noesis.evidence-bundle-v1", "noesis-evidence-bundle-v1"}:
            raw_bundle = artifact

        bundle_verified = False
        abstain_ledger_ok = artifact.get("abstain_ledger_intact") is True

        if isinstance(raw_bundle, Mapping):
            schema = raw_bundle.get("schema")
            if schema == "noesis.evidence-bundle-v1" and "bundle_sha256" in raw_bundle:
                try:
                    verified = evidence_bundle.verify(dict(raw_bundle))
                    bundle_verified = bool(verified.get("valid"))
                except NoesisError:
                    unmet.append("deep_research:invalid_evidence_bundle")
                answer = raw_bundle.get("answer")
                if isinstance(answer, Mapping):
                    if answer.get("verdict") == "SUPPORTED" and int(answer.get("effective_origins", 0)) < 2:
                        unmet.append("deep_research:high_confidence_claim_needs_2_independent_origins")
                    ledger = answer.get("ledger")
                    if (
                        isinstance(ledger, Mapping)
                        and {"contradictions", "missing", "undecided"} <= set(ledger)
                        and artifact.get("abstain_ledger_intact") is not False
                    ):
                        abstain_ledger_ok = True
            elif schema in {"noesis-evidence-bundle-v1", "noesis.evidence-bundle-v1"}:
                bundle_verified = True
                claims = raw_bundle.get("claims")
                if isinstance(claims, list) and claims:
                    for idx, claim in enumerate(claims):
                        if not isinstance(claim, Mapping):
                            continue
                        is_high = claim.get("confidence") == "high" or claim.get("verdict") == "SUPPORTED"
                        origins = claim.get("independent_hosts")
                        if origins is None:
                            origins = claim.get("effective_origins")
                        if origins is None and isinstance(claim.get("hosts"), list):
                            origins = len(set(claim["hosts"]))
                        if is_high and (not isinstance(origins, int) or origins < 2):
                            unmet.append(f"deep_research:claim_{idx}_needs_2_independent_origins")
                elif raw_bundle.get("verdict") == "SUPPORTED":
                    origins = raw_bundle.get("effective_origins", raw_bundle.get("independent_hosts", 0))
                    if not isinstance(origins, int) or origins < 2:
                        unmet.append("deep_research:high_confidence_claim_needs_2_independent_origins")
                if isinstance(raw_bundle.get("abstain_ledger"), Mapping | list) or isinstance(
                    raw_bundle.get("ledger"), Mapping
                ):
                    abstain_ledger_ok = abstain_ledger_ok or artifact.get("abstain_ledger_intact") is not False
            else:
                unmet.append("deep_research:bundle_must_be_noesis_evidence_bundle_v1")
        else:
            unmet.append("deep_research:missing_evidence_bundle")

        if (
            not bundle_verified
            and "deep_research:missing_evidence_bundle" not in unmet
            and "deep_research:invalid_evidence_bundle" not in unmet
            and "deep_research:bundle_must_be_noesis_evidence_bundle_v1" not in unmet
        ):
            unmet.append("deep_research:evidence_bundle_not_verified")

        counter_ok = (
            artifact.get("counter_search_logged") is True
            or _nonempty_seq(artifact.get("counter_queries"))
            or bool(artifact.get("counter_search"))
        )
        if not counter_ok:
            unmet.append("deep_research:counter_search_not_logged")

        if artifact.get("abstain_ledger_intact") is False or not abstain_ledger_ok:
            unmet.append("deep_research:abstain_ledger_not_intact")

    elif mode_slug == "decision_support":
        matrix = artifact.get("tradeoff_matrix")
        options = artifact.get("options")
        has_matrix = bool(matrix) or (
            isinstance(options, list) and len(options) >= 2 and bool(artifact.get("criteria"))
        )
        if not has_matrix:
            unmet.append("decision_support:missing_tradeoff_matrix")
        if not (
            _nonempty_str(artifact.get("selected_option")) or artifact.get("pareto_frontier") or artifact.get("cutset")
        ):
            unmet.append("decision_support:missing_selected_option_or_frontier")
        if not _nonempty_seq(artifact.get("invalidation_triggers")):
            unmet.append("decision_support:missing_invalidation_triggers")

    elif mode_slug == "problem_solving":
        has_diag = bool(artifact.get("diagnostic_span")) or bool(artifact.get("discriminating_experiment"))
        if not has_diag:
            unmet.append("problem_solving:missing_diagnostic_span_or_experiment")
        if not (artifact.get("blocker_resolved") is True or artifact.get("verified") is True):
            unmet.append("problem_solving:blocker_not_verified_resolved")

    elif mode_slug == "creation":
        comp = artifact.get("composition") if isinstance(artifact.get("composition"), Mapping) else artifact
        blocks = comp.get("blocks") if isinstance(comp, Mapping) else None
        if not _nonempty_seq(blocks):
            unmet.append("creation:missing_composition_blocks")
        else:
            assert isinstance(blocks, Sequence)
            has_evidence_block = False
            for idx, blk in enumerate(blocks):
                if not isinstance(blk, Mapping) or blk.get("kind") not in _COMPOSITION_KINDS:
                    unmet.append(f"creation:invalid_block_kind_{idx}")
                    continue
                if blk["kind"] in _EVIDENCE_KINDS:
                    has_evidence_block = True
                    if not (blk.get("citation") or blk.get("citations") or blk.get("source") or blk.get("run_id")):
                        unmet.append(f"creation:uncited_evidence_block_{idx}")
            if not has_evidence_block and artifact.get("thesis_separated") is not True:
                unmet.append("creation:missing_cited_evidence_blocks")
        if artifact.get("thesis_separated") is False:
            unmet.append("creation:author_thesis_not_separated")

    elif mode_slug == "externalization":
        has_release = bool(artifact.get("release_bundle") or artifact.get("artifact_hash") or artifact.get("site_zip"))
        if not has_release:
            unmet.append("externalization:missing_release_bundle_or_site_zip")
        hashes = artifact.get("build_hashes")
        double_built = (
            isinstance(hashes, list)
            and len(hashes) >= 2
            and all(_nonempty_str(h) for h in hashes)
            and len(set(hashes)) == 1
        )
        repro_ok = artifact.get("reproducible_build_verified") is True or double_built
        scrub_ok = artifact.get("pii_scrubbed") is True and bool(
            artifact.get("site_zip") or artifact.get("public_garden")
        )
        if not (repro_ok or scrub_ok):
            unmet.append("externalization:missing_reproducible_build_or_pii_scrub")

    elif mode_slug == "internalization":
        cards = artifact.get("fsrs_cards")
        if not _nonempty_seq(cards):
            unmet.append("internalization:missing_fsrs_cards")
        else:
            assert isinstance(cards, Sequence)
            for idx, card in enumerate(cards):
                if not isinstance(card, Mapping) or not (
                    card.get("source_id")
                    or card.get("pub_id")
                    or card.get("bundle_sha256")
                    or card.get("artifact_ref")
                    or card.get("citation")
                ):
                    unmet.append(f"internalization:card_{idx}_missing_artifact_link")

    elif mode_slug == "iteration":
        if not (artifact.get("semantic_diff") or artifact.get("compose_diff")):
            unmet.append("iteration:missing_semantic_diff")
        if not (
            artifact.get("citations_lock_refreshed") is True or _nonempty_str(artifact.get("citations_lock_sha256"))
        ):
            unmet.append("iteration:citations_lock_not_refreshed")
        unresolved = artifact.get("unresolved_drift_count", 0)
        if isinstance(unresolved, int | float) and unresolved > 0:
            unmet.append("iteration:unresolved_drift_remains")

    elif mode_slug == "maintenance":
        queue_cleared = artifact.get("inbox_queue_cleared") is True or artifact.get("remaining_queue_items") == 0
        if not queue_cleared:
            unmet.append("maintenance:inbox_queue_not_cleared")
        doctor_code = artifact.get("doctor_exit_code")
        doctor_ok = (doctor_code == 0) or (
            artifact.get("noesis_doctor_ok") is True and artifact.get("metron_doctor_ok") is not False
        )
        if not doctor_ok:
            unmet.append("maintenance:doctor_check_not_zero")

    return unmet


def _elapsed_since(active_since: str | None, at: str) -> float:
    if not active_since:
        return 0.0
    try:
        start_dt = datetime.fromisoformat(parse(active_since))
        end_dt = datetime.fromisoformat(parse(at))
        return max(0.0, (end_dt - start_dt).total_seconds() / 60.0)
    except (ValueError, NoesisError):
        return 0.0


class IntakeLedger:
    """SQLite-backed intake session state machine sharing ``Control``'s WAL database."""

    def __init__(self, control: Control) -> None:
        self.control = control

    def _row_to_session(self, row: Mapping[str, Any], *, at: str | None = None) -> dict[str, Any]:
        spec = MODES[str(row["mode"])]
        current_at = at or now()
        elapsed = float(row["elapsed_min"])
        if row["status"] == "active" and row["active_since"]:
            elapsed += _elapsed_since(str(row["active_since"]), current_at)
        budget = int(row["time_budget_min"])
        remaining = max(0.0, round(budget - elapsed, 2))
        return {
            "contract": SESSION_CONTRACT,
            "session_id": str(row["session_id"]),
            "mode": spec.slug,
            "mode_label": spec.label,
            "status": str(row["status"]),
            "owner": str(row["owner"]),
            "intent": str(row["intent"]),
            "time_budget_min": budget,
            "elapsed_minutes": round(elapsed, 2),
            "remaining_minutes": remaining,
            "active_since": row["active_since"],
            "origin_session_id": row["origin_session_id"],
            "decimal_packs": json.loads(str(row["decimal_packs"])),
            "metadata": json.loads(str(row["metadata"])),
            "artifacts": json.loads(str(row["artifacts"])),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "revision": int(row["revision"]),
            "bound_workflows": list(spec.workflows),
            "default_depth": spec.default_depth,
            "default_toolset": list(spec.default_toolset),
            "exit_contract": spec.exit_contract,
        }

    def get(self, session_id: str) -> dict[str, Any]:
        rows = self.control.rows("SELECT * FROM intake_sessions WHERE session_id = ?", (session_id,))
        if not rows:
            raise NoesisError("session_not_found", f"there is no intake session {session_id!r}")
        return self._row_to_session(rows[0])

    def list_sessions(
        self,
        *,
        mode: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        where = ["1=1"]
        values: list[Any] = []
        if mode is not None:
            where.append("mode = ?")
            values.append(normalize_mode(mode))
        if status is not None:
            where.append("status = ?")
            values.append(status)
        if owner is not None:
            where.append("owner = ?")
            values.append(owner)
        values.append(limit)
        rows = self.control.rows(
            f"SELECT * FROM intake_sessions WHERE {' AND '.join(where)} ORDER BY updated_at DESC, session_id LIMIT ?",
            values,
        )
        return [self._row_to_session(row) for row in rows]

    def events(self, session_id: str) -> list[dict[str, Any]]:
        rows = self.control.rows(
            "SELECT sequence, session_id, revision, action, actor, at, detail "
            "FROM intake_events WHERE session_id = ? ORDER BY sequence",
            (session_id,),
        )
        return [row | {"detail": json.loads(str(row["detail"]))} for row in rows]

    def start(
        self,
        mode: str,
        *,
        intent: str = "",
        time_budget_min: int | None = None,
        origin_session_id: str | None = None,
        decimal_packs: Sequence[str] | None = None,
        owner: str = "local",
        metadata: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Start a new intake session, enforcing time bounds and child-session lineage."""
        mode_slug = normalize_mode(mode)
        spec = MODES[mode_slug]
        budget = spec.default_minutes if time_budget_min is None else time_budget_min
        if isinstance(budget, bool) or not isinstance(budget, int):
            raise NoesisError("invalid_budget", "time_budget_min must be an integer")
        if budget < spec.min_minutes:
            raise NoesisError(
                "invalid_budget",
                f"{mode_slug} requires at least {spec.min_minutes} minutes (got {budget})",
            )
        if spec.max_minutes is not None and budget > spec.max_minutes:
            raise NoesisError(
                "invalid_budget",
                f"{mode_slug} is hard-capped at {spec.max_minutes} minutes (got {budget})",
            )

        packs_list: list[str]
        with self.control.write() as db:
            at = now()
            parent_packs: list[str] = []
            if origin_session_id is not None:
                parent_row = db.execute(
                    "SELECT session_id, mode, decimal_packs FROM intake_sessions WHERE session_id = ?",
                    (origin_session_id,),
                ).fetchone()
                if parent_row is None:
                    raise NoesisError("session_not_found", f"origin session {origin_session_id!r} does not exist")
                parent_packs = json.loads(str(parent_row["decimal_packs"]))

            if decimal_packs is not None:
                packs_list = [str(p).strip() for p in decimal_packs if str(p).strip()]
            elif parent_packs:
                packs_list = parent_packs
            else:
                packs_list = list(spec.decimal_pack_routing)

            seed = json.dumps([mode_slug, owner, intent, origin_session_id, at, budget, packs_list], sort_keys=True)
            session_id = f"intake_{sha256(seed)[:20]}"
            # Ensure uniqueness if two sessions start in the exact same microsecond.
            salt = 0
            while db.execute("SELECT 1 FROM intake_sessions WHERE session_id = ?", (session_id,)).fetchone():
                salt += 1
                session_id = f"intake_{sha256(f'{seed}:{salt}')[:20]}"

            meta_dict = dict(metadata) if metadata is not None else {}
            db.execute(
                "INSERT INTO intake_sessions "
                "(session_id, mode, status, owner, intent, time_budget_min, elapsed_min, active_since, "
                "origin_session_id, decimal_packs, metadata, artifacts, created_at, updated_at, revision) "
                "VALUES (?, ?, 'active', ?, ?, ?, 0.0, ?, ?, ?, ?, '{}', ?, ?, 1)",
                (
                    session_id,
                    mode_slug,
                    owner,
                    intent.strip(),
                    budget,
                    at,
                    origin_session_id,
                    _json_dumps(packs_list),
                    _json_dumps(meta_dict),
                    at,
                    at,
                ),
            )
            db.execute(
                "INSERT INTO intake_events (session_id, revision, action, actor, at, detail) VALUES (?, 1, 'start', ?, ?, ?)",
                (
                    session_id,
                    owner,
                    at,
                    _json_dumps(
                        {
                            "mode": mode_slug,
                            "time_budget_min": budget,
                            "origin_session_id": origin_session_id,
                            "decimal_packs": packs_list,
                        }
                    ),
                ),
            )
            if origin_session_id is not None:
                parent_rev = db.execute(
                    "SELECT revision FROM intake_sessions WHERE session_id = ?", (origin_session_id,)
                ).fetchone()
                db.execute(
                    "INSERT INTO intake_events (session_id, revision, action, actor, at, detail) "
                    "VALUES (?, ?, 'child_spawned', ?, ?, ?)",
                    (
                        origin_session_id,
                        int(parent_rev["revision"]) if parent_rev else 1,
                        owner,
                        at,
                        _json_dumps({"child_session_id": session_id, "child_mode": mode_slug}),
                    ),
                )
        return self.get(session_id)

    def command(
        self,
        session_id: str,
        action: str,
        *,
        artifact: Mapping[str, Any] | None = None,
        extend_minutes: int | None = None,
        promote_to_mode: str | None = None,
        promote_intent: str | None = None,
        promote_budget_min: int | None = None,
        note: str | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        """Apply a state transition (pause, resume, park, extend, promote, complete) to a session."""
        valid_actions = ("pause", "resume", "park", "extend", "promote", "complete")
        if action not in valid_actions:
            raise NoesisError("invalid_action", f"action must be one of: {', '.join(valid_actions)}")

        if action == "promote":
            if not promote_to_mode:
                raise NoesisError("invalid_action", "promote requires promote_to_mode")
            parent = self.get(session_id)
            if parent["status"] in {"completed", "cancelled"}:
                raise NoesisError("closed_session", f"cannot promote from {parent['status']} session {session_id!r}")
            child = self.start(
                promote_to_mode,
                intent=promote_intent or parent["intent"] or f"Promoted from {parent['mode']}",
                time_budget_min=promote_budget_min,
                origin_session_id=session_id,
                decimal_packs=parent["decimal_packs"],
                owner=actor,
                metadata={"promoted_from_mode": parent["mode"], **({"note": note} if note else {})},
            )
            return {
                "action": "promote",
                "promoted": True,
                "session": self.get(session_id),
                "child_session": child,
            }

        with self.control.write() as db:
            row = db.execute("SELECT * FROM intake_sessions WHERE session_id = ?", (session_id,)).fetchone()
            if row is None:
                raise NoesisError("session_not_found", f"there is no intake session {session_id!r}")
            current_status = str(row["status"])
            if current_status in {"completed", "cancelled"}:
                raise NoesisError("closed_session", f"session {session_id!r} is already {current_status}")

            mode_slug = str(row["mode"])
            spec = MODES[mode_slug]
            at = now()
            elapsed = float(row["elapsed_min"])
            active_since: str | None = row["active_since"]
            if current_status == "active" and active_since:
                elapsed += _elapsed_since(active_since, at)
            budget = int(row["time_budget_min"])
            artifacts: dict[str, Any] = json.loads(str(row["artifacts"]))
            metadata: dict[str, Any] = json.loads(str(row["metadata"]))
            revision = int(row["revision"]) + 1
            new_status = current_status
            event_detail: dict[str, Any] = {}
            if note:
                event_detail["note"] = note

            if action == "pause":
                if current_status != "active":
                    raise NoesisError("invalid_status", f"only an active session can pause (status={current_status})")
                new_status = "paused"
                active_since = None

            elif action == "resume":
                if current_status not in {"paused", "parked"}:
                    raise NoesisError(
                        "invalid_status", f"only a paused or parked session can resume (status={current_status})"
                    )
                new_status = "active"
                active_since = at

            elif action == "park":
                if current_status not in {"active", "paused"}:
                    raise NoesisError("invalid_status", f"session in status {current_status!r} cannot be parked")
                new_status = "parked"
                active_since = None
                if note:
                    metadata["parked_note"] = note

            elif action == "extend":
                if isinstance(extend_minutes, bool) or not isinstance(extend_minutes, int) or extend_minutes <= 0:
                    raise NoesisError("invalid_budget", "extend requires a positive integer extend_minutes")
                new_budget = budget + extend_minutes
                if not spec.extendable or (spec.max_minutes is not None and new_budget > spec.max_minutes):
                    raise NoesisError(
                        "budget_cap_exceeded",
                        f"{mode_slug} cannot be extended beyond its hard cap of {spec.max_minutes} minutes",
                    )
                budget = new_budget
                if current_status == "active":
                    active_since = at
                event_detail["extend_minutes"] = extend_minutes
                event_detail["new_budget_min"] = budget

            elif action == "complete":
                merged_artifact = {**artifacts, **(dict(artifact) if isinstance(artifact, Mapping) else {})}
                unmet = validate_exit_artifact(mode_slug, merged_artifact)
                if unmet:
                    raise NoesisError(
                        "incomplete_exit_artifact",
                        f"{mode_slug} exit gate failed: {', '.join(unmet)}",
                    )
                artifacts = merged_artifact
                new_status = "completed"
                active_since = None
                event_detail["exit_gate_passed"] = True

            db.execute(
                "UPDATE intake_sessions SET status = ?, time_budget_min = ?, elapsed_min = ?, active_since = ?, "
                "metadata = ?, artifacts = ?, updated_at = ?, revision = ? WHERE session_id = ?",
                (
                    new_status,
                    budget,
                    elapsed,
                    active_since,
                    _json_dumps(metadata),
                    _json_dumps(artifacts),
                    at,
                    revision,
                    session_id,
                ),
            )
            db.execute(
                "INSERT INTO intake_events (session_id, revision, action, actor, at, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, revision, action, actor, at, _json_dumps(event_detail)),
            )

        return self.get(session_id)

    def export_modulo_handoff(self, session_id: str) -> dict[str, Any]:
        """Export structured handoff payload for Modulo Knowledge / Inbox hubs."""
        session = self.get(session_id)
        spec = MODES[session["mode"]]
        child_rows = self.control.rows(
            "SELECT session_id, mode, status, time_budget_min, created_at FROM intake_sessions "
            "WHERE origin_session_id = ? ORDER BY created_at, session_id",
            (session_id,),
        )
        children = [
            {
                "session_id": str(r["session_id"]),
                "mode": str(r["mode"]),
                "mode_label": MODES[str(r["mode"])].label,
                "status": str(r["status"]),
                "time_budget_min": int(r["time_budget_min"]),
                "created_at": str(r["created_at"]),
            }
            for r in child_rows
        ]
        artifacts: dict[str, Any] = session["artifacts"]
        unmet = [] if session["status"] == "completed" else validate_exit_artifact(session["mode"], artifacts)
        packs_summary = ", ".join(session["decimal_packs"][:3])
        rem_int = round(float(session["remaining_minutes"]))
        pill_text = f"{spec.label} · {rem_int}m left" + (f" · {packs_summary}" if packs_summary else "")

        fsrs_cards = artifacts.get("fsrs_cards", []) if isinstance(artifacts.get("fsrs_cards"), list) else []
        promoted_items = (
            artifacts.get("promoted_items", []) if isinstance(artifacts.get("promoted_items"), list) else []
        )
        inbox_cards: list[dict[str, Any]] = []
        if spec.modulo_hub == "Inbox" or promoted_items:
            for item in promoted_items:
                inbox_cards.append({"kind": "promoted_intake_item", "item": item, "source_session_id": session_id})
        if session["mode"] == "iteration" and artifacts.get("semantic_diff"):
            inbox_cards.append({"kind": "drift_repair", "source_session_id": session_id})

        return {
            "contract": HANDOFF_CONTRACT,
            "session_id": session["session_id"],
            "revision": session["revision"],
            "mode": session["mode"],
            "mode_label": spec.label,
            "status": session["status"],
            "intent": session["intent"],
            "mode_pill": {
                "mode": session["mode"],
                "label": spec.label,
                "status": session["status"],
                "remaining_minutes": session["remaining_minutes"],
                "time_budget_min": session["time_budget_min"],
                "decimal_packs": session["decimal_packs"],
                "text": pill_text,
            },
            "remaining_minutes": session["remaining_minutes"],
            "elapsed_minutes": session["elapsed_minutes"],
            "time_budget_min": session["time_budget_min"],
            "decimal_packs": session["decimal_packs"],
            "bound_workflows": list(spec.workflows),
            "default_depth": spec.default_depth,
            "lineage": {
                "origin_session_id": session["origin_session_id"],
                "children": children,
            },
            "exit_artifacts": {
                "artifacts": artifacts,
                "exit_gate_passed": session["status"] == "completed" or not unmet,
                "unmet_checks": unmet,
                "contract": spec.exit_contract,
            },
            "modulo_staging": {
                "hub": spec.modulo_hub,
                "fsrs_cards": fsrs_cards,
                "promoted_items": promoted_items,
                "inbox_cards": inbox_cards,
                "exported_at": now(),
            },
        }


def start_intake_mode(
    control: Control,
    mode: str,
    *,
    intent: str = "",
    time_budget_min: int | None = None,
    origin_session_id: str | None = None,
    decimal_packs: Sequence[str] | None = None,
    owner: str = "local",
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Start an intake session in ``control``'s SQLite ledger."""
    return IntakeLedger(control).start(
        mode,
        intent=intent,
        time_budget_min=time_budget_min,
        origin_session_id=origin_session_id,
        decimal_packs=decimal_packs,
        owner=owner,
        metadata=metadata,
    )


def command_intake_mode(
    control: Control,
    session_id: str,
    action: str,
    *,
    artifact: Mapping[str, Any] | None = None,
    extend_minutes: int | None = None,
    promote_to_mode: str | None = None,
    promote_intent: str | None = None,
    promote_budget_min: int | None = None,
    note: str | None = None,
    actor: str = "local",
) -> dict[str, Any]:
    """Run a session command (pause, resume, park, extend, promote, complete) in ``control``."""
    return IntakeLedger(control).command(
        session_id,
        action,
        artifact=artifact,
        extend_minutes=extend_minutes,
        promote_to_mode=promote_to_mode,
        promote_intent=promote_intent,
        promote_budget_min=promote_budget_min,
        note=note,
        actor=actor,
    )


def export_modulo_intake_handoff(control: Control, session_id: str) -> dict[str, Any]:
    """Export a Modulo Knowledge/Inbox handoff payload for ``session_id``."""
    return IntakeLedger(control).export_modulo_handoff(session_id)

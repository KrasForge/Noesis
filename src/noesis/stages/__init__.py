"""Packaged stage facades for Intake Modes 1-3 (Awareness, Exploration, Deep Research)."""

from ._store import (
    DEFAULT_NAMESPACE,
    SPILL_LIMIT,
    StageStore,
    enclave_artifacts_dir,
    enclave_dir,
    stage_db_path,
    validate_namespace,
)
from .awareness import (
    AWARENESS_DECISIONS,
    MAX_PROMOTED_ITEMS,
    SUBSCRIPTION_KINDS,
    AwarenessStage,
    awareness_questions,
)
from .deep_research import (
    CLAIM_CONFIDENCES,
    CLAIM_VERDICTS,
    DEFAULT_ACTIVE_RESEARCH_LIMIT,
    ENV_ACTIVE_RESEARCH_LIMIT,
    PROJECT_STATUSES,
    DeepResearchStage,
    resolve_active_research_limit,
)
from .exploration import SUGGESTION_DECISIONS, ExplorationStage

__all__ = [
    "AWARENESS_DECISIONS",
    "AwarenessStage",
    "CLAIM_CONFIDENCES",
    "CLAIM_VERDICTS",
    "DEFAULT_ACTIVE_RESEARCH_LIMIT",
    "DEFAULT_NAMESPACE",
    "DeepResearchStage",
    "ENV_ACTIVE_RESEARCH_LIMIT",
    "ExplorationStage",
    "MAX_PROMOTED_ITEMS",
    "PROJECT_STATUSES",
    "SPILL_LIMIT",
    "SUBSCRIPTION_KINDS",
    "SUGGESTION_DECISIONS",
    "StageStore",
    "awareness_questions",
    "enclave_artifacts_dir",
    "enclave_dir",
    "resolve_active_research_limit",
    "stage_db_path",
    "validate_namespace",
]

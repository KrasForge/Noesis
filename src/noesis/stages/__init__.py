"""Pure-packaged stage facades for Modes 4-7 (Group B).

Adapts the repository's problem-solving, decision-support, creation,
authored-report, and playbook workflows into zero-external-dependency
modules inside ``noesis.stages``.
"""

from __future__ import annotations

from noesis.stages._common import (
    DECIMAL_PRECISION,
    Clock,
    StageError,
    canonical_json,
    ensure_wal_connection,
    now_ms,
    require_decimal,
    require_publication_forbidden,
    require_text,
    sha256_bytes,
    sha256_json,
)
from noesis.stages.creation import (
    BUILD_CONTRACT as CREATION_BUILD_CONTRACT,
)
from noesis.stages.creation import (
    BUILD_TYPES as CREATION_BUILD_TYPES,
)
from noesis.stages.creation import (
    COMPOSITION_BLOCK_KINDS,
    CREATION_CONTRACT,
    EVIDENCE_BLOCK_KINDS,
    CreationStage,
    authored_report_to_composition,
    validate_authored_report,
    validate_composition_blocks,
)
from noesis.stages.creation import (
    SUPPORTED_TYPES as CREATION_SUPPORTED_TYPES,
)
from noesis.stages.decision_support import (
    DECISION_CONTRACT,
    SENSITIVITY_CONTRACT,
    DecisionSupportStage,
    compute_pareto_frontier,
    compute_sensitivity_receipt,
    compute_tradeoff_matrix,
)
from noesis.stages.externalization import (
    ARTIFACT_KINDS as EXTERNALIZATION_ARTIFACT_KINDS,
)
from noesis.stages.externalization import (
    PLAYBOOK_CONTRACT,
    PLAYBOOK_RUN_CONTRACT,
    PROMOTABLE_MODES,
    RELEASE_BUNDLE_CONTRACT,
    ExternalizationStage,
    build_release_bundle,
    compute_double_build_hashes,
    scrub_pii,
)
from noesis.stages.problem_solving import (
    ACTION_ADAPTER_ALLOWLIST,
    ACTION_CONTRACT,
    PROBLEM_CONTRACT,
    STEP_KINDS,
    ProblemSolvingStage,
    build_problem_exit_artifact,
    validate_problem_step,
)

__all__ = [
    "ACTION_ADAPTER_ALLOWLIST",
    "ACTION_CONTRACT",
    "COMPOSITION_BLOCK_KINDS",
    "CREATION_BUILD_CONTRACT",
    "CREATION_BUILD_TYPES",
    "CREATION_CONTRACT",
    "CREATION_SUPPORTED_TYPES",
    "DECIMAL_PRECISION",
    "DECISION_CONTRACT",
    "EVIDENCE_BLOCK_KINDS",
    "EXTERNALIZATION_ARTIFACT_KINDS",
    "PLAYBOOK_CONTRACT",
    "PLAYBOOK_RUN_CONTRACT",
    "PROBLEM_CONTRACT",
    "PROMOTABLE_MODES",
    "RELEASE_BUNDLE_CONTRACT",
    "SENSITIVITY_CONTRACT",
    "STEP_KINDS",
    "Clock",
    "CreationStage",
    "DecisionSupportStage",
    "ExternalizationStage",
    "ProblemSolvingStage",
    "StageError",
    "authored_report_to_composition",
    "build_problem_exit_artifact",
    "build_release_bundle",
    "canonical_json",
    "compute_double_build_hashes",
    "compute_pareto_frontier",
    "compute_sensitivity_receipt",
    "compute_tradeoff_matrix",
    "ensure_wal_connection",
    "now_ms",
    "require_decimal",
    "require_publication_forbidden",
    "require_text",
    "scrub_pii",
    "sha256_bytes",
    "sha256_json",
    "validate_authored_report",
    "validate_composition_blocks",
    "validate_problem_step",
]

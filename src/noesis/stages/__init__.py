"""Pure-packaged stage facades for all 10 intake modes (NOESIS-3205)."""

from ._store import (
    DEFAULT_NAMESPACE,
    SPILL_LIMIT,
    StageStore,
    enclave_artifacts_dir,
    enclave_dir,
    stage_db_path,
    validate_namespace,
)
from .awareness import AwarenessStage
from .creation import CreationStage
from .decision_support import DecisionSupportStage
from .deep_research import DeepResearchStage
from .exploration import ExplorationStage
from .externalization import ExternalizationStage
from .internalization import (
    InternalizationStage,
    PracticeDraftBuilder,
    PracticeStore,
    SkillStore,
    verify_practice_export,
)
from .iteration import IterationStage, IterationStore
from .maintenance import MaintenanceStage, MaintenanceStore
from .problem_solving import ProblemSolvingStage

__all__ = [
    "AwarenessStage",
    "CreationStage",
    "DEFAULT_NAMESPACE",
    "DecisionSupportStage",
    "DeepResearchStage",
    "ExplorationStage",
    "ExternalizationStage",
    "InternalizationStage",
    "IterationStage",
    "IterationStore",
    "MaintenanceStage",
    "MaintenanceStore",
    "PracticeDraftBuilder",
    "PracticeStore",
    "ProblemSolvingStage",
    "SPILL_LIMIT",
    "SkillStore",
    "StageStore",
    "enclave_artifacts_dir",
    "enclave_dir",
    "stage_db_path",
    "validate_namespace",
    "verify_practice_export",
]

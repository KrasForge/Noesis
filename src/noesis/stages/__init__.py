"""Packaged stage facades for Noesis intake modes (Group C: Modes 8-10)."""

from .internalization import (
    InternalizationStage,
    PracticeDraftBuilder,
    PracticeStore,
    SkillStore,
    init_internalization_schema,
    verify_practice_export,
)
from .iteration import (
    IterationStage,
    IterationStore,
    compute_semantic_diff,
    count_unresolved_drift,
    init_iteration_schema,
    refresh_citations_lock,
)
from .maintenance import (
    MaintenanceStage,
    MaintenanceStore,
    compute_doctor_status,
    init_maintenance_schema,
    preview_hash,
)

STAGE_FACADE_MODES: dict[str, int] = {
    "internalization": 8,
    "iteration": 9,
    "maintenance": 10,
}

__all__ = [
    "STAGE_FACADE_MODES",
    "InternalizationStage",
    "IterationStage",
    "IterationStore",
    "MaintenanceStage",
    "MaintenanceStore",
    "PracticeDraftBuilder",
    "PracticeStore",
    "SkillStore",
    "compute_doctor_status",
    "compute_semantic_diff",
    "count_unresolved_drift",
    "init_internalization_schema",
    "init_iteration_schema",
    "init_maintenance_schema",
    "preview_hash",
    "refresh_citations_lock",
    "verify_practice_export",
]

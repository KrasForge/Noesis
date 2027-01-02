"""Pure-packaged Decision Support stage facade (Mode 5 / REQ-022).

Adapts ``src/kb/decisions.py`` into a stdlib-only SQLite facade that persists
Decimal-exact sensitivity receipts, ``tradeoff_matrix``, ``selected_option``
or ``pareto_frontier``, and ``invalidation_triggers`` on both sensitivity and
revision operations.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from decimal import ROUND_HALF_EVEN, Decimal, localcontext
from typing import Any

from noesis.stages._common_b import (
    DECIMAL_PRECISION,
    Clock,
    StageError,
    canonical_json,
    ensure_wal_connection,
    now_ms,
    require_decimal,
    require_text,
    sha256_json,
)

DECISION_CONTRACT = "noesis-decision-v1"
SENSITIVITY_CONTRACT = "noesis-decision-sensitivity-v1"
SENSITIVITY_FORMULA = "sum(weight * declared utility) / sum(weight)"
FORMULA_VERSION = 1

_DDL = """
CREATE TABLE IF NOT EXISTS stage_decisions (
    decision_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    owner TEXT NOT NULL,
    request_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    revision INTEGER NOT NULL,
    UNIQUE(namespace, owner, request_key)
);
CREATE TABLE IF NOT EXISTS stage_decision_revisions (
    decision_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    content_json TEXT NOT NULL,
    PRIMARY KEY(decision_id, revision),
    FOREIGN KEY(decision_id) REFERENCES stage_decisions(decision_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS stage_decision_sensitivity_receipts (
    receipt_id TEXT PRIMARY KEY,
    decision_id TEXT NOT NULL,
    decision_revision INTEGER NOT NULL,
    content_json TEXT NOT NULL,
    FOREIGN KEY(decision_id) REFERENCES stage_decisions(decision_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS stage_decision_commands (
    namespace TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    command_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    PRIMARY KEY(namespace, decision_id, principal_id, command_key)
);
"""


def _normalize_weights(weights: Mapping[str, Any]) -> dict[str, Decimal]:
    if not isinstance(weights, Mapping) or not weights:
        raise StageError("invalid_input", "weights must be a nonempty mapping of criterion to decimal")
    parsed: dict[str, Decimal] = {}
    for criterion, raw in weights.items():
        key = require_text(criterion, "weight criterion", limit=256)
        value = require_decimal(raw, f"weights[{key}]")
        if value < 0:
            raise StageError("invalid_input", f"weight for {key!r} must be nonnegative")
        parsed[key] = value
    if not any(value > 0 for value in parsed.values()):
        raise StageError("invalid_input", "at least one criterion weight must be positive")
    return parsed


def _normalize_utilities(
    utilities: Mapping[str, Mapping[str, Any]],
    criteria: set[str],
) -> dict[str, dict[str, Decimal | None]]:
    if not isinstance(utilities, Mapping) or len(utilities) < 2:
        raise StageError("invalid_input", "utilities must contain at least two options")
    matrix: dict[str, dict[str, Decimal | None]] = {}
    for option, values in utilities.items():
        opt = require_text(option, "option", limit=256)
        if not isinstance(values, Mapping):
            raise StageError("invalid_input", f"utilities[{opt}] must be a mapping")
        unknown = set(values) - criteria
        if unknown:
            raise StageError("invalid_input", f"unknown criteria for {opt!r}: {', '.join(sorted(unknown))}")
        row: dict[str, Decimal | None] = {}
        for criterion in sorted(criteria):
            raw = values.get(criterion)
            row[criterion] = None if raw is None else require_decimal(raw, f"utilities[{opt}][{criterion}]")
        matrix[opt] = row
    return matrix


def _normalize_directions(
    directions: Mapping[str, str] | None,
    criteria: set[str],
) -> dict[str, str]:
    parsed = {criterion: "max" for criterion in sorted(criteria)}
    if directions is None:
        return parsed
    if not isinstance(directions, Mapping):
        raise StageError("invalid_input", "directions must be a mapping")
    for key, val in directions.items():
        if key not in criteria:
            raise StageError("invalid_input", f"unknown direction criterion: {key}")
        if val not in {"max", "min"}:
            raise StageError("invalid_input", f"direction for {key!r} must be 'max' or 'min'")
        parsed[key] = val
    return parsed


def _normalize_triggers(triggers: Sequence[Any] | None) -> list[str]:
    if triggers is None:
        return []
    if not isinstance(triggers, Sequence) or isinstance(triggers, (str, bytes)):
        raise StageError("invalid_input", "invalidation_triggers must be a sequence of strings")
    return [require_text(item, "invalidation_trigger", limit=1000) for item in triggers]


def _score_matrix(
    weights: Mapping[str, Decimal],
    matrix: Mapping[str, Mapping[str, Decimal | None]],
) -> dict[str, Any]:
    with localcontext() as ctx:
        ctx.prec = DECIMAL_PRECISION
        ctx.rounding = ROUND_HALF_EVEN
        total = sum(weights.values(), start=Decimal(0))
        scores: dict[str, Decimal | None] = {}
        missing: dict[str, list[str]] = {}
        for option in sorted(matrix):
            values = matrix[option]
            absent = [key for key, weight in weights.items() if weight > 0 and values.get(key) is None]
            if absent:
                scores[option] = None
                missing[option] = sorted(absent)
            else:
                weighted_sum = sum(
                    (
                        weight * val
                        for key, weight in weights.items()
                        if weight > 0 and (val := values[key]) is not None
                    ),
                    start=Decimal(0),
                )
                scores[option] = weighted_sum / total
        distinct = sorted({val for val in scores.values() if val is not None}, reverse=True)
        groups = [sorted(option for option, val in scores.items() if val == score) for score in distinct]
    return {
        "scores": {option: str(val) if val is not None else None for option, val in scores.items()},
        "ordering_with_ties": groups,
        "missing_inputs": missing,
    }


def compute_tradeoff_matrix(
    weights: Mapping[str, Any],
    utilities: Mapping[str, Mapping[str, Any]],
    *,
    directions: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build a Decimal-exact tradeoff matrix across options and criteria."""
    parsed_weights = _normalize_weights(weights)
    criteria = set(parsed_weights)
    matrix = _normalize_utilities(utilities, criteria)
    parsed_dirs = _normalize_directions(directions, criteria)
    scored = _score_matrix(parsed_weights, matrix)
    rows: list[dict[str, Any]] = []
    for option in sorted(matrix):
        rows.append(
            {
                "option": option,
                "criteria": {
                    key: str(matrix[option][key]) if matrix[option][key] is not None else None
                    for key in sorted(criteria)
                },
                "weighted_score": scored["scores"][option],
                "missing_criteria": scored["missing_inputs"].get(option, []),
            }
        )
    return {
        "criteria": sorted(criteria),
        "directions": parsed_dirs,
        "weights": {key: str(parsed_weights[key]) for key in sorted(criteria)},
        "rows": rows,
        "decimal_precision": DECIMAL_PRECISION,
    }


def compute_pareto_frontier(
    utilities: Mapping[str, Mapping[str, Any]],
    *,
    directions: Mapping[str, str] | None = None,
) -> list[str]:
    """Compute the exact Decimal non-dominated Pareto frontier."""
    if not isinstance(utilities, Mapping) or len(utilities) < 1:
        raise StageError("invalid_input", "utilities must contain at least one option")
    criteria: set[str] = set()
    for values in utilities.values():
        if not isinstance(values, Mapping):
            raise StageError("invalid_input", "each option's utilities must be a mapping")
        criteria.update(values.keys())
    if not criteria:
        raise StageError("invalid_input", "at least one criterion is required for pareto_frontier")
    parsed_dirs = _normalize_directions(directions, criteria)
    parsed: dict[str, dict[str, Decimal]] = {}
    for option, values in utilities.items():
        opt = require_text(option, "option", limit=256)
        if all(values.get(c) is not None for c in criteria):
            parsed[opt] = {c: require_decimal(values[c], f"utilities[{opt}][{c}]") for c in sorted(criteria)}
    frontier: list[str] = []
    options = sorted(parsed)
    for candidate in options:
        cand_vals = parsed[candidate]
        dominated = False
        for peer in options:
            if peer == candidate:
                continue
            peer_vals = parsed[peer]
            no_worse = True
            strictly_better = False
            for criterion in sorted(criteria):
                c_val = cand_vals[criterion]
                p_val = peer_vals[criterion]
                if parsed_dirs[criterion] == "max":
                    if p_val < c_val:
                        no_worse = False
                        break
                    if p_val > c_val:
                        strictly_better = True
                else:
                    if p_val > c_val:
                        no_worse = False
                        break
                    if p_val < c_val:
                        strictly_better = True
            if no_worse and strictly_better:
                dominated = True
                break
        if not dominated:
            frontier.append(candidate)
    return frontier


def compute_sensitivity_receipt(
    *,
    decision_id: str,
    decision_revision: int,
    decision_hash: str,
    weights: Mapping[str, Any],
    utilities: Mapping[str, Mapping[str, Any]],
    scenarios: Sequence[Mapping[str, Any]] | None = None,
    directions: Mapping[str, str] | None = None,
    selected_option: str | None = None,
    invalidation_triggers: Sequence[str] | None = None,
    provenance: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute a deterministic Decimal-exact sensitivity receipt."""
    parsed_weights = _normalize_weights(weights)
    criteria = set(parsed_weights)
    matrix = _normalize_utilities(utilities, criteria)
    parsed_dirs = _normalize_directions(directions, criteria)
    baseline = _score_matrix(parsed_weights, matrix)

    clean_selected: str | None = None
    if selected_option is not None:
        clean_selected = require_text(selected_option, "selected_option", limit=256)
        if clean_selected not in matrix:
            raise StageError("invalid_input", f"selected_option {clean_selected!r} is not in utilities")

    evaluated: list[dict[str, Any]] = []
    auto_triggers: list[str] = []
    for scenario in scenarios or []:
        if not isinstance(scenario, Mapping) or set(scenario) != {"assumption", "weights"}:
            raise StageError("invalid_input", "each scenario requires assumption and weights")
        assumption = require_text(scenario["assumption"], "scenario.assumption", limit=2000)
        overrides = scenario["weights"]
        if not isinstance(overrides, Mapping):
            raise StageError("invalid_input", "scenario.weights must be a mapping")
        unknown = set(overrides) - criteria
        if unknown:
            raise StageError("invalid_input", f"scenario overrides unknown criteria: {', '.join(sorted(unknown))}")
        changed = dict(parsed_weights)
        for key, raw in overrides.items():
            val = require_decimal(raw, f"scenario.weights[{key}]")
            if val < 0:
                raise StageError("invalid_input", "scenario weights must be nonnegative")
            changed[key] = val
        if not any(val > 0 for val in changed.values()):
            raise StageError("invalid_input", "scenario weights must have positive total")
        result = _score_matrix(changed, matrix)
        changed_order = result["ordering_with_ties"] != baseline["ordering_with_ties"]
        if changed_order:
            auto_triggers.append(f"Ranking flips under assumption: {assumption}")
        evaluated.append(
            {
                "assumption": assumption,
                "weights": {key: str(changed[key]) for key in sorted(criteria)},
                **result,
                "ordering_changed": changed_order,
            }
        )

    explicit_triggers = _normalize_triggers(invalidation_triggers)
    merged_triggers = list(explicit_triggers)
    for item in auto_triggers:
        if item not in merged_triggers:
            merged_triggers.append(item)
    if not merged_triggers:
        raise StageError(
            "missing_invalidation_triggers",
            "at least one invalidation_trigger is required for a sensitivity receipt",
        )

    tradeoff = compute_tradeoff_matrix(weights, utilities, directions=parsed_dirs)
    frontier = compute_pareto_frontier(utilities, directions=parsed_dirs)
    if clean_selected is None and not frontier:
        raise StageError("invalid_input", "decision requires selected_option or nonempty pareto_frontier")

    receipt: dict[str, Any] = {
        "contract": SENSITIVITY_CONTRACT,
        "decision_id": decision_id,
        "decision_revision": decision_revision,
        "decision_hash": decision_hash,
        "formula": SENSITIVITY_FORMULA,
        "formula_version": FORMULA_VERSION,
        "decimal_precision": DECIMAL_PRECISION,
        "rounding": "half-even",
        "weights": {key: str(parsed_weights[key]) for key in sorted(criteria)},
        "inputs": {
            option: {key: str(val) if val is not None else None for key, val in sorted(values.items())}
            for option, values in sorted(matrix.items())
        },
        "provenance": list(provenance or []),
        "baseline": baseline,
        "scenarios": evaluated,
        "tradeoff_matrix": tradeoff,
        "selected_option": clean_selected,
        "pareto_frontier": frontier,
        "invalidation_triggers": merged_triggers,
        "limitations": [
            "Declared utilities must already have comparable scales and direction",
            "Weighted ordering is not a causal simulation or a recommendation",
            "Missing inputs remain unranked; ties are preserved",
        ],
    }
    receipt["receipt_id"] = "decision-sensitivity:" + sha256_json(receipt)[:32]
    return receipt


def build_decision_exit_artifact(
    state: Mapping[str, Any],
    receipt: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project decision revision and receipt into a Mode 5 exit artifact."""
    source = receipt or state.get("latest_receipt") or {}
    return {
        "contract": DECISION_CONTRACT,
        "decision_id": state["decision_id"],
        "revision": state["revision"],
        "tradeoff_matrix": source.get("tradeoff_matrix") or state.get("tradeoff_matrix"),
        "selected_option": source.get("selected_option", state.get("selected_option")),
        "pareto_frontier": list(source.get("pareto_frontier") or state.get("pareto_frontier") or []),
        "invalidation_triggers": list(source.get("invalidation_triggers") or state.get("invalidation_triggers") or []),
        "sensitivity_receipt_id": source.get("receipt_id"),
        "decimal_precision": DECIMAL_PRECISION,
    }


class DecisionSupportStage:
    """Durable SQLite facade for Mode 5 (Decision Support)."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        initialize: bool = True,
        now: Clock | None = None,
    ) -> None:
        self.conn = conn
        self.now: Clock = now or now_ms
        ensure_wal_connection(conn)
        if initialize:
            self.conn.executescript(_DDL)

    def _load_decision(self, namespace: str, decision_id: str, revision: int | None = None) -> dict[str, Any]:
        meta = self.conn.execute(
            "SELECT revision FROM stage_decisions WHERE namespace = ? AND decision_id = ?",
            (namespace, decision_id),
        ).fetchone()
        if meta is None:
            raise StageError("not_found", f"decision not found: {decision_id}")
        target_rev = int(meta[0]) if revision is None else revision
        row = self.conn.execute(
            "SELECT content_json FROM stage_decision_revisions WHERE decision_id = ? AND revision = ?",
            (decision_id, target_rev),
        ).fetchone()
        if row is None:
            raise StageError("not_found", f"decision revision {target_rev} not found: {decision_id}")
        loaded: dict[str, Any] = json.loads(row[0])
        return loaded

    def _persist_receipt(self, receipt: dict[str, Any]) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO stage_decision_sensitivity_receipts VALUES (?, ?, ?, ?)",
            (
                receipt["receipt_id"],
                receipt["decision_id"],
                receipt["decision_revision"],
                canonical_json(receipt),
            ),
        )

    def create_decision(
        self,
        namespace: str,
        request_key: str,
        *,
        weights: Mapping[str, Any],
        utilities: Mapping[str, Mapping[str, Any]],
        rationale: str,
        invalidation_triggers: Sequence[str],
        selected_option: str | None = None,
        scenarios: Sequence[Mapping[str, Any]] | None = None,
        directions: Mapping[str, str] | None = None,
        assumptions: Sequence[str] | None = None,
        constraints: Sequence[str] | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        """Create a versioned decision and persist its initial Decimal-exact receipt."""
        ns = require_text(namespace, "namespace", limit=256)
        req_key = require_text(request_key, "request_key", limit=256)
        owner = require_text(principal_id, "principal_id", limit=256)
        clean_rationale = require_text(rationale, "rationale")
        clean_triggers = _normalize_triggers(invalidation_triggers)
        if not clean_triggers:
            raise StageError("missing_invalidation_triggers", "decision requires invalidation_triggers")
        clean_assumptions = [require_text(a, "assumption", limit=2000) for a in (assumptions or [])]
        clean_constraints = [require_text(c, "constraint", limit=2000) for c in (constraints or [])]

        req_payload = {
            "weights": {k: str(v) for k, v in sorted(_normalize_weights(weights).items())},
            "utilities": {
                opt: {k: str(v) if v is not None else None for k, v in sorted(vals.items())}
                for opt, vals in sorted(_normalize_utilities(utilities, set(weights)).items())
            },
            "rationale": clean_rationale,
            "invalidation_triggers": clean_triggers,
            "selected_option": selected_option,
            "scenarios": list(scenarios or []),
            "directions": dict(directions or {}),
            "assumptions": clean_assumptions,
            "constraints": clean_constraints,
        }
        req_hash = sha256_json(req_payload)
        prior = self.conn.execute(
            "SELECT decision_id, request_hash FROM stage_decisions "
            "WHERE namespace = ? AND owner = ? AND request_key = ?",
            (ns, owner, req_key),
        ).fetchone()
        if prior is not None:
            if prior[1] != req_hash:
                raise StageError("idempotency_conflict", "request_key was already used with a different payload")
            cached = self._load_decision(ns, str(prior[0]))
            cached["idempotent"] = True
            return cached

        decision_id = "decision:" + sha256_json([ns, owner, req_key])[:32]
        decision_hash = sha256_json({"decision_id": decision_id, "revision": 1, **req_payload})
        receipt = compute_sensitivity_receipt(
            decision_id=decision_id,
            decision_revision=1,
            decision_hash=decision_hash,
            weights=weights,
            utilities=utilities,
            scenarios=scenarios,
            directions=directions,
            selected_option=selected_option,
            invalidation_triggers=clean_triggers,
        )
        state: dict[str, Any] = {
            "contract": DECISION_CONTRACT,
            "decision_id": decision_id,
            "namespace": ns,
            "owner": owner,
            "revision": 1,
            "decision_hash": decision_hash,
            "rationale": clean_rationale,
            "assumptions": clean_assumptions,
            "constraints": clean_constraints,
            "weights": receipt["weights"],
            "utilities": receipt["inputs"],
            "directions": receipt["tradeoff_matrix"]["directions"],
            "tradeoff_matrix": receipt["tradeoff_matrix"],
            "selected_option": receipt["selected_option"],
            "pareto_frontier": receipt["pareto_frontier"],
            "invalidation_triggers": receipt["invalidation_triggers"],
            "latest_receipt_id": receipt["receipt_id"],
            "latest_receipt": receipt,
            "created_at_ms": self.now(),
        }
        state["artifact"] = build_decision_exit_artifact(state, receipt)

        self.conn.execute(
            "INSERT INTO stage_decisions VALUES (?, ?, ?, ?, ?, ?)",
            (decision_id, ns, owner, req_key, req_hash, 1),
        )
        self.conn.execute(
            "INSERT INTO stage_decision_revisions VALUES (?, ?, ?)",
            (decision_id, 1, canonical_json(state)),
        )
        self._persist_receipt(receipt)
        result = dict(state)
        result["idempotent"] = False
        return result

    def calculate_sensitivity(
        self,
        namespace: str,
        decision_id: str,
        *,
        weights: Mapping[str, Any] | None = None,
        utilities: Mapping[str, Mapping[str, Any]] | None = None,
        scenarios: Sequence[Mapping[str, Any]] | None = None,
        directions: Mapping[str, str] | None = None,
        selected_option: str | None = None,
        invalidation_triggers: Sequence[str] | None = None,
        revision: int | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        """Execute sensitivity analysis and persist a Decimal-exact receipt."""
        ns = require_text(namespace, "namespace", limit=256)
        did = require_text(decision_id, "decision_id", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        state = self._load_decision(ns, did, revision)
        if state["owner"] != actor:
            raise StageError("forbidden", "only the decision owner may run sensitivity")
        eff_weights = weights if weights is not None else state["weights"]
        eff_utilities = utilities if utilities is not None else state["utilities"]
        eff_dirs = directions if directions is not None else state["directions"]
        eff_selected = selected_option if selected_option is not None else state["selected_option"]
        eff_triggers = invalidation_triggers if invalidation_triggers is not None else state["invalidation_triggers"]
        receipt = compute_sensitivity_receipt(
            decision_id=did,
            decision_revision=state["revision"],
            decision_hash=state["decision_hash"],
            weights=eff_weights,
            utilities=eff_utilities,
            scenarios=scenarios,
            directions=eff_dirs,
            selected_option=eff_selected,
            invalidation_triggers=eff_triggers,
        )
        self._persist_receipt(receipt)
        return receipt

    def revise_decision(
        self,
        namespace: str,
        decision_id: str,
        command_key: str,
        *,
        expected_revision: int,
        weights: Mapping[str, Any] | None = None,
        utilities: Mapping[str, Mapping[str, Any]] | None = None,
        rationale: str | None = None,
        selected_option: str | None = None,
        clear_selected_option: bool = False,
        invalidation_triggers: Sequence[str] | None = None,
        scenarios: Sequence[Mapping[str, Any]] | None = None,
        directions: Mapping[str, str] | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        """Create a new decision revision and persist refreshed Decimal-exact artifacts."""
        ns = require_text(namespace, "namespace", limit=256)
        did = require_text(decision_id, "decision_id", limit=256)
        cmd_key = require_text(command_key, "command_key", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        if type(expected_revision) is not int or expected_revision < 1:
            raise StageError("invalid_revision", "expected_revision must be a positive integer")

        req_hash = sha256_json(
            {
                "expected_revision": expected_revision,
                "weights": {k: str(v) for k, v in sorted(weights.items())} if weights is not None else None,
                "utilities": (
                    {
                        opt: {k: str(v) if v is not None else None for k, v in sorted(vals.items())}
                        for opt, vals in sorted(utilities.items())
                    }
                    if utilities is not None
                    else None
                ),
                "rationale": rationale,
                "selected_option": selected_option,
                "clear_selected_option": clear_selected_option,
                "invalidation_triggers": list(invalidation_triggers) if invalidation_triggers is not None else None,
                "scenarios": list(scenarios or []),
                "directions": dict(directions) if directions is not None else None,
            }
        )
        prior_cmd = self.conn.execute(
            """
            SELECT request_hash, response_json FROM stage_decision_commands
            WHERE namespace = ? AND decision_id = ? AND principal_id = ? AND command_key = ?
            """,
            (ns, did, actor, cmd_key),
        ).fetchone()
        if prior_cmd is not None:
            if prior_cmd[0] != req_hash:
                raise StageError("idempotency_conflict", "command_key was already used with a different payload")
            cached: dict[str, Any] = json.loads(prior_cmd[1])
            cached["idempotent"] = True
            return cached

        current = self._load_decision(ns, did)
        if current["owner"] != actor:
            raise StageError("forbidden", "only the decision owner may revise this decision")
        if current["revision"] != expected_revision:
            raise StageError(
                "revision_conflict",
                f"expected revision {expected_revision}, found {current['revision']}",
            )

        next_rev = current["revision"] + 1
        eff_weights = weights if weights is not None else current["weights"]
        eff_utilities = utilities if utilities is not None else current["utilities"]
        eff_dirs = directions if directions is not None else current["directions"]
        eff_rationale = require_text(rationale, "rationale") if rationale is not None else current["rationale"]
        if clear_selected_option:
            eff_selected: str | None = None
        elif selected_option is not None:
            eff_selected = selected_option
        else:
            eff_selected = current["selected_option"]
        eff_triggers = invalidation_triggers if invalidation_triggers is not None else current["invalidation_triggers"]

        decision_hash = sha256_json(
            {
                "decision_id": did,
                "revision": next_rev,
                "weights": {k: str(v) for k, v in sorted(eff_weights.items())},
                "utilities": eff_utilities,
                "rationale": eff_rationale,
                "selected_option": eff_selected,
                "invalidation_triggers": list(eff_triggers),
            }
        )
        receipt = compute_sensitivity_receipt(
            decision_id=did,
            decision_revision=next_rev,
            decision_hash=decision_hash,
            weights=eff_weights,
            utilities=eff_utilities,
            scenarios=scenarios,
            directions=eff_dirs,
            selected_option=eff_selected,
            invalidation_triggers=eff_triggers,
        )
        updated: dict[str, Any] = {
            **current,
            "revision": next_rev,
            "decision_hash": decision_hash,
            "rationale": eff_rationale,
            "weights": receipt["weights"],
            "utilities": receipt["inputs"],
            "directions": receipt["tradeoff_matrix"]["directions"],
            "tradeoff_matrix": receipt["tradeoff_matrix"],
            "selected_option": receipt["selected_option"],
            "pareto_frontier": receipt["pareto_frontier"],
            "invalidation_triggers": receipt["invalidation_triggers"],
            "latest_receipt_id": receipt["receipt_id"],
            "latest_receipt": receipt,
            "updated_at_ms": self.now(),
        }
        updated["artifact"] = build_decision_exit_artifact(updated, receipt)

        cur = self.conn.execute(
            "UPDATE stage_decisions SET revision = ? WHERE namespace = ? AND decision_id = ? AND revision = ?",
            (next_rev, ns, did, expected_revision),
        )
        if cur.rowcount != 1:
            raise StageError("revision_conflict", "concurrent update detected")
        self.conn.execute(
            "INSERT INTO stage_decision_revisions VALUES (?, ?, ?)",
            (did, next_rev, canonical_json(updated)),
        )
        self._persist_receipt(receipt)
        self.conn.execute(
            "INSERT INTO stage_decision_commands VALUES (?, ?, ?, ?, ?, ?)",
            (ns, did, actor, cmd_key, req_hash, canonical_json(updated)),
        )
        result = dict(updated)
        result["idempotent"] = False
        return result

    def inspect_decision(
        self,
        namespace: str,
        decision_id: str,
        *,
        revision: int | None = None,
        principal_id: str,
    ) -> dict[str, Any]:
        ns = require_text(namespace, "namespace", limit=256)
        did = require_text(decision_id, "decision_id", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        state = self._load_decision(ns, did, revision)
        if state["owner"] != actor:
            raise StageError("forbidden", "only the decision owner may inspect this decision")
        return state

    def list_receipts(self, namespace: str, decision_id: str, *, principal_id: str) -> list[dict[str, Any]]:
        ns = require_text(namespace, "namespace", limit=256)
        did = require_text(decision_id, "decision_id", limit=256)
        actor = require_text(principal_id, "principal_id", limit=256)
        state = self._load_decision(ns, did)
        if state["owner"] != actor:
            raise StageError("forbidden", "only the decision owner may inspect receipts")
        rows = self.conn.execute(
            """
            SELECT content_json FROM stage_decision_sensitivity_receipts
            WHERE decision_id = ? ORDER BY decision_revision ASC, receipt_id ASC
            """,
            (did,),
        ).fetchall()
        return [json.loads(row[0]) for row in rows]

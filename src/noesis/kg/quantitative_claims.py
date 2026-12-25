"""Quantitative Claim Lowering & Epistemic Forecast Auditing via Chora (ADR-0017 / NOESIS-3510).

Lowers stated paper/filing formulas and cited ``INV-01`` SHA-256 constants
(``source_kind: "noesis_cited"`` with ``source_ref`` + ``source_digest``) into a canonical
``chora.model-v1`` manifest and executes fail-closed quantitative claim auditing:

- **Mandatory Sabotage Gate (Zero-Guess Law, CHORA-INV-03):** If a paper projection omits even 1
  critical assumption (e.g., ``discount_rate`` marked ``status == "unbound"`` /
  ``source_kind == "unbound"`` or referenced in formulas without a cited value), pre-flight halts
  BEFORE trajectory 0 with ``status == "needs_parameters"`` and Noesis records epistemic verdict
  ``ABSTAIN`` (never guesses).
- **Strict Provenance Gate:** ``source_kind == "caller_assumed"`` is rejected fail-closed when
  ``allow_caller_assumed == False`` (``provenance_rejected`` -> ``ABSTAIN``). Every
  ``noesis_cited`` parameter requires a valid ``source_ref`` and ``INV-01`` SHA-256 ``source_digest``
  (cross-verified against ``kb_spans`` when supplied).
- **Signed Epistemic Receipts:** Contradicted projections emit an Ed25519-signed ``REFUTED``
  receipt bound to ``model_sha256``, ``input_provenance_merkle_root``, and ``chora.witness-v1``;
  claims verified within the simulated envelope emit an Ed25519-signed ``VERIFIED`` receipt.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import math
import re
import struct
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ..errors import NoesisError
from ..mcp.tracing import VALID_CUSTODY_CLASSES
from ..times import now

CHORA_MODEL_SCHEMA = "chora.model-v1"
CHORA_MODEL_JSON_SCHEMA_URI = "https://krasforge.local/schemas/chora.model-v1.json"
CHORA_RECEIPT_SCHEMA = "chora.receipt-v1"
CHORA_WITNESS_SCHEMA = "chora.witness-v1"
QUANTITATIVE_AUDIT_RECEIPT_SCHEMA = "noesis.quantitative_audit_receipt-v1"

VALID_SOURCE_KINDS: frozenset[str] = frozenset(
    {
        "ast_extracted",
        "metron_attested",
        "noesis_cited",
        "morphe_lumped",
        "caller_assumed",
        "unbound",
    }
)
VALID_MODEL_MODES: frozenset[str] = frozenset({"discrete_step", "des_calendar", "ode_hybrid"})

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ASSIGN_EXPR_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)'?\s*=\s*(.+)$")

_BUILTIN_SYMBOLS: frozenset[str] = frozenset(
    {
        "t",
        "step",
        "dt",
        "min",
        "max",
        "abs",
        "exp",
        "log",
        "sqrt",
        "pow",
        "floor",
        "ceil",
        "round",
        "True",
        "False",
    }
)


def _fn_min(*args: float) -> float:
    return float(min(args))


def _fn_max(*args: float) -> float:
    return float(max(args))


def _fn_abs(x: float) -> float:
    return float(abs(x))


def _fn_exp(x: float) -> float:
    return float(math.exp(x))


def _fn_log(x: float) -> float:
    return float(math.log(x))


def _fn_sqrt(x: float) -> float:
    return float(math.sqrt(x))


def _fn_pow(x: float, y: float) -> float:
    return float(math.pow(x, y))


def _fn_floor(x: float) -> float:
    return float(math.floor(x))


def _fn_ceil(x: float) -> float:
    return float(math.ceil(x))


def _fn_round(x: float, n: float = 0.0) -> float:
    return float(round(x, int(n)))


_SAFE_FUNCS: Mapping[str, Callable[..., float]] = {
    "min": _fn_min,
    "max": _fn_max,
    "abs": _fn_abs,
    "exp": _fn_exp,
    "log": _fn_log,
    "sqrt": _fn_sqrt,
    "pow": _fn_pow,
    "floor": _fn_floor,
    "ceil": _fn_ceil,
    "round": _fn_round,
}

ChoraModelRunner = Callable[[Mapping[str, Any]], Mapping[str, Any]]


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _sha256_canonical(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _normalize_sha256_digest(raw: Any) -> str | None:
    """Accept 64-hex or ``sha256:<64-hex>`` and return canonical ``sha256:<64-hex>``, or None if invalid."""
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower()
    hex_part = text[7:] if text.startswith("sha256:") else text
    if not _SHA256_HEX_RE.fullmatch(hex_part):
        return None
    return f"sha256:{hex_part}"


def _extract_span_index(kb_spans: Mapping[str, Any] | Sequence[Any] | None) -> dict[str, dict[str, Any]]:
    """Index ``kb_spans`` by ``span_id`` and ``source_ref`` for INV-01 digest hydration & verification."""
    index: dict[str, dict[str, Any]] = {}
    if kb_spans is None:
        return index

    def _span_to_dict(raw: Any) -> dict[str, Any]:
        if isinstance(raw, Mapping):
            return dict(raw)
        as_dict = getattr(raw, "as_dict", None)
        if callable(as_dict):
            dumped = as_dict()
            if isinstance(dumped, Mapping):
                return dict(dumped)
        return {}

    if isinstance(kb_spans, Mapping):
        for key, value in kb_spans.items():
            entry = _span_to_dict(value)
            if entry:
                index[str(key)] = entry
                sid = entry.get("span_id")
                if isinstance(sid, str) and sid:
                    index[sid] = entry
                    index[f"span://{sid}"] = entry
                ref = entry.get("source_ref")
                if isinstance(ref, str) and ref:
                    index[ref] = entry
    else:
        for item in kb_spans:
            entry = _span_to_dict(item)
            if not entry:
                continue
            sid = entry.get("span_id")
            if isinstance(sid, str) and sid:
                index[sid] = entry
                index[f"span://{sid}"] = entry
            ref = entry.get("source_ref")
            if isinstance(ref, str) and ref:
                index[ref] = entry
    return index


def _extract_expr_names(expr: str) -> set[str]:
    """Parse an arithmetic/boolean expression via ``ast`` and collect referenced symbol names."""
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise NoesisError("invalid_expression", f"cannot parse expression {expr!r}: {exc.msg}") from exc
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
    return names


def _eval_ast_node(node: ast.AST, env: Mapping[str, float]) -> float | bool:
    if isinstance(node, ast.Expression):
        return _eval_ast_node(node.body, env)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return node.value
        if isinstance(node.value, (int, float)):
            return float(node.value)
        raise NoesisError("invalid_expression", f"unsupported literal {node.value!r}")
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise NoesisError("unbound_symbol", f"symbol {node.id!r} is unbound during evaluation")
        return float(env[node.id])
    if isinstance(node, ast.UnaryOp):
        operand = _eval_ast_node(node.operand, env)
        if isinstance(node.op, ast.UAdd):
            return +float(operand)
        if isinstance(node.op, ast.USub):
            return -float(operand)
        if isinstance(node.op, ast.Not):
            return not bool(operand)
        raise NoesisError("invalid_expression", f"unsupported unary op {type(node.op).__name__}")
    if isinstance(node, ast.BinOp):
        left = float(_eval_ast_node(node.left, env))
        right = float(_eval_ast_node(node.right, env))
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Div):
            if right == 0.0:
                raise NoesisError("division_by_zero", "division by zero in Chora expression")
            return left / right
        if isinstance(node.op, ast.Pow):
            return float(math.pow(left, right))
        if isinstance(node.op, ast.Mod):
            if right == 0.0:
                raise NoesisError("division_by_zero", "modulo by zero in Chora expression")
            return left % right
        raise NoesisError("invalid_expression", f"unsupported binary op {type(node.op).__name__}")
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(bool(_eval_ast_node(v, env)) for v in node.values)
        if isinstance(node.op, ast.Or):
            return any(bool(_eval_ast_node(v, env)) for v in node.values)
        raise NoesisError("invalid_expression", f"unsupported bool op {type(node.op).__name__}")
    if isinstance(node, ast.Compare):
        left_val = float(_eval_ast_node(node.left, env))
        for op, comparator in zip(node.ops, node.comparators, strict=True):
            right_val = float(_eval_ast_node(comparator, env))
            if isinstance(op, ast.Eq):
                ok = left_val == right_val
            elif isinstance(op, ast.NotEq):
                ok = left_val != right_val
            elif isinstance(op, ast.Lt):
                ok = left_val < right_val
            elif isinstance(op, ast.LtE):
                ok = left_val <= right_val
            elif isinstance(op, ast.Gt):
                ok = left_val > right_val
            elif isinstance(op, ast.GtE):
                ok = left_val >= right_val
            else:
                raise NoesisError("invalid_expression", f"unsupported comparison {type(op).__name__}")
            if not ok:
                return False
            left_val = right_val
        return True
    if isinstance(node, ast.IfExp):
        return (
            _eval_ast_node(node.body, env) if bool(_eval_ast_node(node.test, env)) else _eval_ast_node(node.orelse, env)
        )
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in _SAFE_FUNCS:
            raise NoesisError("invalid_expression", "only pure allowlisted math functions are permitted")
        if node.keywords:
            raise NoesisError("invalid_expression", "keyword arguments are not supported in Chora expressions")
        args = [float(_eval_ast_node(arg, env)) for arg in node.args]
        return float(_SAFE_FUNCS[node.func.id](*args))
    raise NoesisError("invalid_expression", f"disallowed AST construct: {type(node).__name__}")


def _eval_expr(expr: str, env: Mapping[str, float]) -> float | bool:
    tree = ast.parse(expr, mode="eval")
    return _eval_ast_node(tree, env)


def _compute_provenance_merkle_root(parameters: Mapping[str, Mapping[str, Any]]) -> str:
    """Compute a deterministic SHA-256 Merkle root over sorted parameter provenance leaves."""
    if not parameters:
        return hashlib.sha256(b"chora:provenance:empty").hexdigest()

    leaves: list[bytes] = []
    for name in sorted(parameters.keys()):
        param = parameters[name]
        leaf_payload = {
            "name": name,
            "source_kind": param.get("source_kind"),
            "status": param.get("status"),
            "source_ref": param.get("source_ref"),
            "source_digest": param.get("source_digest"),
            "value": param.get("value"),
        }
        leaves.append(hashlib.sha256(b"leaf:" + _canonical_json_bytes(leaf_payload)).digest())

    level = leaves
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            next_level.append(hashlib.sha256(b"node:" + level[idx] + level[idx + 1]).digest())
        level = next_level
    return level[0].hex()


def _parse_transition_expr(raw_expr: str) -> tuple[str, str]:
    match = _ASSIGN_EXPR_RE.fullmatch(raw_expr.strip())
    if match is None:
        raise NoesisError(
            "invalid_transition",
            f"transition expression {raw_expr!r} must have form 'var = rhs' or \"var' = rhs\"",
        )
    return match.group(1), match.group(2).strip()


def _normalize_transitions(claim_spec: Mapping[str, Any]) -> list[dict[str, str]]:
    transitions: list[dict[str, str]] = []
    raw_formulas = claim_spec.get("formulas")
    if isinstance(raw_formulas, Mapping):
        for target, rhs in raw_formulas.items():
            target_name = str(target).strip()
            if not _IDENT_RE.fullmatch(target_name):
                raise NoesisError("invalid_formula", f"invalid formula target identifier: {target_name!r}")
            transitions.append(
                {
                    "id": f"formula_{target_name}",
                    "target": target_name,
                    "expr": f"{target_name}' = {str(rhs).strip()}",
                }
            )
    elif isinstance(raw_formulas, Sequence) and not isinstance(raw_formulas, (str, bytes)):
        for idx, item in enumerate(raw_formulas, start=1):
            if isinstance(item, str):
                target, rhs = _parse_transition_expr(item)
                transitions.append({"id": f"formula_{idx}_{target}", "target": target, "expr": f"{target}' = {rhs}"})
            elif isinstance(item, Mapping):
                rhs_raw = str(item.get("expr", "")).strip()
                target_raw = item.get("target")
                if isinstance(target_raw, str) and target_raw.strip():
                    target = target_raw.strip()
                    expr_str = rhs_raw if "=" in rhs_raw and rhs_raw.startswith(target) else f"{target}' = {rhs_raw}"
                else:
                    target, rhs = _parse_transition_expr(rhs_raw)
                    expr_str = f"{target}' = {rhs}"
                transitions.append(
                    {
                        "id": str(item.get("id") or f"formula_{idx}_{target}"),
                        "target": target,
                        "expr": expr_str,
                    }
                )

    raw_transitions = claim_spec.get("transitions")
    if isinstance(raw_transitions, Sequence) and not isinstance(raw_transitions, (str, bytes)):
        for idx, item in enumerate(raw_transitions, start=1):
            if not isinstance(item, Mapping):
                raise NoesisError("invalid_transition", "each transition entry must be a mapping")
            raw_expr = str(item.get("expr", "")).strip()
            target_raw = item.get("target")
            if isinstance(target_raw, str) and target_raw.strip():
                target = target_raw.strip()
                expr_str = raw_expr if "=" in raw_expr else f"{target}' = {raw_expr}"
            else:
                target, rhs = _parse_transition_expr(raw_expr)
                expr_str = f"{target}' = {rhs}"
            transitions.append(
                {
                    "id": str(item.get("id") or f"tr_{idx}_{target}"),
                    "target": target,
                    "expr": expr_str,
                }
            )
    return transitions


def _normalize_invariants(claim_spec: Mapping[str, Any]) -> list[dict[str, str]]:
    invariants: list[dict[str, str]] = []
    raw_invariants = claim_spec.get("invariants")
    if isinstance(raw_invariants, Sequence) and not isinstance(raw_invariants, (str, bytes)):
        for idx, item in enumerate(raw_invariants, start=1):
            if not isinstance(item, Mapping):
                raise NoesisError("invalid_invariant", "each invariant must be a mapping")
            expr = str(item.get("expr", "")).strip()
            if not expr:
                raise NoesisError("invalid_invariant", "invariant requires non-empty expr")
            inv_entry: dict[str, str] = {
                "id": str(item.get("id") or f"inv_{idx}"),
                "expr": expr,
            }
            margin_expr = item.get("margin_expr")
            if isinstance(margin_expr, str) and margin_expr.strip():
                inv_entry["margin_expr"] = margin_expr.strip()
            invariants.append(inv_entry)

    claimed_bound = claim_spec.get("claimed_bound")
    if isinstance(claimed_bound, Mapping):
        metric = str(claimed_bound.get("metric", "")).strip()
        if not metric or not _IDENT_RE.fullmatch(metric):
            raise NoesisError("invalid_claimed_bound", f"claimed_bound requires valid metric name, got {metric!r}")
        if "op" in claimed_bound and "value" in claimed_bound:
            op = str(claimed_bound["op"]).strip()
            if op not in {">=", ">", "<=", "<", "=="}:
                raise NoesisError("invalid_claimed_bound", f"unsupported bound operator {op!r}")
            val = float(claimed_bound["value"])
            margin = f"{metric} - {val}" if op in {">=", ">"} else f"{val} - {metric}"
            invariants.append(
                {
                    "id": str(claimed_bound.get("id") or f"claimed_{metric}_bound"),
                    "expr": f"{metric} {op} {val}",
                    "margin_expr": margin,
                }
            )
        if "min" in claimed_bound or "lower" in claimed_bound:
            low_val = float(claimed_bound.get("min", claimed_bound.get("lower")))
            invariants.append(
                {
                    "id": f"claimed_{metric}_lower",
                    "expr": f"{metric} >= {low_val}",
                    "margin_expr": f"{metric} - {low_val}",
                }
            )
        if "max" in claimed_bound or "upper" in claimed_bound:
            high_val = float(claimed_bound.get("max", claimed_bound.get("upper")))
            invariants.append(
                {
                    "id": f"claimed_{metric}_upper",
                    "expr": f"{metric} <= {high_val}",
                    "margin_expr": f"{high_val} - {metric}",
                }
            )
    return invariants


def lower_quantitative_claim_to_chora(
    claim_spec: Mapping[str, Any],
    *,
    kb_spans: Mapping[str, Any] | Sequence[Any] | None = None,
    allow_caller_assumed: bool = False,
) -> dict[str, Any]:
    """Lower a paper/filing quantitative claim and ``INV-01`` constants into a canonical ``chora.model-v1`` manifest."""
    if not isinstance(claim_spec, Mapping):
        raise NoesisError("invalid_claim_spec", "claim_spec must be a mapping")

    span_index = _extract_span_index(kb_spans)

    claim_text = str(claim_spec.get("claim") or claim_spec.get("claim_text") or "").strip()
    raw_model_id = str(claim_spec.get("model_id") or claim_spec.get("claim_id") or "").strip()
    if not raw_model_id:
        raw_model_id = f"noesis_claim_{_sha256_canonical(claim_text or dict(claim_spec))[:12]}"

    mode = str(claim_spec.get("mode") or "discrete_step").strip()
    if mode not in VALID_MODEL_MODES:
        raise NoesisError("invalid_mode", f"mode {mode!r} must be one of {sorted(VALID_MODEL_MODES)}")

    custody_class = str(claim_spec.get("custody_class") or "public_reference").strip()
    if custody_class not in VALID_CUSTODY_CLASSES:
        raise NoesisError(
            "invalid_custody_class",
            f"custody_class {custody_class!r} must be one of {sorted(VALID_CUSTODY_CLASSES)}",
        )

    raw_state = claim_spec.get("state") or {}
    state: dict[str, dict[str, Any]] = {}
    if isinstance(raw_state, Mapping):
        for sname, sspec in sorted(raw_state.items()):
            key = str(sname).strip()
            if isinstance(sspec, Mapping):
                state[key] = {
                    "type": str(sspec.get("type", "f64")),
                    "init": float(sspec.get("init", 0.0)),
                }
            else:
                state[key] = {"type": "f64", "init": float(sspec)}

    raw_stoch = claim_spec.get("stochastic") or {}
    stochastic: dict[str, dict[str, Any]] = {}
    if isinstance(raw_stoch, Mapping):
        for vname, vspec in sorted(raw_stoch.items()):
            if not isinstance(vspec, Mapping) or "dist" not in vspec:
                raise NoesisError("invalid_stochastic", f"stochastic variable {vname!r} must specify dist")
            stochastic[str(vname).strip()] = dict(vspec)

    transitions = _normalize_transitions(claim_spec)
    invariants = _normalize_invariants(claim_spec)

    # Ensure every transition target exists in state (default init=0.0) so formulas evaluate cleanly.
    assigned_targets: set[str] = set()
    for tr in transitions:
        target = tr["target"]
        assigned_targets.add(target)
        if target not in state:
            state[target] = {"type": "f64", "init": 0.0}

    # Normalize declared parameters and hydrate/verify INV-01 digests from kb_spans
    raw_params = claim_spec.get("parameters") or {}
    if not isinstance(raw_params, Mapping):
        raise NoesisError("invalid_parameters", "parameters must be a mapping")

    parameters: dict[str, dict[str, Any]] = {}
    provenance_errors: list[str] = []

    for pname, pspec in sorted(raw_params.items()):
        name = str(pname).strip()
        if not _IDENT_RE.fullmatch(name):
            raise NoesisError("invalid_parameters", f"invalid parameter identifier: {name!r}")
        if pspec is None:
            parameters[name] = {"type": "f64", "status": "unbound", "source_kind": "unbound"}
            continue
        if not isinstance(pspec, Mapping):
            # Raw unattributed scalar is treated as caller_assumed (fails closed under strict mode)
            parameters[name] = {
                "type": "f64",
                "value": float(pspec),
                "status": "bound",
                "source_kind": "caller_assumed",
            }
            continue

        raw_status = str(pspec.get("status") or "").strip().lower()
        raw_kind = str(pspec.get("source_kind") or "").strip()
        raw_value = pspec.get("value")

        if raw_status == "unbound" or raw_kind == "unbound" or raw_value is None:
            parameters[name] = {
                "type": str(pspec.get("type", "f64")),
                "status": "unbound",
                "source_kind": "unbound",
            }
            if pspec.get("unit") is not None:
                parameters[name]["unit"] = str(pspec["unit"])
            continue

        source_kind = raw_kind or "noesis_cited"
        param_entry: dict[str, Any] = {
            "type": str(pspec.get("type", "f64")),
            "value": float(raw_value),
            "status": "bound",
            "source_kind": source_kind,
        }
        if pspec.get("unit") is not None:
            param_entry["unit"] = str(pspec["unit"])

        source_ref = pspec.get("source_ref")
        span_id = pspec.get("span_id")
        if source_ref is None and isinstance(span_id, str) and span_id.strip():
            source_ref = f"span://{span_id.strip()}"
        if isinstance(source_ref, str) and source_ref.strip():
            param_entry["source_ref"] = source_ref.strip()

        matched_span: dict[str, Any] | None = None
        for lookup in (span_id, source_ref):
            if isinstance(lookup, str) and lookup.strip() in span_index:
                matched_span = span_index[lookup.strip()]
                break

        raw_digest = pspec.get("source_digest") or pspec.get("quote_sha256")
        if raw_digest is None and matched_span is not None:
            raw_digest = matched_span.get("quote_sha256") or matched_span.get("source_digest")

        normalized_digest = _normalize_sha256_digest(raw_digest) if raw_digest is not None else None
        if normalized_digest is not None:
            param_entry["source_digest"] = normalized_digest
        elif raw_digest is not None:
            param_entry["source_digest"] = str(raw_digest)

        if matched_span is not None and normalized_digest is not None:
            span_digest = _normalize_sha256_digest(
                matched_span.get("quote_sha256") or matched_span.get("source_digest")
            )
            if span_digest is not None and span_digest != normalized_digest:
                provenance_errors.append(f"parameter {name!r} source_digest mismatches INV-01 kb_spans quote_sha256")

        parameters[name] = param_entry

    # Detect any implicit missing parameters referenced in formulas, transitions, invariants, or required_parameters
    referenced_names: set[str] = set()
    for tr in transitions:
        _, rhs = _parse_transition_expr(tr["expr"])
        referenced_names.update(_extract_expr_names(rhs))
    for inv in invariants:
        referenced_names.update(_extract_expr_names(inv["expr"]))
        if "margin_expr" in inv:
            referenced_names.update(_extract_expr_names(inv["margin_expr"]))

    required_extra = claim_spec.get("required_parameters") or ()
    if isinstance(required_extra, Sequence) and not isinstance(required_extra, (str, bytes)):
        for req_name in required_extra:
            cleaned = str(req_name).strip()
            if cleaned:
                referenced_names.add(cleaned)

    known_symbols = set(parameters.keys()) | set(state.keys()) | set(stochastic.keys()) | _BUILTIN_SYMBOLS
    for missing in sorted(referenced_names - known_symbols):
        parameters[missing] = {
            "type": "f64",
            "status": "unbound",
            "source_kind": "unbound",
        }

    # Determinism block
    raw_det = claim_spec.get("determinism") or {}
    det_map = raw_det if isinstance(raw_det, Mapping) else {}
    default_trajectories = 256 if stochastic else 1
    master_seed = int(det_map.get("master_seed", 20261225))
    trajectories = int(det_map.get("trajectories", default_trajectories))
    horizon_steps = int(det_map.get("horizon_steps", claim_spec.get("horizon_steps", 1)))
    if trajectories < 1:
        raise NoesisError("invalid_determinism", "trajectories must be >= 1")
    if horizon_steps < 1:
        raise NoesisError("invalid_determinism", "horizon_steps must be >= 1")

    determinism: dict[str, Any] = {
        "master_seed": master_seed,
        "trajectories": trajectories,
        "horizon_steps": horizon_steps,
        "fp_contract": "off",
        "reduction": "fixed_tree_4",
    }
    if "horizon_ns" in det_map:
        determinism["horizon_ns"] = int(det_map["horizon_ns"])

    policy_raw = claim_spec.get("provenance_policy")
    effective_allow_assumed = bool(allow_caller_assumed)
    if isinstance(policy_raw, Mapping) and "allow_caller_assumed" in policy_raw:
        effective_allow_assumed = bool(allow_caller_assumed and bool(policy_raw["allow_caller_assumed"]))

    model_body: dict[str, Any] = {
        "$schema": CHORA_MODEL_JSON_SCHEMA_URI,
        "schema": CHORA_MODEL_SCHEMA,
        "model_id": raw_model_id,
        "claim": claim_text,
        "mode": mode,
        "custody_class": custody_class,
        "determinism": determinism,
        "provenance_policy": {
            "allow_caller_assumed": effective_allow_assumed,
            "halt_on_unbound": True,
        },
        "parameters": dict(sorted(parameters.items())),
        "state": dict(sorted(state.items())),
        "stochastic": dict(sorted(stochastic.items())),
        "transitions": transitions,
        "invariants": invariants,
        "outputs": ["receipt", "min_violating_witness", "quantiles"],
    }

    model_sha256 = _sha256_canonical(model_body)
    merkle_root = _compute_provenance_merkle_root(model_body["parameters"])

    return model_body | {
        "model_sha256": model_sha256,
        "input_provenance_merkle_root": merkle_root,
        "provenance_errors": provenance_errors,
    }


def _preflight_validate_model(model: Mapping[str, Any]) -> tuple[str | None, list[str], list[str]]:
    """Run ADR-0017 CHORA-INV-03 pre-flight checks BEFORE trajectory 0.

    Returns ``(halt_status, missing_parameters, provenance_errors)``.
    """
    params = model.get("parameters")
    if not isinstance(params, Mapping):
        raise NoesisError("invalid_model", "chora.model-v1 requires parameters mapping")

    policy = model.get("provenance_policy")
    allow_assumed = bool(policy.get("allow_caller_assumed", False)) if isinstance(policy, Mapping) else False

    missing_params: list[str] = []
    provenance_errors: list[str] = [str(err) for err in model.get("provenance_errors", ()) if str(err)]

    for name in sorted(params.keys()):
        pspec = params[name]
        if not isinstance(pspec, Mapping):
            missing_params.append(str(name))
            continue
        status = str(pspec.get("status", "")).strip().lower()
        source_kind = str(pspec.get("source_kind", "")).strip()
        if status == "unbound" or source_kind == "unbound" or pspec.get("value") is None:
            missing_params.append(str(name))
            continue
        if source_kind not in VALID_SOURCE_KINDS:
            provenance_errors.append(f"parameter {name!r} has unknown source_kind={source_kind!r}")
            continue
        if source_kind == "caller_assumed" and not allow_assumed:
            provenance_errors.append(
                f"parameter {name!r} uses source_kind='caller_assumed' while allow_caller_assumed=false"
            )
            continue
        if source_kind == "noesis_cited":
            ref = pspec.get("source_ref")
            digest = _normalize_sha256_digest(pspec.get("source_digest"))
            if not isinstance(ref, str) or not ref.strip():
                provenance_errors.append(f"noesis_cited parameter {name!r} is missing source_ref")
            if digest is None:
                provenance_errors.append(
                    f"noesis_cited parameter {name!r} is missing valid INV-01 SHA-256 source_digest"
                )

    if missing_params:
        return "needs_parameters", sorted(set(missing_params)), provenance_errors
    if provenance_errors:
        return "provenance_rejected", [], provenance_errors
    return None, [], []


def _counter_u01(master_seed: int, trajectory_id: int, step: int, var_name: str, lane: int = 0) -> float:
    """Schedule-invariant counter-based PRNG returning a uniform float in ``(0, 1)``."""
    digest = hashlib.sha256(f"{master_seed}:{trajectory_id}:{step}:{var_name}:{lane}".encode()).digest()
    raw = int(struct.unpack(">Q", digest[:8])[0])
    # Map into (0, 1) open interval so log() is always finite
    return float((raw + 0.5) / float(1 << 64))


def _sample_stochastic(
    spec: Mapping[str, Any],
    *,
    master_seed: int,
    trajectory_id: int,
    step: int,
    var_name: str,
) -> float:
    dist = str(spec.get("dist", "")).strip().lower()
    u1 = _counter_u01(master_seed, trajectory_id, step, var_name, lane=0)
    u2 = _counter_u01(master_seed, trajectory_id, step, var_name, lane=1)
    if dist == "uniform":
        low = float(spec.get("low", 0.0))
        high = float(spec.get("high", 1.0))
        return low + (high - low) * u1
    if dist == "normal":
        mean = float(spec.get("mean", spec.get("mu", 0.0)))
        std = float(spec.get("std", spec.get("sigma", 1.0)))
        z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
        return mean + std * z
    if dist == "lognormal":
        mu = float(spec.get("mu", 0.0))
        sigma = float(spec.get("sigma", 0.1))
        z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
        return math.exp(mu + sigma * z)
    raise NoesisError("invalid_stochastic", f"unsupported stochastic distribution: {dist!r}")


def _quantile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 12)
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    frac = pos - lo
    val = sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac
    return round(val, 12)


def _run_local_chora_model(model: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministic local Chora ``chora.model-v1`` evaluator producing ``chora.receipt-v1`` & ``chora.witness-v1``."""
    det = model["determinism"]
    master_seed = int(det["master_seed"])
    trajectories = int(det["trajectories"])
    horizon_steps = int(det["horizon_steps"])

    params = model["parameters"]
    param_values: dict[str, float] = {str(k): float(v["value"]) for k, v in sorted(params.items())}
    state_defs: Mapping[str, Mapping[str, Any]] = model.get("state", {})
    stochastic_defs: Mapping[str, Mapping[str, Any]] = model.get("stochastic", {})
    transitions: Sequence[Mapping[str, Any]] = model.get("transitions", ())
    invariants: Sequence[Mapping[str, Any]] = model.get("invariants", ())

    parsed_transitions: list[tuple[str, str, str]] = []
    for tr in transitions:
        target, rhs = _parse_transition_expr(str(tr["expr"]))
        parsed_transitions.append((str(tr.get("id", target)), target, rhs))

    final_state_samples: dict[str, list[float]] = {str(k): [] for k in state_defs}
    min_witness: dict[str, Any] | None = None
    best_violation_key: tuple[int, float, int] | None = None
    violating_trajectories = 0

    for traj_id in range(trajectories):
        state_vals: dict[str, float] = {str(k): float(v.get("init", 0.0)) for k, v in sorted(state_defs.items())}
        traj_events: list[dict[str, Any]] = []
        traj_violated = False

        for step in range(1, horizon_steps + 1):
            env: dict[str, float] = dict(param_values)
            env.update(state_vals)
            env["t"] = float(step)
            env["step"] = float(step)
            env["dt"] = 1.0

            draws: dict[str, float] = {}
            for sname, sspec in sorted(stochastic_defs.items()):
                draw_val = _sample_stochastic(
                    sspec,
                    master_seed=master_seed,
                    trajectory_id=traj_id,
                    step=step,
                    var_name=sname,
                )
                draws[sname] = round(draw_val, 12)
                env[sname] = draw_val

            step_updates: dict[str, float] = {}
            for _tid, target, rhs in parsed_transitions:
                val = float(_eval_expr(rhs, env))
                if not math.isfinite(val):
                    raise NoesisError("non_finite_evaluation", f"non-finite value for {target!r} at step {step}")
                state_vals[target] = val
                env[target] = val
                step_updates[target] = round(val, 12)

            traj_events.append(
                {
                    "step": step,
                    "stochastic": draws,
                    "state": dict(sorted(step_updates.items())),
                }
            )

            for inv in invariants:
                inv_id = str(inv["id"])
                passed = bool(_eval_expr(str(inv["expr"]), env))
                if not passed:
                    margin = (
                        float(_eval_expr(str(inv["margin_expr"]), env))
                        if isinstance(inv.get("margin_expr"), str) and inv["margin_expr"].strip()
                        else -1.0
                    )
                    traj_violated = True
                    # Shortest violating step first, then most negative margin, then smallest trajectory_id
                    vkey = (step, margin, traj_id)
                    if best_violation_key is None or vkey < best_violation_key:
                        best_violation_key = vkey
                        min_witness = {
                            "schema": CHORA_WITNESS_SCHEMA,
                            "trajectory_id": traj_id,
                            "step": step,
                            "invariant_id": inv_id,
                            "invariant_expr": str(inv["expr"]),
                            "margin": round(margin, 12),
                            "parameter_point": dict(sorted(param_values.items())),
                            "state_at_violation": {k: round(v, 12) for k, v in sorted(state_vals.items())},
                            "ordered_events": list(traj_events),
                        }
                    break
            if traj_violated:
                break

        if traj_violated:
            violating_trajectories += 1
        for k, v in state_vals.items():
            final_state_samples.setdefault(k, []).append(v)

    quantiles: dict[str, dict[str, float]] = {}
    for k in sorted(final_state_samples.keys()):
        vals = sorted(final_state_samples[k])
        if vals:
            mean_val = sum(vals) / len(vals)
            quantiles[k] = {
                "min": round(vals[0], 12),
                "p05": _quantile(vals, 0.05),
                "p50": _quantile(vals, 0.50),
                "p95": _quantile(vals, 0.95),
                "max": round(vals[-1], 12),
                "mean": round(mean_val, 12),
            }

    status = "invariant_violated" if min_witness is not None else "verified_envelope"
    output_summary = {
        "status": status,
        "trajectories_executed": trajectories,
        "violating_trajectories": violating_trajectories,
        "quantiles": quantiles,
        "witness": min_witness,
    }
    return {
        "schema": CHORA_RECEIPT_SCHEMA,
        "status": status,
        "model_sha256": model["model_sha256"],
        "input_provenance_merkle_root": model["input_provenance_merkle_root"],
        "master_seed": master_seed,
        "trajectories_executed": trajectories,
        "violating_trajectories": violating_trajectories,
        "quantiles": quantiles,
        "witness": min_witness,
        "output_sha256": _sha256_canonical(output_summary),
    }


def _sign_receipt(
    body: Mapping[str, Any],
    *,
    signing_key: ed25519.Ed25519PrivateKey | None = None,
) -> dict[str, Any]:
    """Attach canonical ``receipt_sha256`` and an Ed25519 signature over the receipt body."""
    key = signing_key or ed25519.Ed25519PrivateKey.generate()
    pub_pem = (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    key_id = hashlib.sha256(pub_pem.encode("ascii")).hexdigest()[:16]
    canonical = _canonical_json_bytes(body)
    receipt_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_bytes = key.sign(canonical)
    return dict(body) | {
        "receipt_sha256": receipt_sha256,
        "signature": {
            "algorithm": "ed25519",
            "key_id": key_id,
            "public_key_pem": pub_pem,
            "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
        },
    }


def verify_quantitative_audit_receipt(
    receipt: Mapping[str, Any],
    *,
    trusted_public_key_pem: str | None = None,
) -> bool:
    """Offline cryptographic verification of a signed ``noesis.quantitative_audit_receipt-v1`` receipt."""
    if not isinstance(receipt, Mapping) or receipt.get("schema") != QUANTITATIVE_AUDIT_RECEIPT_SCHEMA:
        return False
    sig_block = receipt.get("signature")
    expected_sha = receipt.get("receipt_sha256")
    if not isinstance(sig_block, Mapping) or not isinstance(expected_sha, str):
        return False
    if sig_block.get("algorithm") != "ed25519":
        return False
    pub_pem = sig_block.get("public_key_pem")
    sig_b64 = sig_block.get("signature_b64")
    if not isinstance(pub_pem, str) or not isinstance(sig_b64, str):
        return False
    if trusted_public_key_pem is not None and pub_pem.strip() != trusted_public_key_pem.strip():
        return False

    body = {k: v for k, v in receipt.items() if k not in {"receipt_sha256", "signature"}}
    canonical = _canonical_json_bytes(body)
    if hashlib.sha256(canonical).hexdigest() != expected_sha:
        return False

    try:
        loaded = serialization.load_pem_public_key(pub_pem.encode("ascii"))
        if not isinstance(loaded, ed25519.Ed25519PublicKey):
            return False
        loaded.verify(base64.b64decode(sig_b64), canonical)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def audit_quantitative_claim(
    claim_spec: Mapping[str, Any],
    *,
    chora_runner: ChoraModelRunner | None = None,
    kb_spans: Mapping[str, Any] | Sequence[Any] | None = None,
    allow_caller_assumed: bool = False,
    signing_key: ed25519.Ed25519PrivateKey | None = None,
) -> dict[str, Any]:
    """Audit a quantitative research claim by lowering to ``chora.model-v1`` and enforcing zero-guess gates.

    - Any ``unbound`` parameter halts BEFORE trajectory 0 with ``needs_parameters`` -> ``verdict == "ABSTAIN"``.
    - Disallowed ``caller_assumed`` or invalid ``noesis_cited`` provenance halts BEFORE trajectory 0 -> ``ABSTAIN``.
    - Contradicted forecast emits a signed ``REFUTED`` receipt bound to ``model_sha256``,
      ``input_provenance_merkle_root``, and ``chora.witness-v1``.
    - Verified forecast emits a signed ``VERIFIED`` receipt.
    """
    if claim_spec.get("schema") == CHORA_MODEL_SCHEMA and "model_sha256" in claim_spec:
        model: dict[str, Any] = dict(claim_spec)
    else:
        model = lower_quantitative_claim_to_chora(
            claim_spec,
            kb_spans=kb_spans,
            allow_caller_assumed=allow_caller_assumed,
        )

    model_sha256 = str(model["model_sha256"])
    merkle_root = str(model["input_provenance_merkle_root"])
    master_seed = int(model["determinism"]["master_seed"])
    custody_class = str(model.get("custody_class", "public_reference"))

    halt_status, missing_params, provenance_errors = _preflight_validate_model(model)
    if halt_status is not None:
        chora_receipt: dict[str, Any] = {
            "schema": CHORA_RECEIPT_SCHEMA,
            "status": halt_status,
            "model_sha256": model_sha256,
            "input_provenance_merkle_root": merkle_root,
            "master_seed": master_seed,
            "trajectories_executed": 0,
            "missing_parameters": missing_params,
            "provenance_errors": provenance_errors,
            "witness": None,
            "output_sha256": _sha256_canonical(
                {
                    "status": halt_status,
                    "missing_parameters": missing_params,
                    "provenance_errors": provenance_errors,
                }
            ),
        }
        body: dict[str, Any] = {
            "schema": QUANTITATIVE_AUDIT_RECEIPT_SCHEMA,
            "verdict": "ABSTAIN",
            "reason": halt_status,
            "chora_status": halt_status,
            "model_id": str(model["model_id"]),
            "claim": str(model.get("claim", "")),
            "custody_class": custody_class,
            "model_sha256": model_sha256,
            "input_provenance_merkle_root": merkle_root,
            "master_seed": master_seed,
            "trajectories_executed": 0,
            "missing_parameters": missing_params,
            "provenance_errors": provenance_errors,
            "quantiles": {},
            "witness": None,
            "witness_sha256": None,
            "chora_receipt": chora_receipt,
            "issued_at": now(),
        }
        return _sign_receipt(body, signing_key=signing_key)

    runner_raw = dict(chora_runner(model)) if chora_runner is not None else _run_local_chora_model(model)

    chora_status = str(runner_raw.get("status", "")).strip()
    trajectories_executed = int(runner_raw.get("trajectories_executed", 0))
    quantiles = dict(runner_raw.get("quantiles", {})) if isinstance(runner_raw.get("quantiles"), Mapping) else {}
    runner_missing = [str(p) for p in runner_raw.get("missing_parameters", ()) if str(p)]
    runner_prov_errors = [str(e) for e in runner_raw.get("provenance_errors", ()) if str(e)]

    raw_witness = runner_raw.get("witness") or runner_raw.get("min_violating_witness")
    witness: dict[str, Any] | None = None
    if isinstance(raw_witness, Mapping):
        witness = dict(raw_witness)
        witness.setdefault("schema", CHORA_WITNESS_SCHEMA)

    if chora_status == "needs_parameters":
        verdict = "ABSTAIN"
        reason = "needs_parameters"
    elif chora_status == "provenance_rejected":
        verdict = "ABSTAIN"
        reason = "provenance_rejected"
    elif chora_status == "budget_exceeded":
        verdict = "ABSTAIN"
        reason = "budget_exceeded"
    elif chora_status == "invariant_violated":
        verdict = "REFUTED"
        reason = "invariant_violated"
        if witness is None:
            witness = {
                "schema": CHORA_WITNESS_SCHEMA,
                "trajectory_id": 0,
                "step": 1,
                "invariant_id": "runner_reported_violation",
                "parameter_point": {k: float(v["value"]) for k, v in sorted(model["parameters"].items())},
                "ordered_events": [],
            }
    elif chora_status == "verified_envelope":
        verdict = "VERIFIED"
        reason = "verified_envelope"
    else:
        raise NoesisError("invalid_chora_status", f"unexpected chora receipt status: {chora_status!r}")

    witness_sha256 = _sha256_canonical(witness) if witness is not None else None
    normalized_chora_receipt: dict[str, Any] = {
        "schema": CHORA_RECEIPT_SCHEMA,
        "status": chora_status,
        "model_sha256": model_sha256,
        "input_provenance_merkle_root": merkle_root,
        "master_seed": master_seed,
        "trajectories_executed": trajectories_executed,
        "quantiles": quantiles,
        "witness": witness,
        "output_sha256": str(runner_raw.get("output_sha256") or _sha256_canonical(runner_raw)),
    }
    if runner_missing:
        normalized_chora_receipt["missing_parameters"] = runner_missing
    if runner_prov_errors:
        normalized_chora_receipt["provenance_errors"] = runner_prov_errors

    receipt_body: dict[str, Any] = {
        "schema": QUANTITATIVE_AUDIT_RECEIPT_SCHEMA,
        "verdict": verdict,
        "reason": reason,
        "chora_status": chora_status,
        "model_id": str(model["model_id"]),
        "claim": str(model.get("claim", "")),
        "custody_class": custody_class,
        "model_sha256": model_sha256,
        "input_provenance_merkle_root": merkle_root,
        "master_seed": master_seed,
        "trajectories_executed": trajectories_executed,
        "missing_parameters": runner_missing,
        "provenance_errors": runner_prov_errors,
        "quantiles": quantiles,
        "witness": witness,
        "witness_sha256": witness_sha256,
        "chora_receipt": normalized_chora_receipt,
        "issued_at": now(),
    }
    return _sign_receipt(receipt_body, signing_key=signing_key)

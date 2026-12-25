"""Logos Stratified Datalog Closure & Minimal Epistemic Cutset Bridge (ADR-009 / NOESIS-3302).

Lowers active bounded KB subgraphs into ``logos.datalog-check-v1`` payloads
(``effective_control``, ``bitemporal_functional_conflict``, ``supply_chain_exposure``)
and ``logos.opt-problem-v1`` (``kind = "cutset"``) payloads, with optional HTTP delegation
to ``Logos :8300`` and deterministic offline evaluation so ``kg_audit_path`` works fully offline.
"""

from __future__ import annotations

import itertools
import json
import os
import urllib.error
import urllib.request
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from ..errors import NoesisError
from ..kb.text import sha256 as sha256_text
from ..mcp.tracing import trace_outgoing_call
from ..times import AsOf
from .ppr_bridge import KgAssertionRow, ProjectedGraph, project_bitemporal_graph, verify_assertion_evidence
from .registry import KbRegistry, load_predicates

DATALOG_SCHEMA = "logos.datalog-check-v1"
OPT_PROBLEM_SCHEMA = "logos.opt-problem-v1"

CONTROL_PREDICATES: frozenset[str] = frozenset({"owns_equity", "controls", "subsidiary_of", "beneficial_owner_of"})
DEPENDENCY_PREDICATES: frozenset[str] = frozenset({"depends_on", "supplies_to"})
RISK_PREDICATES: frozenset[str] = frozenset({"affected_by_advisory", "known_risk_class", "sanctioned_by"})


def build_datalog_payload(
    graph: ProjectedGraph,
    *,
    functional_predicates: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Lower active KB assertions into a deterministic ``logos.datalog-check-v1`` payload."""
    pred_defs = load_predicates()
    func_preds = (
        sorted(set(functional_predicates))
        if functional_predicates is not None
        else sorted(name for name, pdef in pred_defs.items() if pdef.functional)
    )
    facts: list[dict[str, Any]] = []
    for asrt in sorted(graph.assertions, key=lambda a: a.assertion_id):
        facts.append(
            {
                "assertion_id": asrt.assertion_id,
                "subject_id": asrt.subject_id,
                "predicate": asrt.predicate,
                "object_entity_id": asrt.object_entity_id,
                "literal_num": asrt.literal_num,
                "literal_text": asrt.literal_text,
                "unit_ucum": asrt.unit_ucum,
                "stance": asrt.stance,
                "origin_cluster_id": asrt.origin_cluster_id,
                "valid_from": asrt.valid_from,
                "valid_to": asrt.valid_to,
            }
        )
    return {
        "schema": DATALOG_SCHEMA,
        "kb_id": graph.kb_id,
        "as_of": graph.as_of.as_dict(),
        "rulesets": [
            "effective_control",
            "bitemporal_functional_conflict",
            "supply_chain_exposure",
        ],
        "functional_predicates": func_preds,
        "facts": facts,
    }


def _windows_overlap(
    start_a: str | None,
    end_a: str | None,
    start_b: str | None,
    end_b: str | None,
) -> bool:
    if end_a is not None and start_b is not None and end_a < start_b:
        return False
    return not (end_b is not None and start_a is not None and end_b < start_a)


def _target_key(asrt: KgAssertionRow) -> str:
    if asrt.object_entity_id is not None:
        return f"ent:{asrt.object_entity_id}"
    if asrt.literal_num is not None:
        return f"num:{asrt.literal_num}:{asrt.unit_ucum or ''}"
    return f"txt:{asrt.literal_text or ''}"


def _evaluate_datalog_locally(
    graph: ProjectedGraph,
    functional_predicates: Sequence[str],
) -> dict[str, Any]:
    """Deterministic stratified Datalog evaluator for offline parity with Logos Soufflé rules."""
    support_edges = [a for a in graph.assertions if a.stance == "SUPPORTS"]

    # 1. effective_control transitive closure (cycle-safe fixed point)
    # Normalize direction: controller -> controlled
    direct_control: dict[tuple[str, str], list[KgAssertionRow]] = defaultdict(list)
    for asrt in support_edges:
        if asrt.object_entity_id is None or asrt.predicate not in CONTROL_PREDICATES:
            continue
        if asrt.predicate == "subsidiary_of":
            # A subsidiary_of B  =>  B controls A
            controller, controlled = asrt.object_entity_id, asrt.subject_id
        else:
            controller, controlled = asrt.subject_id, asrt.object_entity_id
        if controller != controlled:
            direct_control[(controller, controlled)].append(asrt)

    # Map (controller, controlled) -> set of supporting assertion_ids (shortest deterministic witness)
    closure: dict[tuple[str, str], tuple[str, ...]] = {}
    for pair, rows in sorted(direct_control.items()):
        closure[pair] = (sorted(r.assertion_id for r in rows)[0],)

    changed = True
    while changed:
        changed = False
        snapshot = list(sorted(closure.items()))
        by_left: dict[str, list[tuple[str, tuple[str, ...]]]] = defaultdict(list)
        for (u, v), witness in snapshot:
            by_left[u].append((v, witness))
        for (u, v), w_uv in snapshot:
            for w, w_vw in by_left.get(v, ()):
                if u == w:
                    continue
                if (u, w) not in closure:
                    closure[(u, w)] = tuple(sorted(set(w_uv) | set(w_vw)))
                    changed = True

    effective_control: list[dict[str, Any]] = []
    for (controller, controlled), witness_ids in sorted(closure.items()):
        is_inferred = (controller, controlled) not in direct_control
        effective_control.append(
            {
                "controller_id": controller,
                "controlled_id": controlled,
                "inferred": is_inferred,
                "supporting_assertion_ids": list(witness_ids),
            }
        )

    # 2. bitemporal_functional_conflict
    func_set = set(functional_predicates)
    by_subj_pred: dict[tuple[str, str], list[KgAssertionRow]] = defaultdict(list)
    for asrt in support_edges:
        if asrt.predicate in func_set:
            by_subj_pred[(asrt.subject_id, asrt.predicate)].append(asrt)

    functional_conflicts: list[dict[str, Any]] = []
    for (subj, pred), items in sorted(by_subj_pred.items()):
        ordered = sorted(items, key=lambda a: a.assertion_id)
        for i in range(len(ordered)):
            for j in range(i + 1, len(ordered)):
                a, b = ordered[i], ordered[j]
                if _target_key(a) == _target_key(b):
                    continue
                if _windows_overlap(a.valid_from, a.valid_to, b.valid_from, b.valid_to):
                    functional_conflicts.append(
                        {
                            "subject_id": subj,
                            "predicate": pred,
                            "assertion_a": a.assertion_id,
                            "value_a": _target_key(a),
                            "assertion_b": b.assertion_id,
                            "value_b": _target_key(b),
                            "origin_a": a.origin_cluster_id,
                            "origin_b": b.origin_cluster_id,
                        }
                    )

    # 3. supply_chain_exposure: transitive depends_on/supplies_to reaching risk/advisory/sanction node
    dep_adj: dict[str, list[tuple[str, str]]] = defaultdict(list)
    risks: dict[str, list[KgAssertionRow]] = defaultdict(list)
    for asrt in support_edges:
        if asrt.object_entity_id is not None and asrt.predicate in DEPENDENCY_PREDICATES:
            if asrt.predicate == "supplies_to":
                # A supplies_to B => B depends on A
                dep_adj[asrt.object_entity_id].append((asrt.subject_id, asrt.assertion_id))
            else:
                dep_adj[asrt.subject_id].append((asrt.object_entity_id, asrt.assertion_id))
        if asrt.predicate in RISK_PREDICATES:
            risks[asrt.subject_id].append(asrt)

    exposures: list[dict[str, Any]] = []
    for node in sorted(graph.entities.keys()):
        visited: set[str] = {node}
        queue: list[tuple[str, tuple[str, ...]]] = [(node, ())]
        while queue:
            curr, chain = queue.pop(0)
            for risk_asrt in sorted(risks.get(curr, ()), key=lambda a: a.assertion_id):
                exposures.append(
                    {
                        "entity_id": node,
                        "via_entity_id": curr,
                        "risk_predicate": risk_asrt.predicate,
                        "risk_target": risk_asrt.object_entity_id or risk_asrt.literal_text,
                        "risk_assertion_id": risk_asrt.assertion_id,
                        "dependency_assertion_ids": list(chain),
                        "hops": len(chain),
                    }
                )
            for nxt, aid in sorted(dep_adj.get(curr, ())):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, (*chain, aid)))

    exposures.sort(key=lambda item: (str(item["entity_id"]), int(item["hops"]), str(item["risk_assertion_id"])))
    return {
        "effective_control": effective_control,
        "bitemporal_functional_conflicts": functional_conflicts,
        "supply_chain_exposure": exposures,
    }


def build_cutset_payload(
    kb_id: str,
    source_entity: str,
    target_entity: str,
    supporting_paths: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Lower derivation paths into a ``logos.opt-problem-v1`` (``kind = "cutset"``) optimization problem."""
    path_sets: list[list[str]] = []
    all_origins: set[str] = set()
    for path in supporting_paths:
        origins = sorted({str(o) for o in path.get("origins", ())})
        if origins:
            path_sets.append(origins)
            all_origins.update(origins)
    return {
        "schema": OPT_PROBLEM_SCHEMA,
        "kind": "cutset",
        "kb_id": kb_id,
        "source_entity": source_entity,
        "target_entity": target_entity,
        "variables": sorted(all_origins),
        "clauses": path_sets,
        "objective": "minimize_cardinality",
    }


def solve_minimal_cutset_locally(clauses: Sequence[Sequence[str]]) -> list[str]:
    """Exact deterministic minimal hitting set (epistemic cutset) over origin-cluster path sets."""
    non_empty = [frozenset(c) for c in clauses if c]
    if not non_empty:
        return []
    # Deduplicate and drop supersets (if A subset B, hitting A automatically hits B)
    unique = sorted(set(non_empty), key=lambda s: (len(s), sorted(s)))
    minimal_clauses: list[frozenset[str]] = []
    for clause in unique:
        if not any(existing.issubset(clause) for existing in minimal_clauses):
            minimal_clauses.append(clause)

    universe = sorted({item for clause in minimal_clauses for item in clause})
    # Exact search for small-to-moderate origin universes; deterministic greedy fallback for huge instances
    if len(universe) <= 20:
        for size in range(1, len(universe) + 1):
            for combo in itertools.combinations(universe, size):
                chosen = set(combo)
                if all(chosen & clause for clause in minimal_clauses):
                    return list(combo)
    # Deterministic greedy hitting set fallback
    uncovered = list(minimal_clauses)
    chosen_list: list[str] = []
    while uncovered:
        best_elem = min(
            universe,
            key=lambda elem: (-sum(1 for clause in uncovered if elem in clause), elem),
        )
        chosen_list.append(best_elem)
        uncovered = [clause for clause in uncovered if best_elem not in clause]
    return sorted(chosen_list)


def _try_logos_post(
    logos_url: str,
    path: str,
    payload: Mapping[str, Any],
    *,
    tool_name: str | None = None,
    custody_class: str | None = None,
) -> dict[str, Any] | None:
    resolved_tool = tool_name or (
        "logos/datalog_check"
        if "datalog" in path
        else "logos/solve_opt"
        if "solve-opt" in path
        else f"logos/{path.strip('/').split('/')[-1].replace('-', '_')}"
    )
    body_payload: dict[str, Any] = dict(payload)
    headers: dict[str, str] = {"Content-Type": "application/json"}
    with trace_outgoing_call(resolved_tool, custody_class=custody_class, args_payload=payload) as call:
        if call.meta:
            body_payload["_meta"] = dict(call.meta)
            headers.update(call.headers)
        req = urllib.request.Request(
            logos_url.rstrip("/") + path,
            data=json.dumps(body_payload, sort_keys=True).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status != 200:
                    call.record_http_status(int(resp.status))
                    return None
                decoded = json.loads(resp.read().decode("utf-8"))
                if isinstance(decoded, dict):
                    call.record_response(decoded, http_status=int(resp.status))
                    return decoded
                return None
        except urllib.error.HTTPError as exc:
            call.record_http_status(int(exc.code))
            return None
        except (OSError, urllib.error.URLError, ValueError) as exc:
            call.record_exception(exc)
            return None


def _enumerate_simple_paths(
    assertions: Sequence[KgAssertionRow],
    source_id: str,
    target_id: str,
    *,
    max_hops: int,
    stance: str,
    max_paths: int = 32,
) -> list[dict[str, Any]]:
    """Enumerate deterministic simple paths between ``source_id`` and ``target_id`` of a given stance."""
    adj: dict[str, list[tuple[str, KgAssertionRow]]] = defaultdict(list)
    for asrt in sorted(assertions, key=lambda a: a.assertion_id):
        if asrt.object_entity_id is None or asrt.stance != stance:
            continue
        adj[asrt.subject_id].append((asrt.object_entity_id, asrt))
        adj[asrt.object_entity_id].append((asrt.subject_id, asrt))

    found: list[dict[str, Any]] = []

    def dfs(curr: str, visited: set[str], edge_chain: list[KgAssertionRow], node_chain: list[str]) -> None:
        if len(found) >= max_paths:
            return
        if curr == target_id and edge_chain:
            origins = sorted({e.origin_cluster_id for e in edge_chain})
            found.append(
                {
                    "nodes": list(node_chain),
                    "hops": len(edge_chain),
                    "assertion_ids": [e.assertion_id for e in edge_chain],
                    "predicates": [e.predicate for e in edge_chain],
                    "origins": origins,
                }
            )
            return
        if len(edge_chain) >= max_hops:
            return
        for nxt, edge in adj.get(curr, ()):
            if nxt in visited:
                continue
            visited.add(nxt)
            edge_chain.append(edge)
            node_chain.append(nxt)
            dfs(nxt, visited, edge_chain, node_chain)
            node_chain.pop()
            edge_chain.pop()
            visited.remove(nxt)

    dfs(source_id, {source_id}, [], [source_id])
    found.sort(key=lambda p: (int(p["hops"]), p["assertion_ids"]))
    return found


def audit_path(
    registry: KbRegistry,
    kb_id: str,
    source_entity: str,
    target_entity: str,
    *,
    max_hops: int = 4,
    valid_at: str | None = None,
    recorded_at: str | None = None,
    attach_kb_ids: Sequence[str] | None = None,
    logos_url: str | None = None,
    artifacts_dir: Path | None = None,
) -> dict[str, Any]:
    """Audit supporting/refuting paths between two entities with Logos Datalog closure & minimal epistemic cutset."""
    if not 1 <= max_hops <= 8:
        raise NoesisError("invalid_query", "max_hops must be between 1 and 8")

    record = registry.kb_get(kb_id)
    point = AsOf.of(valid_at, recorded_at)
    graph = project_bitemporal_graph(registry, kb_id, as_of=point, attach_kb_ids=attach_kb_ids)

    if source_entity not in graph.entities:
        raise NoesisError("unknown_entity", f"source entity {source_entity!r} not found in KB {kb_id!r}")
    if target_entity not in graph.entities:
        raise NoesisError("unknown_entity", f"target entity {target_entity!r} not found in KB {kb_id!r}")

    supporting_paths = _enumerate_simple_paths(
        graph.assertions, source_entity, target_entity, max_hops=max_hops, stance="SUPPORTS"
    )
    refuting_paths = _enumerate_simple_paths(
        graph.assertions, source_entity, target_entity, max_hops=max_hops, stance="REFUTES"
    )

    datalog_payload = build_datalog_payload(graph)
    cutset_payload = build_cutset_payload(kb_id, source_entity, target_entity, supporting_paths)

    endpoint = logos_url or os.environ.get("NOESIS_LOGOS_URL", "").strip()
    backend = "local_logos"
    datalog_result: dict[str, Any] | None = None
    cutset_origins: list[str] | None = None

    if endpoint:
        remote_dl = _try_logos_post(
            endpoint,
            "/api/v1/datalog-check",
            datalog_payload,
            tool_name="logos/datalog_check",
            custody_class=record.manifest.custody_class,
        )
        remote_opt = _try_logos_post(
            endpoint,
            "/api/v1/solve-opt",
            cutset_payload,
            tool_name="logos/solve_opt",
            custody_class=record.manifest.custody_class,
        )
        if remote_dl is not None and remote_opt is not None:
            datalog_result = remote_dl
            raw_cut = remote_opt.get("cutset")
            if isinstance(raw_cut, list):
                cutset_origins = [str(x) for x in raw_cut]
                backend = "logos"

    if datalog_result is None:
        datalog_result = _evaluate_datalog_locally(graph, datalog_payload["functional_predicates"])
    if cutset_origins is None:
        cutset_origins = solve_minimal_cutset_locally(cutset_payload["clauses"])

    # Verify INV-01..03 over all assertions touched by supporting or refuting paths
    touched_ids = {aid for path in (*supporting_paths, *refuting_paths) for aid in path["assertion_ids"]}
    touched_assertions = [a for a in graph.assertions if a.assertion_id in touched_ids]
    evidence_check = verify_assertion_evidence(
        touched_assertions,
        graph.spans_by_assertion,
        capture_root=record.capture_root,
        min_independent_origins=record.manifest.policy.min_independent_origins,
    )

    # Determine path-level epistemic verdict
    bitemporal_conflicts = datalog_result.get("bitemporal_functional_conflicts", [])
    if evidence_check["span_failures"]:
        verdict = "ABSTAIN"
        reason = "span_integrity_failed"
    elif supporting_paths and refuting_paths:
        verdict = "ABSTAIN"
        reason = "contradiction"
    elif supporting_paths:
        # Cutset size equals the minimum number of independent origins required to sever all paths!
        if len(cutset_origins) >= record.manifest.policy.min_independent_origins:
            verdict = "SUPPORTED"
            reason = "corroborated_independent_paths"
        else:
            verdict = "ABSTAIN"
            reason = "single_origin_fragility"
    elif refuting_paths:
        refute_origins = {o for p in refuting_paths for o in p["origins"]}
        verdict = "REFUTED" if len(refute_origins) >= record.manifest.policy.min_independent_origins else "ABSTAIN"
        reason = "corroborated_refutation" if verdict == "REFUTED" else "insufficient_independent_origins"
    else:
        verdict = "ABSTAIN"
        reason = "no_path_found"

    receipt_seed = json.dumps(
        {
            "kb_id": kb_id,
            "source": source_entity,
            "target": target_entity,
            "as_of": point.as_dict(),
            "cutset": cutset_origins,
            "supporting": [p["assertion_ids"] for p in supporting_paths],
            "refuting": [p["assertion_ids"] for p in refuting_paths],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    receipt_id = f"lg_{sha256_text(receipt_seed)[:16]}"

    result: dict[str, Any] = {
        "kb_id": kb_id,
        "custody_class": record.manifest.custody_class,
        "backend": backend,
        "receipt_id": receipt_id,
        "as_of": point.as_dict(),
        "source_entity": graph.entities[source_entity].as_dict(),
        "target_entity": graph.entities[target_entity].as_dict(),
        "verdict": verdict,
        "reason": reason,
        "path_count": len(supporting_paths) + len(refuting_paths),
        "supporting_paths": supporting_paths,
        "refuting_paths": refuting_paths,
        "minimal_epistemic_cutset": cutset_origins,
        "cutset_size": len(cutset_origins),
        "effective_control": datalog_result.get("effective_control", []),
        "bitemporal_functional_conflicts": bitemporal_conflicts,
        "supply_chain_exposure": datalog_result.get("supply_chain_exposure", []),
        "span_failures": evidence_check["span_failures"],
        "logos_datalog_payload": datalog_payload,
        "logos_cutset_payload": cutset_payload,
    }
    if artifacts_dir is not None:
        artifacts_dir.mkdir(parents=True, exist_ok=True)
    return result

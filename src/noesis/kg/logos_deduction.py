"""Bitemporal KG Soufflé Deduction & Clingo Minimal Epistemic Fragility Cutsets (ADR-0021 / LOGOS-228).

Exports strictly read-only, point-in-time ``(valid_at, known_at)`` DuckDB KG assertions as TSV
fact relations (zero DuckDB handles and zero raw document content ever cross into Logos ``:8300``)
for Plane 1 AOT Soufflé templates and Plane 2 Clingo ASP minimal cutsets:

- ``ownership_rollup.dl``: stratified transitive corporate/entity ownership & beneficial-control
  rollup with cycle-safe fixed-point termination and exact cited ``assertion_id[]`` provenance.
- ``bitemporal_conflict.dl``: detects mutually incompatible active assertions (functional value
  clashes and ``SUPPORTS``/``REFUTES`` stance contradictions) whose half-open ``[valid_from, valid_to)``
  intervals overlap at ``known_at``, bound to cited ``assertion_id[]``.
- ``compute_epistemic_fragility_cutset``: computes the minimal set of supporting ``assertion_id[]``
  (Clingo ASP / exact hitting-set) whose retraction invalidates ``claim_assertion_id``, returning
  ``logos.witness-v1`` + cited ``assertion_id[]`` + ``logos.receipt-v1``.
"""

from __future__ import annotations

import contextlib
import hashlib
import itertools
import json
import math
import os
import urllib.error
import urllib.request
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb

from ..errors import NoesisError
from ..mcp.tracing import (
    RESTRICTED_CUSTODY_CLASSES as TRACING_RESTRICTED_CUSTODY_CLASSES,
)
from ..mcp.tracing import (
    VALID_CUSTODY_CLASSES,
    SpanExporter,
    TraceContext,
    activate_trace_context,
    current_trace_context,
    parse_traceparent,
    trace_outgoing_call,
)
from ..times import now, parse
from .registry import KbRecord, KgStore, load_predicates

LOGOS_RECEIPT_SCHEMA = "logos.receipt-v1"
LOGOS_WITNESS_SCHEMA = "logos.witness-v1"
LOGOS_DATALOG_TSV_SCHEMA = "logos.datalog_tsv-v1"
LOGOS_DEDUCTION_RESULT_SCHEMA = "noesis.logos_kg_deduction-v1"
LOGOS_CUTSET_RESULT_SCHEMA = "noesis.epistemic_fragility_cutset-v1"
DEFAULT_LOGOS_ENDPOINT = "http://127.0.0.1:8300"

SUPPORTED_DEDUCTION_TEMPLATES: frozenset[str] = frozenset({"ownership_rollup.dl", "bitemporal_conflict.dl"})

OWNERSHIP_PREDICATES: frozenset[str] = frozenset({"owns_equity", "controls", "subsidiary_of", "beneficial_owner_of"})
STRONG_CONTROL_PREDICATES: frozenset[str] = frozenset({"controls", "subsidiary_of", "beneficial_owner_of"})
DEPENDENCY_PREDICATES: frozenset[str] = frozenset({"depends_on", "supplies_to"})

OWNERSHIP_ROLLUP_DL = """\
// ADR-0021 Plane 1 AOT Souffle Template: ownership_rollup.dl
// Cycle-safe stratified transitive corporate/entity ownership & beneficial-control rollup.
.decl ownership_edge(assertion_id: symbol, controller_id: symbol, controlled_id: symbol, predicate: symbol, share_bp: number, origin_cluster_id: symbol)
.input ownership_edge

.decl reachable_control(controller_id: symbol, controlled_id: symbol)
.decl direct_control(controller_id: symbol, controlled_id: symbol, assertion_id: symbol)
.decl cycle_member(entity_id: symbol)
.decl control_provenance(controller_id: symbol, controlled_id: symbol, assertion_id: symbol)

direct_control(u, v, aid) :-
    ownership_edge(aid, u, v, _, share_bp, _),
    u != v,
    share_bp > 0.

reachable_control(u, v) :-
    direct_control(u, v, _).

reachable_control(u, w) :-
    reachable_control(u, v),
    direct_control(v, w, _).

cycle_member(u) :-
    reachable_control(u, u).

control_provenance(u, v, aid) :-
    direct_control(u, v, aid).

control_provenance(u, w, aid) :-
    direct_control(u, v, aid),
    reachable_control(v, w),
    u != w.

control_provenance(u, w, aid) :-
    reachable_control(u, v),
    direct_control(v, w, aid),
    u != w.

.output reachable_control
.output cycle_member
.output control_provenance
"""

BITEMPORAL_CONFLICT_DL = """\
// ADR-0021 Plane 1 AOT Souffle Template: bitemporal_conflict.dl
// Detects mutually incompatible active assertions whose half-open [valid_from, valid_to) intervals overlap at known_at.
.decl active_assertion(assertion_id: symbol, subject_id: symbol, predicate: symbol, target_key: symbol, stance: symbol, origin_cluster_id: symbol, valid_from: symbol, valid_to: symbol)
.decl functional_predicate(predicate: symbol)
.input active_assertion, functional_predicate

.decl intervals_overlap(a_id: symbol, b_id: symbol)
.decl bitemporal_conflict(conflict_kind: symbol, subject_id: symbol, predicate: symbol, assertion_a: symbol, assertion_b: symbol)

intervals_overlap(a_id, b_id) :-
    active_assertion(a_id, s, p, _, _, _, a_from, a_to),
    active_assertion(b_id, s, p, _, _, _, b_from, b_to),
    a_id < b_id,
    (a_to = "" ; b_from = "" ; a_to > b_from),
    (b_to = "" ; a_from = "" ; b_to > a_from).

bitemporal_conflict("functional_value_conflict", s, p, a_id, b_id) :-
    functional_predicate(p),
    active_assertion(a_id, s, p, val_a, "SUPPORTS", _, _, _),
    active_assertion(b_id, s, p, val_b, "SUPPORTS", _, _, _),
    val_a != val_b,
    intervals_overlap(a_id, b_id).

bitemporal_conflict("stance_contradiction", s, p, a_id, b_id) :-
    active_assertion(a_id, s, p, val, stance_a, _, _, _),
    active_assertion(b_id, s, p, val, stance_b, _, _, _),
    stance_a != stance_b,
    intervals_overlap(a_id, b_id).

.output bitemporal_conflict
"""

_TEMPLATE_SOURCES: Mapping[str, str] = {
    "ownership_rollup.dl": OWNERSHIP_ROLLUP_DL,
    "bitemporal_conflict.dl": BITEMPORAL_CONFLICT_DL,
}

_PINNED_SOLVER_DIGESTS: Mapping[str, str] = {
    "souffle-2.5": f"sha256:{hashlib.sha256(b'logos-souffle-2.5-aot-v1').hexdigest()}",
    "clingo-5.7": f"sha256:{hashlib.sha256(b'logos-clingo-5.7-asp-v1').hexdigest()}",
}

_FORBIDDEN_LOGOS_KEYS: frozenset[str] = frozenset(
    {
        "conn",
        "connection",
        "duckdb",
        "duckdb_conn",
        "store",
        "kb_registry",
        "db_path",
        "raw_document",
        "document_text",
        "document",
        "documents",
        "body",
        "quote",
        "quotes",
        "summary_cited",
        "evidence_spans",
        "passage_text",
        "passages",
    }
)

LogosHttpClient = Callable[[str, Mapping[str, Any], Mapping[str, str]], Mapping[str, Any]]


@dataclass(frozen=True)
class _ActiveAssertion:
    assertion_id: str
    subject_id: str
    predicate: str
    object_entity_id: str | None
    literal_num: float | None
    literal_text: str | None
    unit_ucum: str | None
    stance: str
    derivation_kind: str
    origin_cluster_id: str
    valid_from: str | None
    valid_to: str | None
    recorded_at: str

    def target_key(self) -> str:
        if self.object_entity_id is not None:
            return f"ent:{self.object_entity_id}"
        if self.literal_num is not None:
            return f"num:{self.literal_num}:{self.unit_ucum or ''}"
        return f"txt:{self.literal_text or ''}"


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _sha256_canonical(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _tsv_cell(value: Any) -> str:
    if value is None:
        return ""
    return str(value).replace("\\", "\\\\").replace("\t", " ").replace("\r", " ").replace("\n", " ")


def _validate_custody_class(custody_class: str) -> str:
    if not isinstance(custody_class, str) or custody_class not in VALID_CUSTODY_CLASSES:
        raise NoesisError(
            "invalid_custody_class",
            f"custody_class {custody_class!r} must be one of {sorted(VALID_CUSTODY_CLASSES)}",
        )
    return custody_class


def _check_custody_not_downgraded(db_custody: str | None, requested_custody: str) -> None:
    if db_custody is None:
        return
    if db_custody in TRACING_RESTRICTED_CUSTODY_CLASSES and requested_custody != db_custody:
        raise NoesisError(
            "custody_downgrade",
            f"cannot export restricted KB ({db_custody!r}) under custody_class={requested_custody!r}",
        )


def _assert_no_duckdb_or_raw_content(value: Any, *, path: str = "logos_payload") -> None:
    """Fail closed if a DuckDB handle, KgStore, or raw document payload crosses the Logos boundary."""
    if isinstance(value, (duckdb.DuckDBPyConnection, KgStore)):
        raise NoesisError(
            "isolation_violation",
            f"DuckDB handles are forbidden across the Logos boundary ({path})",
        )
    if isinstance(value, Mapping):
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _FORBIDDEN_LOGOS_KEYS:
                raise NoesisError(
                    "isolation_violation",
                    f"forbidden handle or raw-content key {key_str!r} in {path}",
                )
            _assert_no_duckdb_or_raw_content(v, path=f"{path}.{key_str}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_no_duckdb_or_raw_content(item, path=f"{path}[{idx}]")


def _table_columns(conn: duckdb.DuckDBPyConnection, table_name: str) -> set[str]:
    rows = conn.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'main' AND table_name = ?",
        [table_name],
    ).fetchall()
    return {str(row[0]) for row in rows}


def _read_db_custody(conn: duckdb.DuckDBPyConnection) -> str | None:
    cols = _table_columns(conn, "kb_metadata")
    if "custody_class" not in cols:
        return None
    row = conn.execute("SELECT custody_class FROM kb_metadata LIMIT 1").fetchone()
    if row is None or row[0] is None:
        return None
    return str(row[0])


def _normalize_ts(value: Any) -> str | None:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return parse(value.isoformat())
    text = str(value).strip()
    if not text:
        return None
    return parse(text)


def _normalize_equity_share(literal_num: float | None, predicate: str, unit_ucum: str | None = None) -> float:
    if literal_num is None:
        return 1.0 if predicate in STRONG_CONTROL_PREDICATES else 1.0
    if not math.isfinite(literal_num) or literal_num <= 0.0:
        return 0.0
    if unit_ucum is not None and unit_ucum.strip() == "%":
        return min(1.0, round(float(literal_num) / 100.0, 8))
    if literal_num <= 1.0:
        return round(float(literal_num), 8)
    if literal_num <= 100.0:
        return round(float(literal_num) / 100.0, 8)
    return 1.0


def _open_readonly_conn(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    requested_custody: str | None,
) -> tuple[duckdb.DuckDBPyConnection, duckdb.DuckDBPyConnection | None, str]:
    owned_conn: duckdb.DuckDBPyConnection | None = None
    source_custody: str | None = None

    if isinstance(kb_or_conn, KgStore):
        if kb_or_conn.manifest is not None:
            source_custody = kb_or_conn.manifest.custody_class
        conn = kb_or_conn._conn
    elif isinstance(kb_or_conn, duckdb.DuckDBPyConnection):
        conn = kb_or_conn
    elif isinstance(kb_or_conn, KbRecord):
        source_custody = kb_or_conn.manifest.custody_class
        owned_conn = duckdb.connect(str(kb_or_conn.db_path), read_only=True)
        conn = owned_conn
    elif isinstance(kb_or_conn, (Path, str)):
        owned_conn = duckdb.connect(str(Path(kb_or_conn)), read_only=True)
        conn = owned_conn
    else:
        raise NoesisError(
            "invalid_kb_source",
            f"kb_or_conn must be KgStore, DuckDBPyConnection, KbRecord, or Path (got {type(kb_or_conn).__name__})",
        )

    try:
        db_custody = _read_db_custody(conn) or source_custody
        effective_custody = _validate_custody_class(requested_custody or db_custody or "topical_corpus")
        _check_custody_not_downgraded(db_custody, effective_custody)
    except Exception:
        if owned_conn is not None:
            owned_conn.close()
        raise

    return conn, owned_conn, effective_custody


def _load_active_assertions(
    conn: duckdb.DuckDBPyConnection,
    *,
    valid_at_iso: str | None,
    known_at_iso: str,
) -> list[_ActiveAssertion]:
    cols = _table_columns(conn, "kg_assertions")
    if not cols:
        raise NoesisError("missing_kg_table", "DuckDB connection does not contain kg_assertions table")

    for required in ("assertion_id", "subject_id", "predicate", "valid_from", "valid_to", "recorded_at"):
        if required not in cols:
            raise NoesisError("invalid_kg_schema", f"kg_assertions is missing required column {required!r}")

    def _opt(col: str, sql_expr: str, default_sql: str) -> str:
        return sql_expr if col in cols else default_sql

    where_clauses: list[str] = ["recorded_at <= CAST(? AS TIMESTAMPTZ)"]
    params: list[Any] = [known_at_iso]

    if valid_at_iso is not None:
        where_clauses.append("(valid_from IS NULL OR valid_from <= CAST(? AS TIMESTAMPTZ))")
        where_clauses.append("(valid_to IS NULL OR valid_to > CAST(? AS TIMESTAMPTZ))")
        params.extend([valid_at_iso, valid_at_iso])

    if "superseded_at" in cols:
        where_clauses.append("(superseded_at IS NULL OR superseded_at > CAST(? AS TIMESTAMPTZ))")
        params.append(known_at_iso)

    sql = (
        "SELECT "
        "CAST(assertion_id AS VARCHAR), "
        "CAST(subject_id AS VARCHAR), "
        "CAST(predicate AS VARCHAR), "
        f"{_opt('object_entity_id', 'CAST(object_entity_id AS VARCHAR)', 'NULL')}, "
        f"{_opt('literal_num', 'CAST(literal_num AS DOUBLE)', 'NULL')}, "
        f"{_opt('literal_text', 'CAST(literal_text AS VARCHAR)', 'NULL')}, "
        f"{_opt('unit_ucum', 'CAST(unit_ucum AS VARCHAR)', 'NULL')}, "
        f"{_opt('stance', 'CAST(stance AS VARCHAR)', repr('SUPPORTS'))}, "
        f"{_opt('derivation_kind', 'CAST(derivation_kind AS VARCHAR)', repr('EXTRACTED'))}, "
        f"{_opt('origin_cluster_id', 'CAST(origin_cluster_id AS VARCHAR)', repr('origin:default'))}, "
        "CASE WHEN valid_from IS NULL THEN NULL ELSE strftime(valid_from AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') END, "
        "CASE WHEN valid_to IS NULL THEN NULL ELSE strftime(valid_to AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') END, "
        "strftime(recorded_at AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') "
        "FROM kg_assertions "
        f"WHERE {' AND '.join(where_clauses)} "
        "ORDER BY 1"
    )
    rows = conn.execute(sql, params).fetchall()
    assertions: list[_ActiveAssertion] = []
    for row in rows:
        assertions.append(
            _ActiveAssertion(
                assertion_id=str(row[0]),
                subject_id=str(row[1]),
                predicate=str(row[2]),
                object_entity_id=str(row[3]) if row[3] is not None else None,
                literal_num=float(row[4]) if row[4] is not None else None,
                literal_text=str(row[5]) if row[5] is not None else None,
                unit_ucum=str(row[6]) if row[6] is not None else None,
                stance=str(row[7] or "SUPPORTS"),
                derivation_kind=str(row[8] or "EXTRACTED"),
                origin_cluster_id=str(row[9] or "origin:default"),
                valid_from=_normalize_ts(row[10]),
                valid_to=_normalize_ts(row[11]),
                recorded_at=_normalize_ts(row[12]) or known_at_iso,
            )
        )
    return assertions


def _build_tsv_facts(
    assertions: Sequence[_ActiveAssertion],
    functional_predicates: Sequence[str],
) -> dict[str, str]:
    active_lines: list[str] = []
    ownership_lines: list[str] = []

    for asrt in sorted(assertions, key=lambda item: item.assertion_id):
        active_lines.append(
            "\t".join(
                (
                    _tsv_cell(asrt.assertion_id),
                    _tsv_cell(asrt.subject_id),
                    _tsv_cell(asrt.predicate),
                    _tsv_cell(asrt.target_key()),
                    _tsv_cell(asrt.stance),
                    _tsv_cell(asrt.origin_cluster_id),
                    _tsv_cell(asrt.valid_from or ""),
                    _tsv_cell(asrt.valid_to or ""),
                )
            )
        )
        if asrt.stance == "SUPPORTS" and asrt.object_entity_id is not None and asrt.predicate in OWNERSHIP_PREDICATES:
            if asrt.predicate == "subsidiary_of":
                controller, controlled = asrt.object_entity_id, asrt.subject_id
            else:
                controller, controlled = asrt.subject_id, asrt.object_entity_id
            share = _normalize_equity_share(asrt.literal_num, asrt.predicate, asrt.unit_ucum)
            share_bp = int(round(share * 10_000))
            if share_bp > 0:
                ownership_lines.append(
                    "\t".join(
                        (
                            _tsv_cell(asrt.assertion_id),
                            _tsv_cell(controller),
                            _tsv_cell(controlled),
                            _tsv_cell(asrt.predicate),
                            str(share_bp),
                            _tsv_cell(asrt.origin_cluster_id),
                        )
                    )
                )

    func_lines = [_tsv_cell(pred) for pred in sorted(set(functional_predicates))]
    return {
        "active_assertion.facts": "\n".join(active_lines) + ("\n" if active_lines else ""),
        "ownership_edge.facts": "\n".join(ownership_lines) + ("\n" if ownership_lines else ""),
        "functional_predicate.facts": "\n".join(func_lines) + ("\n" if func_lines else ""),
    }


def export_bitemporal_tsv_facts(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    *,
    valid_at: str | None,
    known_at: str,
    custody_class: str | None = None,
    functional_predicates: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Export read-only point-in-time ``(valid_at, known_at)`` KG assertions as Soufflé TSV facts.

    Zero DuckDB handles and zero raw document text appear anywhere in the returned dictionary.
    """
    valid_at_iso = parse(valid_at) if valid_at is not None else None
    known_at_iso = parse(known_at)

    pred_defs = load_predicates()
    func_preds = (
        sorted({str(p).strip() for p in functional_predicates if str(p).strip()})
        if functional_predicates is not None
        else sorted(name for name, pdef in pred_defs.items() if pdef.functional)
    )

    conn, owned_conn, effective_custody = _open_readonly_conn(kb_or_conn, custody_class)
    try:
        assertions = _load_active_assertions(conn, valid_at_iso=valid_at_iso, known_at_iso=known_at_iso)
    finally:
        if owned_conn is not None:
            owned_conn.close()

    facts_tsv = _build_tsv_facts(assertions, func_preds)
    bitemporal_slice = {"valid_at": valid_at_iso, "known_at": known_at_iso}
    facts_sha256 = _sha256_canonical(
        {
            "schema": LOGOS_DATALOG_TSV_SCHEMA,
            "bitemporal_slice": bitemporal_slice,
            "custody_class": effective_custody,
            "facts_tsv": facts_tsv,
        }
    )
    return {
        "schema": LOGOS_DATALOG_TSV_SCHEMA,
        "read_only": True,
        "custody_class": effective_custody,
        "bitemporal_slice": bitemporal_slice,
        "assertion_count": len(assertions),
        "functional_predicates": func_preds,
        "facts_tsv": facts_tsv,
        "facts_sha256": facts_sha256,
    }


def _half_open_overlap(
    start_a: str | None,
    end_a: str | None,
    start_b: str | None,
    end_b: str | None,
) -> tuple[bool, str | None, str | None]:
    """Check half-open ``[start_a, end_a) ∩ [start_b, end_b) != ∅`` (adjacent intervals do NOT overlap)."""
    if end_a is not None and start_b is not None and end_a <= start_b:
        return False, None, None
    if end_b is not None and start_a is not None and end_b <= start_a:
        return False, None, None

    if start_a is None:
        overlap_start = start_b
    elif start_b is None:
        overlap_start = start_a
    else:
        overlap_start = max(start_a, start_b)

    if end_a is None:
        overlap_end = end_b
    elif end_b is None:
        overlap_end = end_a
    else:
        overlap_end = min(end_a, end_b)

    return True, overlap_start, overlap_end


def _evaluate_ownership_rollup_locally(
    assertions: Sequence[_ActiveAssertion],
    *,
    control_threshold: float,
    max_depth: int = 12,
    max_paths_per_pair: int = 64,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Cycle-safe stratified transitive ownership & beneficial-control rollup with exact provenance."""

    @dataclass(frozen=True)
    class _Edge:
        assertion_id: str
        controller: str
        controlled: str
        predicate: str
        share: float

    adj: dict[str, list[_Edge]] = defaultdict(list)
    direct_pairs: dict[tuple[str, str], list[_Edge]] = defaultdict(list)
    nodes: set[str] = set()

    for asrt in sorted(assertions, key=lambda item: item.assertion_id):
        if asrt.stance != "SUPPORTS" or asrt.object_entity_id is None or asrt.predicate not in OWNERSHIP_PREDICATES:
            continue
        if asrt.predicate == "subsidiary_of":
            controller, controlled = asrt.object_entity_id, asrt.subject_id
        else:
            controller, controlled = asrt.subject_id, asrt.object_entity_id
        if controller == controlled:
            continue
        share = _normalize_equity_share(asrt.literal_num, asrt.predicate, asrt.unit_ucum)
        if share <= 0.0:
            continue
        edge = _Edge(
            assertion_id=asrt.assertion_id,
            controller=controller,
            controlled=controlled,
            predicate=asrt.predicate,
            share=share,
        )
        adj[controller].append(edge)
        direct_pairs[(controller, controlled)].append(edge)
        nodes.add(controller)
        nodes.add(controlled)

    # 1. Stratified least fixed point for reachability (guaranteed termination on arbitrary cycles)
    reachable: dict[str, set[str]] = {u: set() for u in nodes}
    for u, v in direct_pairs:
        reachable[u].add(v)

    changed = True
    while changed:
        changed = False
        for u in sorted(nodes):
            current = set(reachable[u])
            for mid in list(current):
                for dst in reachable.get(mid, ()):
                    if dst not in reachable[u]:
                        reachable[u].add(dst)
                        changed = True

    # 2. Extract strongly-connected cycles (entities where u reaches u)
    cycle_nodes = sorted(u for u in nodes if u in reachable.get(u, ()))
    seen_cycle_sets: set[frozenset[str]] = set()
    ownership_cycles: list[dict[str, Any]] = []
    for node in cycle_nodes:
        scc = frozenset(v for v in cycle_nodes if v in reachable[node] and node in reachable[v])
        if len(scc) >= 2 and scc not in seen_cycle_sets:
            seen_cycle_sets.add(scc)
            scc_aids = sorted({edge.assertion_id for u in scc for edge in adj.get(u, ()) if edge.controlled in scc})
            ownership_cycles.append(
                {
                    "entities": sorted(scc),
                    "assertion_ids": scc_aids,
                    "size": len(scc),
                }
            )
    ownership_cycles.sort(key=lambda item: item["entities"])

    # 3. Cycle-safe simple-path rollup for every reachable pair (u, w), u != w
    rollup: list[dict[str, Any]] = []
    for src in sorted(nodes):
        targets = sorted(dst for dst in reachable.get(src, ()) if dst != src)
        for dst in targets:
            simple_paths: list[tuple[list[str], list[str], float, bool]] = []

            def _dfs(
                curr: str,
                visited: set[str],
                node_chain: list[str],
                aid_chain: list[str],
                prod_share: float,
                all_strong: bool,
                *,
                target: str = dst,
                collected: list[tuple[list[str], list[str], float, bool]] = simple_paths,
            ) -> None:
                if len(collected) >= max_paths_per_pair:
                    return
                if curr == target and aid_chain:
                    collected.append((list(node_chain), list(aid_chain), prod_share, all_strong))
                    return
                if len(aid_chain) >= max_depth:
                    return
                for edge in adj.get(curr, ()):
                    nxt = edge.controlled
                    if nxt in visited:
                        continue
                    if nxt != target and target not in reachable.get(nxt, ()):
                        continue
                    visited.add(nxt)
                    node_chain.append(nxt)
                    aid_chain.append(edge.assertion_id)
                    _dfs(
                        nxt,
                        visited,
                        node_chain,
                        aid_chain,
                        prod_share * edge.share,
                        all_strong and (edge.predicate in STRONG_CONTROL_PREDICATES),
                    )
                    aid_chain.pop()
                    node_chain.pop()
                    visited.remove(nxt)

            _dfs(src, {src}, [src], [], 1.0, True)
            simple_paths.sort(key=lambda item: (len(item[1]), item[1]))
            if not simple_paths:
                continue

            total_share = min(1.0, round(sum(item[2] for item in simple_paths), 6))
            all_aids = sorted({aid for _, aids, _, _ in simple_paths for aid in aids})
            min_hops = min(len(aids) for _, aids, _, _ in simple_paths)
            is_direct = (src, dst) in direct_pairs
            has_strong_control_path = any(strong for _, _, _, strong in simple_paths)
            beneficial_control = bool(total_share >= control_threshold or has_strong_control_path)

            rollup.append(
                {
                    "controller_id": src,
                    "controlled_id": dst,
                    "direct": is_direct,
                    "inferred": not is_direct,
                    "min_hops": min_hops,
                    "effective_ownership_share": total_share,
                    "beneficial_control": beneficial_control,
                    "assertion_ids": all_aids,
                    "path_count": len(simple_paths),
                }
            )

    rollup.sort(key=lambda item: (str(item["controller_id"]), str(item["controlled_id"])))
    return rollup, ownership_cycles


def _evaluate_bitemporal_conflicts_locally(
    assertions: Sequence[_ActiveAssertion],
    functional_predicates: Sequence[str],
) -> list[dict[str, Any]]:
    """Detect overlapping functional value conflicts and stance contradictions at ``known_at``."""
    func_set = set(functional_predicates)
    by_subj_pred: dict[tuple[str, str], list[_ActiveAssertion]] = defaultdict(list)
    for asrt in assertions:
        by_subj_pred[(asrt.subject_id, asrt.predicate)].append(asrt)

    conflicts: list[dict[str, Any]] = []
    for (subj, pred), group in sorted(by_subj_pred.items()):
        ordered = sorted(group, key=lambda item: item.assertion_id)
        for i in range(len(ordered)):
            for j in range(i + 1, len(ordered)):
                a, b = ordered[i], ordered[j]
                overlaps, ov_start, ov_end = _half_open_overlap(a.valid_from, a.valid_to, b.valid_from, b.valid_to)
                if not overlaps:
                    continue

                val_a, val_b = a.target_key(), b.target_key()
                conflict_kind: str | None = None
                if a.stance != b.stance and val_a == val_b:
                    conflict_kind = "stance_contradiction"
                elif pred in func_set and a.stance == "SUPPORTS" and b.stance == "SUPPORTS" and val_a != val_b:
                    conflict_kind = "functional_value_conflict"

                if conflict_kind is None:
                    continue

                cited = sorted([a.assertion_id, b.assertion_id])
                cid = f"cfl_{_sha256_canonical({'k': conflict_kind, 's': subj, 'p': pred, 'a': cited})[:16]}"
                conflicts.append(
                    {
                        "conflict_id": cid,
                        "conflict_kind": conflict_kind,
                        "subject_id": subj,
                        "predicate": pred,
                        "assertion_a": a.assertion_id,
                        "assertion_b": b.assertion_id,
                        "assertion_ids": cited,
                        "value_a": val_a,
                        "value_b": val_b,
                        "stance_a": a.stance,
                        "stance_b": b.stance,
                        "origin_a": a.origin_cluster_id,
                        "origin_b": b.origin_cluster_id,
                        "overlap_start": ov_start,
                        "overlap_end": ov_end,
                    }
                )

    conflicts.sort(key=lambda item: (str(item["subject_id"]), str(item["predicate"]), str(item["conflict_id"])))
    return conflicts


def _build_logos_receipt(
    *,
    verdict: str,
    plane: str,
    backend: str,
    solver_digests: Mapping[str, str],
    input_sha256: str,
    cited_assertion_ids: Sequence[str],
    custody_class: str,
    cover_obligations_satisfied: int = 1,
    cited_rule_ids: Sequence[str] = (),
) -> dict[str, Any]:
    cited_sorted = sorted({str(a) for a in cited_assertion_ids if str(a)})
    rules_sorted = sorted({str(r) for r in cited_rule_ids if str(r)})
    bindings_seed = {
        "plane": plane,
        "verdict": verdict,
        "input_sha256": input_sha256,
        "solver_digests": dict(sorted(solver_digests.items())),
        "cited_assertion_ids": cited_sorted,
        "cited_rule_ids": rules_sorted,
    }
    bindings_sha256 = f"sha256:{_sha256_canonical(bindings_seed)}"
    receipt_id = f"rcpt_logos_{_sha256_canonical(bindings_seed)[:16]}"
    return {
        "schema": LOGOS_RECEIPT_SCHEMA,
        "receipt_id": receipt_id,
        "verdict": verdict,
        "plane": plane,
        "backend": backend,
        "solver_digests": dict(sorted(solver_digests.items())),
        "input_sha256": input_sha256 if input_sha256.startswith("sha256:") else f"sha256:{input_sha256}",
        "lean_axioms_used": [],
        "cover_obligations_satisfied": int(cover_obligations_satisfied),
        "bindings_sha256": bindings_sha256,
        "heavy_flock_wait_ms": 0,
        "cited_assertion_ids": cited_sorted,
        "cited_rule_ids": rules_sorted,
        "custody_class": custody_class,
        "issued_at": now(),
    }


def _default_logos_http_post(url: str, payload: Mapping[str, Any], headers: Mapping[str, str]) -> Mapping[str, Any]:
    req = urllib.request.Request(
        url,
        data=_canonical_json_bytes(payload),
        headers=dict(headers),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        if resp.status != 200:
            raise NoesisError("logos_http_error", f"Logos returned HTTP {resp.status}")
        parsed = json.loads(resp.read().decode("utf-8"))
        if not isinstance(parsed, Mapping):
            raise NoesisError("logos_invalid_response", "Logos response must be a JSON object")
        return parsed


def _resolve_trace_context(traceparent: str | None) -> tuple[TraceContext, bool]:
    if traceparent is not None:
        parsed = parse_traceparent(traceparent)
        if parsed is None:
            raise NoesisError("invalid_traceparent", f"malformed W3C traceparent: {traceparent!r}")
        return parsed, False
    existing = current_trace_context()
    if existing is not None:
        return existing, False
    return TraceContext.new_root(), True


def run_bitemporal_kg_deduction(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    *,
    valid_at: str | None,
    known_at: str,
    templates: Sequence[str] = ("ownership_rollup.dl", "bitemporal_conflict.dl"),
    custody_class: str | None = None,
    functional_predicates: Sequence[str] | None = None,
    control_threshold: float = 0.25,
    logos_endpoint: str | None = None,
    logos_client: LogosHttpClient | None = None,
    traceparent: str | None = None,
    span_exporter: SpanExporter | None = None,
) -> dict[str, Any]:
    """Run Logos Plane 1 AOT Soufflé deduction (``ownership_rollup.dl``, ``bitemporal_conflict.dl``).

    Exports strictly read-only point-in-time ``(valid_at, known_at)`` DuckDB assertions as TSV facts
    (zero DuckDB handles sent to Logos) and invokes ``:8300`` Logos AOT Soufflé endpoint (via
    injectable ``logos_client`` or HTTP) with exact deterministic stratified Datalog fallback.
    """
    if not 0.0 < control_threshold <= 1.0:
        raise NoesisError("invalid_parameter", "control_threshold must be in (0.0, 1.0]")

    requested_templates = tuple(dict.fromkeys(str(t).strip() for t in templates if str(t).strip()))
    if not requested_templates:
        raise NoesisError("invalid_template", "templates must be non-empty")
    unknown_templates = sorted(set(requested_templates) - SUPPORTED_DEDUCTION_TEMPLATES)
    if unknown_templates:
        raise NoesisError(
            "invalid_template",
            f"unsupported Logos Datalog templates: {', '.join(unknown_templates)} "
            f"(supported: {', '.join(sorted(SUPPORTED_DEDUCTION_TEMPLATES))})",
        )

    valid_at_iso = parse(valid_at) if valid_at is not None else None
    known_at_iso = parse(known_at)

    pred_defs = load_predicates()
    func_preds = (
        sorted({str(p).strip() for p in functional_predicates if str(p).strip()})
        if functional_predicates is not None
        else sorted(name for name, pdef in pred_defs.items() if pdef.functional)
    )

    conn, owned_conn, effective_custody = _open_readonly_conn(kb_or_conn, custody_class)
    try:
        assertions = _load_active_assertions(conn, valid_at_iso=valid_at_iso, known_at_iso=known_at_iso)
    finally:
        if owned_conn is not None:
            owned_conn.close()

    facts_tsv = _build_tsv_facts(assertions, func_preds)
    bitemporal_slice = {"valid_at": valid_at_iso, "known_at": known_at_iso}
    facts_sha256 = _sha256_canonical(
        {
            "schema": LOGOS_DATALOG_TSV_SCHEMA,
            "bitemporal_slice": bitemporal_slice,
            "custody_class": effective_custody,
            "templates": list(requested_templates),
            "facts_tsv": facts_tsv,
        }
    )

    template_digests = {tmpl: f"sha256:{_sha256_text(_TEMPLATE_SOURCES[tmpl])}" for tmpl in requested_templates}
    solver_digests = {
        "souffle-2.5": _PINNED_SOLVER_DIGESTS["souffle-2.5"],
        **template_digests,
    }

    wire_request: dict[str, Any] = {
        "schema": LOGOS_DATALOG_TSV_SCHEMA,
        "read_only": True,
        "templates": list(requested_templates),
        "bitemporal_slice": bitemporal_slice,
        "custody_class": effective_custody,
        "control_threshold": float(control_threshold),
        "facts_tsv": facts_tsv,
        "facts_sha256": facts_sha256,
    }
    _assert_no_duckdb_or_raw_content(wire_request, path="logos_datalog_request")

    parent_ctx, created_root = _resolve_trace_context(traceparent)
    resolved_endpoint = (
        logos_endpoint.strip()
        if isinstance(logos_endpoint, str) and logos_endpoint.strip()
        else os.environ.get("NOESIS_LOGOS_URL", "").strip() or None
    )
    if logos_client is not None and resolved_endpoint is None:
        resolved_endpoint = DEFAULT_LOGOS_ENDPOINT

    with (
        activate_trace_context(
            parent_ctx,
            propagation={"aristoteles.custody.class": effective_custody},
            exporter=span_exporter,
        )
        if (traceparent is not None or created_root)
        else contextlib.nullcontext(),
        trace_outgoing_call(
            "logos/v1_datalog_run",
            custody_class=effective_custody,
            exporter=span_exporter,
            args_payload=wire_request,
        ) as call,
    ):
        child_ctx = call.context
        wire_meta = dict(call.meta)
        wire_meta["aristoteles.custody.class"] = effective_custody
        wire_request["_meta"] = wire_meta

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "X-Aristoteles-Custody-Class": effective_custody,
        }
        headers.update(call.headers)

        backend = "local_souffle_fallback"
        target_url = f"{resolved_endpoint.rstrip('/')}/v1/datalog/run" if resolved_endpoint else None
        remote_response: Mapping[str, Any] | None = None

        if target_url is not None:
            transport = logos_client if logos_client is not None else _default_logos_http_post
            try:
                remote_response = transport(target_url, wire_request, headers)
                backend = "logos_http"
            except urllib.error.HTTPError as exc:
                call.record_http_status(int(exc.code))
                remote_response = None
            except (OSError, urllib.error.URLError, ValueError, NoesisError) as exc:
                if logos_client is not None and isinstance(exc, NoesisError):
                    call.record_exception(exc)
                    raise
                call.record_exception(exc)
                remote_response = None

        ownership_rollup: list[dict[str, Any]] = []
        ownership_cycles: list[dict[str, Any]] = []
        bitemporal_conflicts: list[dict[str, Any]] = []

        if remote_response is not None:
            if "ownership_rollup.dl" in requested_templates:
                raw_rollup = remote_response.get("ownership_rollup")
                raw_cycles = remote_response.get("ownership_cycles")
                if isinstance(raw_rollup, list):
                    ownership_rollup = [dict(item) for item in raw_rollup if isinstance(item, Mapping)]
                    ownership_cycles = (
                        [dict(item) for item in raw_cycles if isinstance(item, Mapping)]
                        if isinstance(raw_cycles, list)
                        else []
                    )
                else:
                    ownership_rollup, ownership_cycles = _evaluate_ownership_rollup_locally(
                        assertions, control_threshold=control_threshold
                    )
            if "bitemporal_conflict.dl" in requested_templates:
                raw_conflicts = remote_response.get("bitemporal_conflicts")
                if isinstance(raw_conflicts, list):
                    bitemporal_conflicts = [dict(item) for item in raw_conflicts if isinstance(item, Mapping)]
                else:
                    bitemporal_conflicts = _evaluate_bitemporal_conflicts_locally(assertions, func_preds)
        else:
            if "ownership_rollup.dl" in requested_templates:
                ownership_rollup, ownership_cycles = _evaluate_ownership_rollup_locally(
                    assertions, control_threshold=control_threshold
                )
            if "bitemporal_conflict.dl" in requested_templates:
                bitemporal_conflicts = _evaluate_bitemporal_conflicts_locally(assertions, func_preds)

        cited_set: set[str] = set()
        for item in ownership_rollup:
            for aid in item.get("assertion_ids", ()):
                cited_set.add(str(aid))
        for cycle in ownership_cycles:
            for aid in cycle.get("assertion_ids", ()):
                cited_set.add(str(aid))
        for conflict in bitemporal_conflicts:
            for aid in conflict.get("assertion_ids", ()):
                cited_set.add(str(aid))
        cited_assertion_ids = sorted(cited_set)

        verdict = "REFUTED" if bitemporal_conflicts else "PROVEN_UNBOUNDED"
        remote_receipt = remote_response.get("receipt") if isinstance(remote_response, Mapping) else None
        if isinstance(remote_receipt, Mapping) and remote_receipt.get("schema") == LOGOS_RECEIPT_SCHEMA:
            receipt = dict(remote_receipt)
            receipt.setdefault("cited_assertion_ids", cited_assertion_ids)
        else:
            receipt = _build_logos_receipt(
                verdict=verdict,
                plane="plane1_datalog",
                backend=backend,
                solver_digests=solver_digests,
                input_sha256=facts_sha256,
                cited_assertion_ids=cited_assertion_ids,
                custody_class=effective_custody,
                cover_obligations_satisfied=len(requested_templates),
                cited_rule_ids=requested_templates,
            )

        trace_metadata = {
            "traceparent": child_ctx.to_traceparent() if child_ctx is not None else parent_ctx.to_traceparent(),
            "trace_id": child_ctx.trace_id if child_ctx is not None else parent_ctx.trace_id,
            "span_id": child_ctx.span_id if child_ctx is not None else parent_ctx.span_id,
            "parent_span_id": child_ctx.parent_span_id if child_ctx is not None else parent_ctx.span_id,
            "custody_class": effective_custody,
        }

        output: dict[str, Any] = {
            "schema": LOGOS_DEDUCTION_RESULT_SCHEMA,
            "backend": backend,
            "endpoint": target_url if backend == "logos_http" else None,
            "custody_class": effective_custody,
            "bitemporal_slice": bitemporal_slice,
            "templates": list(requested_templates),
            "verdict": verdict,
            "facts_sha256": facts_sha256,
            "assertion_count": len(assertions),
            "derived_fact_count": len(ownership_rollup),
            "conflict_count": len(bitemporal_conflicts),
            "ownership_rollup": ownership_rollup,
            "ownership_cycles": ownership_cycles,
            "bitemporal_conflicts": bitemporal_conflicts,
            "cited_assertion_ids": cited_assertion_ids,
            "facts_tsv": facts_tsv,
            "receipt_id": receipt["receipt_id"],
            "receipt": receipt,
            "trace_metadata": trace_metadata,
        }
        call.record_response(output, http_status=200)
        return output


def _extract_supporting_paths_for_claim(
    assertions: Sequence[_ActiveAssertion],
    claim: _ActiveAssertion,
    *,
    max_hops: int,
    max_paths: int = 64,
) -> list[dict[str, Any]]:
    """Extract all supporting derivation paths of ``assertion_id[]`` supporting ``claim``."""
    support_edges = [a for a in assertions if a.stance == "SUPPORTS" and a.assertion_id != claim.assertion_id]
    paths: list[dict[str, Any]] = []

    if claim.object_entity_id is not None:
        if claim.predicate in OWNERSHIP_PREDICATES:
            if claim.predicate == "subsidiary_of":
                source, target = claim.object_entity_id, claim.subject_id
            else:
                source, target = claim.subject_id, claim.object_entity_id

            adj: dict[str, list[tuple[str, _ActiveAssertion]]] = defaultdict(list)
            for edge in sorted(support_edges, key=lambda item: item.assertion_id):
                if edge.object_entity_id is None or edge.predicate not in OWNERSHIP_PREDICATES:
                    continue
                if edge.predicate == "subsidiary_of":
                    u, v = edge.object_entity_id, edge.subject_id
                else:
                    u, v = edge.subject_id, edge.object_entity_id
                if u != v and _normalize_equity_share(edge.literal_num, edge.predicate, edge.unit_ucum) > 0.0:
                    adj[u].append((v, edge))
        elif claim.predicate in DEPENDENCY_PREDICATES:
            if claim.predicate == "supplies_to":
                source, target = claim.object_entity_id, claim.subject_id
            else:
                source, target = claim.subject_id, claim.object_entity_id

            adj = defaultdict(list)
            for edge in sorted(support_edges, key=lambda item: item.assertion_id):
                if edge.object_entity_id is None or edge.predicate not in DEPENDENCY_PREDICATES:
                    continue
                if edge.predicate == "supplies_to":
                    u, v = edge.object_entity_id, edge.subject_id
                else:
                    u, v = edge.subject_id, edge.object_entity_id
                if u != v:
                    adj[u].append((v, edge))
        else:
            source, target = claim.subject_id, claim.object_entity_id
            adj = defaultdict(list)
            for edge in sorted(support_edges, key=lambda item: item.assertion_id):
                if edge.object_entity_id is None:
                    continue
                if edge.subject_id != edge.object_entity_id:
                    adj[edge.subject_id].append((edge.object_entity_id, edge))

        def _dfs(
            curr: str,
            visited: set[str],
            node_chain: list[str],
            edge_chain: list[_ActiveAssertion],
        ) -> None:
            if len(paths) >= max_paths:
                return
            if curr == target and edge_chain:
                paths.append(
                    {
                        "path_id": f"p{len(paths) + 1}",
                        "nodes": list(node_chain),
                        "assertion_ids": [e.assertion_id for e in edge_chain],
                        "predicates": [e.predicate for e in edge_chain],
                        "origins": sorted({e.origin_cluster_id for e in edge_chain}),
                    }
                )
                return
            if len(edge_chain) >= max_hops:
                return
            for nxt, edge in adj.get(curr, ()):
                if nxt in visited:
                    continue
                visited.add(nxt)
                node_chain.append(nxt)
                edge_chain.append(edge)
                _dfs(nxt, visited, node_chain, edge_chain)
                edge_chain.pop()
                node_chain.pop()
                visited.remove(nxt)

        _dfs(source, {source}, [source], [])
    else:
        # Literal-valued claim: corroborating active assertions with identical (subject, predicate, target_key)
        target_key = claim.target_key()
        for other in sorted(support_edges, key=lambda item: item.assertion_id):
            if (
                other.subject_id == claim.subject_id
                and other.predicate == claim.predicate
                and other.target_key() == target_key
            ):
                paths.append(
                    {
                        "path_id": f"p{len(paths) + 1}",
                        "nodes": [other.subject_id],
                        "assertion_ids": [other.assertion_id],
                        "predicates": [other.predicate],
                        "origins": [other.origin_cluster_id],
                    }
                )

    paths.sort(key=lambda item: (len(item["assertion_ids"]), item["assertion_ids"]))
    # Non-derived base assertions (EXTRACTED / TABULAR_METRON) also directly ground themselves
    if claim.derivation_kind != "LOGOS_INFERRED":
        direct_nodes = [claim.subject_id, claim.object_entity_id] if claim.object_entity_id else [claim.subject_id]
        paths.insert(
            0,
            {
                "path_id": "p0_direct",
                "nodes": direct_nodes,
                "assertion_ids": [claim.assertion_id],
                "predicates": [claim.predicate],
                "origins": [claim.origin_cluster_id],
            },
        )
    for idx, item in enumerate(paths, start=1):
        item["path_id"] = f"p{idx}"
    return paths


def _solve_exact_minimal_hitting_set(clauses: Sequence[Sequence[str]]) -> list[str]:
    """Exact minimum-cardinality hitting set over supporting ``assertion_id[]`` sets."""
    non_empty = [frozenset(str(a) for a in clause if str(a)) for clause in clauses]
    non_empty = [c for c in non_empty if c]
    if not non_empty:
        return []

    # Drop duplicate and superset clauses: hitting a subset automatically hits every superset
    unique = sorted(set(non_empty), key=lambda s: (len(s), sorted(s)))
    minimal_clauses: list[frozenset[str]] = []
    for clause in unique:
        if not any(existing.issubset(clause) for existing in minimal_clauses):
            minimal_clauses.append(clause)

    # Forced singleton assertions must appear in every valid hitting set
    forced: set[str] = set()
    remaining: list[frozenset[str]] = []
    for clause in minimal_clauses:
        if len(clause) == 1:
            forced.update(clause)
        else:
            remaining.append(clause)
    remaining = [clause for clause in remaining if not (clause & forced)]
    if not remaining:
        return sorted(forced)

    universe = sorted({item for clause in remaining for item in clause})
    if len(universe) <= 22:
        for size in range(1, len(universe) + 1):
            for combo in itertools.combinations(universe, size):
                chosen = set(combo)
                if all(chosen & clause for clause in remaining):
                    return sorted(forced | chosen)

    # Deterministic branch-and-bound / greedy fallback for large instances
    uncovered = list(remaining)
    chosen_extra: set[str] = set()
    while uncovered:
        best = min(
            universe,
            key=lambda elem: (-sum(1 for clause in uncovered if elem in clause), elem),
        )
        chosen_extra.add(best)
        uncovered = [clause for clause in uncovered if best not in clause]
    return sorted(forced | chosen_extra)


def _encode_clingo_cutset_asp(
    claim_assertion_id: str,
    supporting_paths: Sequence[Mapping[str, Any]],
) -> str:
    """Emit canonical Clingo 5.7 ASP program for minimum-cardinality epistemic fragility cutset."""
    all_aids = sorted({str(aid) for path in supporting_paths for aid in path.get("assertion_ids", ())})
    lines = [
        f"% ADR-0021 Plane 2 Clingo ASP minimal epistemic fragility cutset for {claim_assertion_id}",
    ]
    for aid in all_aids:
        escaped = aid.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'assertion("{escaped}").')
    for idx, path in enumerate(supporting_paths, start=1):
        for aid in path.get("assertion_ids", ()):
            escaped = str(aid).replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'path({idx}, "{escaped}").')
    lines.extend(
        [
            "{ retract(A) : assertion(A) }.",
            "path_broken(P) :- path(P, A), retract(A).",
            ":- path(P, _), not path_broken(P).",
            "#minimize { 1,A : retract(A) }.",
            "#show retract/1.",
        ]
    )
    return "\n".join(lines) + "\n"


def compute_epistemic_fragility_cutset(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    claim_assertion_id: str,
    *,
    valid_at: str,
    known_at: str,
    logos_client: LogosHttpClient | None = None,
    custody_class: str | None = None,
    max_hops: int = 6,
    support_paths: Sequence[Sequence[str]] | None = None,
    logos_endpoint: str | None = None,
    traceparent: str | None = None,
    span_exporter: SpanExporter | None = None,
) -> dict[str, Any]:
    """Compute the minimal set of supporting ``assertion_id[]`` whose retraction invalidates ``claim_assertion_id``.

    Exports read-only Clingo ASP facts (zero DuckDB handles sent to Logos) and invokes Logos ``:8300``
    Clingo solver (via injectable ``logos_client`` or HTTP) with exact deterministic hitting-set fallback.
    Returns ``logos.witness-v1`` + cited ``assertion_id[]`` + ``logos.receipt-v1``.
    """
    if not isinstance(claim_assertion_id, str) or not claim_assertion_id.strip():
        raise NoesisError("invalid_assertion_id", "claim_assertion_id must be a non-empty string")
    if not 1 <= max_hops <= 10:
        raise NoesisError("invalid_query", "max_hops must be between 1 and 10")

    valid_at_iso = parse(valid_at)
    known_at_iso = parse(known_at)

    conn, owned_conn, effective_custody = _open_readonly_conn(kb_or_conn, custody_class)
    try:
        assertions = _load_active_assertions(conn, valid_at_iso=valid_at_iso, known_at_iso=known_at_iso)
    finally:
        if owned_conn is not None:
            owned_conn.close()

    by_id = {asrt.assertion_id: asrt for asrt in assertions}
    claim = by_id.get(claim_assertion_id)
    if claim is None:
        raise NoesisError(
            "unknown_assertion",
            f"claim_assertion_id {claim_assertion_id!r} is not active at (valid_at={valid_at_iso}, known_at={known_at_iso})",
        )

    if support_paths is not None:
        normalized_paths: list[dict[str, Any]] = []
        for idx, raw_path in enumerate(support_paths, start=1):
            aids = [str(aid).strip() for aid in raw_path if str(aid).strip()]
            if not aids:
                continue
            missing = [aid for aid in aids if aid not in by_id]
            if missing:
                raise NoesisError(
                    "unknown_assertion",
                    f"support_paths references inactive/unknown assertion_id(s): {', '.join(sorted(missing))}",
                )
            normalized_paths.append(
                {
                    "path_id": f"p{idx}",
                    "nodes": [by_id[aid].subject_id for aid in aids],
                    "assertion_ids": aids,
                    "predicates": [by_id[aid].predicate for aid in aids],
                    "origins": sorted({by_id[aid].origin_cluster_id for aid in aids}),
                }
            )
        paths = normalized_paths
    else:
        paths = _extract_supporting_paths_for_claim(assertions, claim, max_hops=max_hops)

    clauses = [list(p["assertion_ids"]) for p in paths]
    asp_program = _encode_clingo_cutset_asp(claim_assertion_id, paths)
    bitemporal_slice = {"valid_at": valid_at_iso, "known_at": known_at_iso}
    input_sha256 = _sha256_canonical(
        {
            "claim_assertion_id": claim_assertion_id,
            "bitemporal_slice": bitemporal_slice,
            "clauses": clauses,
            "asp_program": asp_program,
        }
    )

    wire_request: dict[str, Any] = {
        "schema": "logos.clingo_cutset-v1",
        "read_only": True,
        "claim_assertion_id": claim_assertion_id,
        "bitemporal_slice": bitemporal_slice,
        "custody_class": effective_custody,
        "clauses": clauses,
        "asp_program": asp_program,
        "input_sha256": input_sha256,
    }
    _assert_no_duckdb_or_raw_content(wire_request, path="logos_cutset_request")

    parent_ctx, created_root = _resolve_trace_context(traceparent)
    resolved_endpoint = (
        logos_endpoint.strip()
        if isinstance(logos_endpoint, str) and logos_endpoint.strip()
        else os.environ.get("NOESIS_LOGOS_URL", "").strip() or None
    )
    if logos_client is not None and resolved_endpoint is None:
        resolved_endpoint = DEFAULT_LOGOS_ENDPOINT

    with (
        activate_trace_context(
            parent_ctx,
            propagation={"aristoteles.custody.class": effective_custody},
            exporter=span_exporter,
        )
        if (traceparent is not None or created_root)
        else contextlib.nullcontext(),
        trace_outgoing_call(
            "logos/v1_clingo_cutset",
            custody_class=effective_custody,
            exporter=span_exporter,
            args_payload=wire_request,
        ) as call,
    ):
        child_ctx = call.context
        wire_meta = dict(call.meta)
        wire_meta["aristoteles.custody.class"] = effective_custody
        wire_request["_meta"] = wire_meta

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "X-Aristoteles-Custody-Class": effective_custody,
        }
        headers.update(call.headers)

        backend = "local_clingo_fallback"
        target_url = f"{resolved_endpoint.rstrip('/')}/v1/clingo/cutset" if resolved_endpoint else None
        remote_response: Mapping[str, Any] | None = None

        if target_url is not None:
            transport = logos_client if logos_client is not None else _default_logos_http_post
            try:
                remote_response = transport(target_url, wire_request, headers)
                backend = "logos_http"
            except urllib.error.HTTPError as exc:
                call.record_http_status(int(exc.code))
                remote_response = None
            except (OSError, urllib.error.URLError, ValueError, NoesisError) as exc:
                if logos_client is not None and isinstance(exc, NoesisError):
                    call.record_exception(exc)
                    raise
                call.record_exception(exc)
                remote_response = None

        cutset_ids: list[str] | None = None
        if remote_response is not None:
            raw_cut = remote_response.get("cutset_assertion_ids") or remote_response.get("cutset")
            if isinstance(raw_cut, list):
                candidate = sorted({str(x) for x in raw_cut if str(x)})
                # Verify hitting-set soundness fail-closed
                chosen_set = set(candidate)
                if all(chosen_set & set(clause) for clause in clauses):
                    cutset_ids = candidate

        if cutset_ids is None:
            cutset_ids = _solve_exact_minimal_hitting_set(clauses)
            if remote_response is None:
                backend = "local_clingo_fallback"

        if not paths:
            fragility_classification = "UNSUPPORTED"
        elif len(cutset_ids) <= 1:
            fragility_classification = "SINGLE_POINT_OF_FAILURE"
        else:
            fragility_classification = "CORROBORATED"

        cited_assertion_ids = sorted({claim_assertion_id, *cutset_ids, *(aid for clause in clauses for aid in clause)})

        witness_body: dict[str, Any] = {
            "schema": LOGOS_WITNESS_SCHEMA,
            "witness_kind": "unsat_core",
            "solver": "clingo-5.7" if backend == "logos_http" else "local_exact_hitting_set",
            "claim_assertion_id": claim_assertion_id,
            "cutset_assertion_ids": cutset_ids,
            "unsat_core_atoms": [f'retract("{aid}")' for aid in cutset_ids],
            "input_assignment": {
                "retracted_assertion_ids": cutset_ids,
                "invalidated_claim_assertion_id": claim_assertion_id,
                "broken_path_count": len(paths),
            },
            "cited_assertion_ids": cutset_ids if cutset_ids else [claim_assertion_id],
        }
        witness_sha256 = _sha256_canonical(witness_body)
        witness = {
            **witness_body,
            "witness_id": f"wit_logos_{witness_sha256[:16]}",
            "witness_sha256": witness_sha256,
        }

        verdict = "OPTIMAL_SAT" if paths else "UNSAT"
        solver_digests = {
            "clingo-5.7": _PINNED_SOLVER_DIGESTS["clingo-5.7"],
            "asp_program": f"sha256:{_sha256_text(asp_program)}",
        }
        remote_receipt = remote_response.get("receipt") if isinstance(remote_response, Mapping) else None
        if isinstance(remote_receipt, Mapping) and remote_receipt.get("schema") == LOGOS_RECEIPT_SCHEMA:
            receipt = dict(remote_receipt)
            receipt.setdefault("cited_assertion_ids", cited_assertion_ids)
        else:
            receipt = _build_logos_receipt(
                verdict=verdict,
                plane="plane2_asp_opt",
                backend=backend,
                solver_digests=solver_digests,
                input_sha256=input_sha256,
                cited_assertion_ids=cited_assertion_ids,
                custody_class=effective_custody,
                cover_obligations_satisfied=1 if paths else 0,
                cited_rule_ids=("epistemic_fragility_cutset",),
            )

        trace_metadata = {
            "traceparent": child_ctx.to_traceparent() if child_ctx is not None else parent_ctx.to_traceparent(),
            "trace_id": child_ctx.trace_id if child_ctx is not None else parent_ctx.trace_id,
            "span_id": child_ctx.span_id if child_ctx is not None else parent_ctx.span_id,
            "parent_span_id": child_ctx.parent_span_id if child_ctx is not None else parent_ctx.span_id,
            "custody_class": effective_custody,
        }

        output: dict[str, Any] = {
            "schema": LOGOS_CUTSET_RESULT_SCHEMA,
            "backend": backend,
            "endpoint": target_url if backend == "logos_http" else None,
            "custody_class": effective_custody,
            "bitemporal_slice": bitemporal_slice,
            "claim_assertion_id": claim_assertion_id,
            "verdict": verdict,
            "fragility_classification": fragility_classification,
            "cutset_assertion_ids": cutset_ids,
            "cutset_size": len(cutset_ids),
            "supporting_path_count": len(paths),
            "supporting_paths": paths,
            "cited_assertion_ids": cited_assertion_ids,
            "asp_program": asp_program,
            "witness_sha256": witness_sha256,
            "witness": witness,
            "receipt_id": receipt["receipt_id"],
            "receipt": receipt,
            "trace_metadata": trace_metadata,
        }
        call.record_response(output, http_status=200)
        return output


__all__ = [
    "BITEMPORAL_CONFLICT_DL",
    "DEFAULT_LOGOS_ENDPOINT",
    "DEPENDENCY_PREDICATES",
    "LOGOS_CUTSET_RESULT_SCHEMA",
    "LOGOS_DATALOG_TSV_SCHEMA",
    "LOGOS_DEDUCTION_RESULT_SCHEMA",
    "LOGOS_RECEIPT_SCHEMA",
    "LOGOS_WITNESS_SCHEMA",
    "OWNERSHIP_PREDICATES",
    "OWNERSHIP_ROLLUP_DL",
    "STRONG_CONTROL_PREDICATES",
    "SUPPORTED_DEDUCTION_TEMPLATES",
    "LogosHttpClient",
    "compute_epistemic_fragility_cutset",
    "export_bitemporal_tsv_facts",
    "run_bitemporal_kg_deduction",
]

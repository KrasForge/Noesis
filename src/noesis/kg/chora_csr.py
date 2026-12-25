"""Point-in-Time Bitemporal KG CSR Export & Chora :8200 Analytics Bridge (ADR-0017 / NOESIS-3510).

Exports a strictly read-only, zero-content ``chora.csr-v1`` Compressed Sparse Row (CSR) slice from
a Noesis bitemporal Knowledge Graph filtered by::

    valid_from <= valid_at AND (valid_to IS NULL OR valid_to > valid_at) AND recorded_at <= known_at

Sends ONLY the read-only ``chora.csr-v1`` payload (zero DuckDB handles, zero raw document content)
to Chora ``:8200 /v2/csr/analyze`` (or deterministic local CSR evaluation fallback), preserving
``custody_class`` and W3C ``traceparent`` in ADR-0014 span metadata and returning PageRank,
bottleneck centrality, weakly connected components (WCC), and ``CHORAVP1`` frame descriptors.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import math
import os
import re
import struct
import urllib.error
import urllib.request
from collections import defaultdict, deque
from collections.abc import Callable, Mapping, Sequence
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
from ..times import parse
from .ppr_bridge import CHORAVP1_MAGIC, CHORAVP1_VERSION, DEFAULT_ALPHA, DEFAULT_MAX_ITER, DEFAULT_TOL
from .registry import KbRecord, KgStore

CHORA_CSR_SCHEMA = "chora.csr-v1"
CHORA_CSR_ANALYSIS_SCHEMA = "chora.csr_analysis-v1"
DEFAULT_CHORA_ENDPOINT = "http://127.0.0.1:8200"
SUPPORTED_CSR_OPERATORS: frozenset[str] = frozenset({"pagerank", "centrality", "wcc"})
CHORAVP1_RECORD_STRIDE_BYTES = 64

_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_FORBIDDEN_CSR_KEYS: frozenset[str] = frozenset(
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
        "literal_text",
        "evidence_spans",
        "passage_text",
        "passages",
        "content",
    }
)

ChoraHttpClient = Callable[[str, Mapping[str, Any], Mapping[str, str]], Mapping[str, Any]]


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _sha256_canonical(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _compute_csr_sha256(
    *,
    node_ids: Sequence[str],
    row_ptr: Sequence[int],
    col_idx: Sequence[int],
    weights: Sequence[float],
    edge_count: int,
    bitemporal_slice: Mapping[str, str],
    custody_class: str,
) -> str:
    body = {
        "schema": CHORA_CSR_SCHEMA,
        "node_ids": list(node_ids),
        "row_ptr": list(row_ptr),
        "col_idx": list(col_idx),
        "weights": list(weights),
        "edge_count": int(edge_count),
        "bitemporal_slice": {
            "valid_at": str(bitemporal_slice["valid_at"]),
            "known_at": str(bitemporal_slice["known_at"]),
        },
        "custody_class": custody_class,
    }
    return _sha256_canonical(body)


def _validate_custody_class(custody_class: str) -> str:
    if not isinstance(custody_class, str) or custody_class not in VALID_CUSTODY_CLASSES:
        raise NoesisError(
            "invalid_custody_class",
            f"custody_class {custody_class!r} must be one of {sorted(VALID_CUSTODY_CLASSES)}",
        )
    return custody_class


def _table_columns(conn: duckdb.DuckDBPyConnection, table_name: str) -> set[str]:
    rows = conn.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'main' AND table_name = ?",
        [table_name],
    ).fetchall()
    return {str(row[0]) for row in rows}


def _check_custody_not_downgraded(db_custody: str | None, requested_custody: str) -> None:
    if db_custody is None:
        return
    if db_custody in TRACING_RESTRICTED_CUSTODY_CLASSES and requested_custody != db_custody:
        raise NoesisError(
            "custody_downgrade",
            f"cannot export restricted KB ({db_custody!r}) under custody_class={requested_custody!r}",
        )


def _read_db_custody(conn: duckdb.DuckDBPyConnection) -> str | None:
    cols = _table_columns(conn, "kb_metadata")
    if "custody_class" not in cols:
        return None
    row = conn.execute("SELECT custody_class FROM kb_metadata LIMIT 1").fetchone()
    if row is None or row[0] is None:
        return None
    return str(row[0])


def _extract_edges_from_conn(
    conn: duckdb.DuckDBPyConnection,
    *,
    valid_at_iso: str,
    known_at_iso: str,
    custody_class: str,
    edge_types: Sequence[str] | None,
    weight_attr: str,
) -> list[tuple[str, str, float, str, str]]:
    """Read strictly point-in-time filtered edges as ``(src_id, dst_id, weight, edge_type, edge_id)``."""
    _check_custody_not_downgraded(_read_db_custody(conn), custody_class)

    asrt_cols = _table_columns(conn, "kg_assertions")
    edge_cols = _table_columns(conn, "kg_edges") if not asrt_cols else set()
    if not asrt_cols and not edge_cols:
        raise NoesisError("missing_kg_table", "DuckDB connection has neither kg_assertions nor kg_edges table")

    if asrt_cols:
        table = "kg_assertions"
        cols = asrt_cols
        src_col = "subject_id"
        dst_col = "object_entity_id"
        type_col = "predicate"
        id_col = "assertion_id" if "assertion_id" in cols else "subject_id"
    else:
        table = "kg_edges"
        cols = edge_cols
        src_col = "subject_id" if "subject_id" in cols else "src_id"
        dst_col = "object_entity_id" if "object_entity_id" in cols else "dst_id"
        type_col = "predicate" if "predicate" in cols else "edge_type"
        id_col = "edge_id" if "edge_id" in cols else src_col

    for required in (src_col, dst_col, "valid_from", "valid_to", "recorded_at"):
        if required not in cols:
            raise NoesisError("invalid_kg_schema", f"table {table} is missing required column {required!r}")

    if weight_attr in cols:
        weight_expr = f"COALESCE(CAST({weight_attr} AS DOUBLE), 1.0)"
    elif weight_attr == "confidence":
        weight_expr = "CASE WHEN stance = 'REFUTES' THEN 0.5 ELSE 1.0 END" if "stance" in cols else "1.0"
    else:
        raise NoesisError(
            "invalid_weight_attr",
            f"weight_attr {weight_attr!r} is not a column on {table}",
        )

    where_clauses: list[str] = [
        f"{dst_col} IS NOT NULL",
        "(valid_from IS NULL OR valid_from <= CAST(? AS TIMESTAMPTZ))",
        "(valid_to IS NULL OR valid_to > CAST(? AS TIMESTAMPTZ))",
        "recorded_at <= CAST(? AS TIMESTAMPTZ)",
    ]
    params: list[Any] = [valid_at_iso, valid_at_iso, known_at_iso]

    if "superseded_at" in cols:
        where_clauses.append("(superseded_at IS NULL OR superseded_at > CAST(? AS TIMESTAMPTZ))")
        params.append(known_at_iso)

    if edge_types is not None:
        filtered_types = sorted({str(t).strip() for t in edge_types if str(t).strip()})
        if not filtered_types:
            return []
        if type_col not in cols:
            raise NoesisError("invalid_kg_schema", f"table {table} has no edge type column {type_col!r}")
        placeholders = ", ".join("?" for _ in filtered_types)
        where_clauses.append(f"{type_col} IN ({placeholders})")
        params.extend(filtered_types)

    type_select = type_col if type_col in cols else "''"
    sql = (
        f"SELECT CAST({src_col} AS VARCHAR), CAST({dst_col} AS VARCHAR), "
        f"CAST({weight_expr} AS DOUBLE), CAST({type_select} AS VARCHAR), CAST({id_col} AS VARCHAR) "
        f"FROM {table} "
        f"WHERE {' AND '.join(where_clauses)} "
        f"ORDER BY 1, 2, 4, 5"
    )
    rows = conn.execute(sql, params).fetchall()
    extracted: list[tuple[str, str, float, str, str]] = []
    for row in rows:
        src = str(row[0])
        dst = str(row[1])
        raw_w = float(row[2]) if row[2] is not None else 1.0
        if not math.isfinite(raw_w) or raw_w < 0.0:
            raise NoesisError("invalid_edge_weight", f"non-finite or negative edge weight {raw_w!r} on {src}->{dst}")
        extracted.append((src, dst, round(raw_w, 12), str(row[3]), str(row[4])))
    return extracted


def export_bitemporal_csr(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    *,
    valid_at: str,
    known_at: str,
    custody_class: str,
    edge_types: Sequence[str] | None = None,
    weight_attr: str = "confidence",
) -> dict[str, Any]:
    """Export a read-only ``chora.csr-v1`` bitemporal KG slice with zero DuckDB handles or raw content.

    Strictly enforces bitemporal visibility:
    ``valid_from <= valid_at AND (valid_to IS NULL OR valid_to > valid_at) AND recorded_at <= known_at``.
    """
    valid_at_iso = parse(valid_at)
    known_at_iso = parse(known_at)
    checked_custody = _validate_custody_class(custody_class)
    if not isinstance(weight_attr, str) or not _SQL_IDENT_RE.fullmatch(weight_attr):
        raise NoesisError("invalid_weight_attr", f"invalid weight_attr identifier: {weight_attr!r}")

    owned_conn: duckdb.DuckDBPyConnection | None = None
    try:
        if isinstance(kb_or_conn, KgStore):
            if kb_or_conn.manifest is not None:
                _check_custody_not_downgraded(kb_or_conn.manifest.custody_class, checked_custody)
            conn = kb_or_conn._conn
        elif isinstance(kb_or_conn, duckdb.DuckDBPyConnection):
            conn = kb_or_conn
        elif isinstance(kb_or_conn, KbRecord):
            _check_custody_not_downgraded(kb_or_conn.manifest.custody_class, checked_custody)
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

        edges = _extract_edges_from_conn(
            conn,
            valid_at_iso=valid_at_iso,
            known_at_iso=known_at_iso,
            custody_class=checked_custody,
            edge_types=edge_types,
            weight_attr=weight_attr,
        )
    finally:
        if owned_conn is not None:
            owned_conn.close()

    node_set: set[str] = set()
    for src, dst, _, _, _ in edges:
        node_set.add(src)
        node_set.add(dst)
    node_ids = sorted(node_set)
    idx_of = {nid: i for i, nid in enumerate(node_ids)}
    n = len(node_ids)

    grouped_rows: list[list[tuple[int, float, str, str]]] = [[] for _ in range(n)]
    for src, dst, weight, etype, eid in edges:
        grouped_rows[idx_of[src]].append((idx_of[dst], weight, etype, eid))

    row_ptr: list[int] = [0]
    col_idx: list[int] = []
    weights: list[float] = []
    for row in grouped_rows:
        row.sort(key=lambda item: (item[0], item[2], item[3]))
        for dst_i, w, _, _ in row:
            col_idx.append(dst_i)
            weights.append(w)
        row_ptr.append(len(col_idx))

    edge_count = len(col_idx)
    bitemporal_slice = {"valid_at": valid_at_iso, "known_at": known_at_iso}
    csr_sha256 = _compute_csr_sha256(
        node_ids=node_ids,
        row_ptr=row_ptr,
        col_idx=col_idx,
        weights=weights,
        edge_count=edge_count,
        bitemporal_slice=bitemporal_slice,
        custody_class=checked_custody,
    )

    normalized_edge_types = (
        sorted({str(t).strip() for t in edge_types if str(t).strip()}) if edge_types is not None else None
    )
    return {
        "schema": CHORA_CSR_SCHEMA,
        "read_only": True,
        "node_ids": node_ids,
        "node_count": n,
        "row_ptr": row_ptr,
        "col_idx": col_idx,
        "weights": weights,
        "edge_count": edge_count,
        "bitemporal_slice": bitemporal_slice,
        "custody_class": checked_custody,
        "edge_types": normalized_edge_types,
        "weight_attr": weight_attr,
        "csr_sha256": csr_sha256,
    }


def _assert_no_duckdb_or_raw_content(value: Any, *, path: str = "csr_payload") -> None:
    """Fail closed if a DuckDB handle, KgStore, or raw document payload is passed into Chora boundary."""
    if isinstance(value, (duckdb.DuckDBPyConnection, KgStore)):
        raise NoesisError(
            "isolation_violation",
            f"DuckDB handles are forbidden across the Chora boundary ({path})",
        )
    if isinstance(value, Mapping):
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _FORBIDDEN_CSR_KEYS:
                raise NoesisError(
                    "isolation_violation",
                    f"forbidden handle or raw-content key {key_str!r} in {path}",
                )
            _assert_no_duckdb_or_raw_content(v, path=f"{path}.{key_str}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_no_duckdb_or_raw_content(item, path=f"{path}[{idx}]")


def _validate_csr_payload(csr_payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate structural integrity, digest, custody class, and zero-DuckDB isolation of ``chora.csr-v1``."""
    if not isinstance(csr_payload, Mapping):
        raise NoesisError("invalid_csr", "csr_payload must be a mapping")
    _assert_no_duckdb_or_raw_content(csr_payload)

    if csr_payload.get("schema") != CHORA_CSR_SCHEMA:
        raise NoesisError("invalid_csr", f"csr_payload schema must be {CHORA_CSR_SCHEMA!r}")

    custody_class = _validate_custody_class(str(csr_payload.get("custody_class", "")))

    raw_slice = csr_payload.get("bitemporal_slice")
    if not isinstance(raw_slice, Mapping) or "valid_at" not in raw_slice or "known_at" not in raw_slice:
        raise NoesisError("invalid_csr", "csr_payload requires bitemporal_slice.{valid_at, known_at}")
    bitemporal_slice = {
        "valid_at": str(raw_slice["valid_at"]),
        "known_at": str(raw_slice["known_at"]),
    }

    raw_nodes = csr_payload.get("node_ids")
    raw_row_ptr = csr_payload.get("row_ptr")
    raw_col_idx = csr_payload.get("col_idx")
    raw_weights = csr_payload.get("weights")
    raw_edge_count = csr_payload.get("edge_count")

    if (
        not isinstance(raw_nodes, list)
        or not isinstance(raw_row_ptr, list)
        or not isinstance(raw_col_idx, list)
        or not isinstance(raw_weights, list)
        or not isinstance(raw_edge_count, int)
        or isinstance(raw_edge_count, bool)
    ):
        raise NoesisError("invalid_csr", "csr_payload arrays (node_ids, row_ptr, col_idx, weights) are malformed")

    node_ids = [str(x) for x in raw_nodes]
    n = len(node_ids)
    if len(raw_row_ptr) != n + 1:
        raise NoesisError("invalid_csr", f"row_ptr length ({len(raw_row_ptr)}) must equal len(node_ids)+1 ({n + 1})")

    row_ptr: list[int] = []
    for val in raw_row_ptr:
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            raise NoesisError("invalid_csr", "row_ptr must contain non-negative integers")
        row_ptr.append(val)
    if row_ptr[0] != 0 or any(row_ptr[i] > row_ptr[i + 1] for i in range(n)):
        raise NoesisError("invalid_csr", "row_ptr must start at 0 and be non-decreasing")

    edge_count = int(raw_edge_count)
    if row_ptr[-1] != edge_count or len(raw_col_idx) != edge_count or len(raw_weights) != edge_count:
        raise NoesisError("invalid_csr", "edge_count must equal row_ptr[-1], len(col_idx), and len(weights)")

    col_idx: list[int] = []
    for idx in raw_col_idx:
        if not isinstance(idx, int) or isinstance(idx, bool) or not 0 <= idx < n:
            raise NoesisError("invalid_csr", f"col_idx entry {idx!r} out of bounds for {n} nodes")
        col_idx.append(idx)

    weights: list[float] = []
    for w in raw_weights:
        if isinstance(w, bool) or not isinstance(w, (int, float)) or not math.isfinite(float(w)) or float(w) < 0.0:
            raise NoesisError("invalid_csr", f"invalid CSR edge weight: {w!r}")
        weights.append(float(w))

    expected_sha = _compute_csr_sha256(
        node_ids=node_ids,
        row_ptr=row_ptr,
        col_idx=col_idx,
        weights=weights,
        edge_count=edge_count,
        bitemporal_slice=bitemporal_slice,
        custody_class=custody_class,
    )
    provided_sha = csr_payload.get("csr_sha256")
    if not isinstance(provided_sha, str) or not _SHA256_RE.fullmatch(provided_sha) or provided_sha != expected_sha:
        raise NoesisError("invalid_csr_digest", "csr_sha256 mismatch or missing in chora.csr-v1 payload")

    return {
        "schema": CHORA_CSR_SCHEMA,
        "read_only": True,
        "node_ids": node_ids,
        "row_ptr": row_ptr,
        "col_idx": col_idx,
        "weights": weights,
        "edge_count": edge_count,
        "bitemporal_slice": bitemporal_slice,
        "custody_class": custody_class,
        "csr_sha256": expected_sha,
    }


def _csr_pagerank(
    node_ids: Sequence[str],
    row_ptr: Sequence[int],
    col_idx: Sequence[int],
    weights: Sequence[float],
    *,
    alpha: float = DEFAULT_ALPHA,
    tol: float = DEFAULT_TOL,
    max_iter: int = DEFAULT_MAX_ITER,
) -> dict[str, float]:
    n = len(node_ids)
    if n == 0:
        return {}
    if not 0.0 < alpha < 1.0:
        raise NoesisError("invalid_ppr", "alpha must lie strictly between 0 and 1")
    if tol <= 0.0:
        raise NoesisError("invalid_ppr", "tol must be > 0")

    out_weight = [0.0] * n
    for u in range(n):
        total = 0.0
        for ptr in range(row_ptr[u], row_ptr[u + 1]):
            total += weights[ptr]
        out_weight[u] = total

    incoming: list[list[tuple[int, float]]] = [[] for _ in range(n)]
    dangling: list[int] = []
    for u in range(n):
        ow = out_weight[u]
        if ow <= 0.0:
            dangling.append(u)
            continue
        for ptr in range(row_ptr[u], row_ptr[u + 1]):
            v = col_idx[ptr]
            incoming[v].append((u, weights[ptr] / ow))

    uniform = 1.0 / n
    rank = [uniform] * n
    for _ in range(max_iter):
        dangling_mass = 0.0
        for u in dangling:
            dangling_mass += rank[u]
        next_rank = [0.0] * n
        diff = 0.0
        for i in range(n):
            acc = 0.0
            for src_i, prob in incoming[i]:
                acc += rank[src_i] * prob
            val = (1.0 - alpha) * uniform + alpha * (acc + dangling_mass * uniform)
            next_rank[i] = val
            diff += abs(val - rank[i])
        rank = next_rank
        if diff < tol:
            break

    return {node_ids[i]: round(rank[i], 15) for i in range(n)}


def _csr_betweenness_centrality(
    node_ids: Sequence[str],
    row_ptr: Sequence[int],
    col_idx: Sequence[int],
) -> dict[str, float]:
    """Deterministic Brandes shortest-path betweenness centrality for bottleneck identification."""
    n = len(node_ids)
    if n == 0:
        return {}
    if n <= 2:
        return {nid: 0.0 for nid in node_ids}

    # Deduplicated sorted adjacency per node for deterministic BFS
    neighbors: list[list[int]] = []
    for u in range(n):
        seen: set[int] = set()
        nbrs: list[int] = []
        for ptr in range(row_ptr[u], row_ptr[u + 1]):
            v = col_idx[ptr]
            if v != u and v not in seen:
                seen.add(v)
                nbrs.append(v)
        nbrs.sort()
        neighbors.append(nbrs)

    cb = [0.0] * n
    for s in range(n):
        stack: list[int] = []
        pred: list[list[int]] = [[] for _ in range(n)]
        sigma = [0.0] * n
        sigma[s] = 1.0
        dist = [-1] * n
        dist[s] = 0
        queue: deque[int] = deque([s])

        while queue:
            v = queue.popleft()
            stack.append(v)
            dv = dist[v]
            for w in neighbors[v]:
                if dist[w] < 0:
                    queue.append(w)
                    dist[w] = dv + 1
                if dist[w] == dv + 1:
                    sigma[w] += sigma[v]
                    pred[w].append(v)

        delta = [0.0] * n
        while stack:
            w = stack.pop()
            sw = sigma[w]
            if sw > 0.0:
                coeff = (1.0 + delta[w]) / sw
                for v in pred[w]:
                    delta[v] += sigma[v] * coeff
            if w != s:
                cb[w] += delta[w]

    scale = 1.0 / ((n - 1) * (n - 2))
    return {node_ids[i]: round(cb[i] * scale, 12) for i in range(n)}


def _csr_wcc(
    node_ids: Sequence[str],
    row_ptr: Sequence[int],
    col_idx: Sequence[int],
) -> dict[str, Any]:
    """Deterministic weakly connected components over the undirected projection of the CSR graph."""
    n = len(node_ids)
    undirected: list[set[int]] = [set() for _ in range(n)]
    for u in range(n):
        for ptr in range(row_ptr[u], row_ptr[u + 1]):
            v = col_idx[ptr]
            undirected[u].add(v)
            undirected[v].add(u)

    visited = [False] * n
    raw_components: list[list[str]] = []
    for start in range(n):
        if visited[start]:
            continue
        visited[start] = True
        queue: deque[int] = deque([start])
        comp: list[str] = []
        while queue:
            curr = queue.popleft()
            comp.append(node_ids[curr])
            for nxt in sorted(undirected[curr]):
                if not visited[nxt]:
                    visited[nxt] = True
                    queue.append(nxt)
        comp.sort()
        raw_components.append(comp)

    raw_components.sort(key=lambda grp: (grp[0], len(grp)))
    components: list[dict[str, Any]] = []
    node_to_component: dict[str, str] = {}
    for idx, members in enumerate(raw_components, start=1):
        cid = f"wcc_{idx:03d}"
        components.append({"component_id": cid, "size": len(members), "node_ids": members})
        for nid in members:
            node_to_component[nid] = cid

    return {
        "component_count": len(components),
        "components": components,
        "node_to_component": node_to_component,
    }


def _encode_csr_choravp1(
    node_ids: Sequence[str],
    row_ptr: Sequence[int],
    col_idx: Sequence[int],
    weights: Sequence[float],
    *,
    pagerank: Mapping[str, float],
    centrality: Mapping[str, float],
    node_to_component: Mapping[str, str],
) -> dict[str, Any]:
    """Encode a deterministic ``CHORAVP1`` binary frame and structured frame descriptor."""
    by_comp: dict[str, list[str]] = defaultdict(list)
    for nid in node_ids:
        by_comp[node_to_component.get(nid, "wcc_001")].append(nid)

    comp_names = sorted(by_comp.keys())
    comp_count = max(1, len(comp_names))
    node_payloads: list[dict[str, Any]] = []
    for c_idx, cname in enumerate(comp_names):
        c_angle = (2.0 * math.pi * c_idx) / comp_count
        cx = 240.0 * math.cos(c_angle) if comp_count > 1 else 0.0
        cy = 240.0 * math.sin(c_angle) if comp_count > 1 else 0.0
        members = sorted(by_comp[cname])
        m_count = max(1, len(members))
        for m_idx, nid in enumerate(members):
            m_angle = (2.0 * math.pi * m_idx) / m_count
            radius = 80.0 if m_count > 1 else 0.0
            node_payloads.append(
                {
                    "id": nid,
                    "cluster": cname,
                    "pagerank": round(float(pagerank.get(nid, 0.0)), 12),
                    "centrality": round(float(centrality.get(nid, 0.0)), 12),
                    "x": round(cx + radius * math.cos(m_angle), 4),
                    "y": round(cy + radius * math.sin(m_angle), 4),
                }
            )
    node_payloads.sort(key=lambda item: str(item["id"]))

    edge_payloads: list[dict[str, Any]] = []
    for u in range(len(node_ids)):
        src_id = node_ids[u]
        for ptr in range(row_ptr[u], row_ptr[u + 1]):
            edge_payloads.append(
                {
                    "index": ptr,
                    "source": src_id,
                    "target": node_ids[col_idx[ptr]],
                    "weight": round(float(weights[ptr]), 12),
                }
            )

    body = _canonical_json_bytes({"schema": "chora.viewport-v1", "nodes": node_payloads, "edges": edge_payloads})
    header = struct.pack(">8sHIII", CHORAVP1_MAGIC, CHORAVP1_VERSION, len(node_payloads), len(edge_payloads), len(body))
    trailer = hashlib.sha256(header + body).digest()
    frame_bytes = header + body + trailer
    frame_sha256 = hashlib.sha256(frame_bytes).hexdigest()

    return {
        "magic": CHORAVP1_MAGIC.decode("ascii"),
        "version": CHORAVP1_VERSION,
        "record_stride_bytes": CHORAVP1_RECORD_STRIDE_BYTES,
        "node_count": len(node_payloads),
        "edge_count": len(edge_payloads),
        "byte_size": len(frame_bytes),
        "frame_sha256": frame_sha256,
        "encoding": "base64",
        "frame_b64": base64.b64encode(frame_bytes).decode("ascii"),
    }


def _evaluate_csr_locally(
    clean_csr: Mapping[str, Any],
    *,
    operators: Sequence[str],
    alpha: float,
    tol: float,
    max_iter: int,
) -> dict[str, Any]:
    node_ids: list[str] = list(clean_csr["node_ids"])
    row_ptr: list[int] = list(clean_csr["row_ptr"])
    col_idx: list[int] = list(clean_csr["col_idx"])
    weights: list[float] = list(clean_csr["weights"])

    op_set = set(operators)
    pr_scores = _csr_pagerank(node_ids, row_ptr, col_idx, weights, alpha=alpha, tol=tol, max_iter=max_iter)
    cent_scores = _csr_betweenness_centrality(node_ids, row_ptr, col_idx)
    wcc_info = _csr_wcc(node_ids, row_ptr, col_idx)

    results: dict[str, Any] = {}
    if "pagerank" in op_set:
        results["pagerank"] = pr_scores
    if "centrality" in op_set:
        results["centrality"] = cent_scores
        results["top_bottlenecks"] = [
            {"node_id": nid, "centrality": score}
            for nid, score in sorted(cent_scores.items(), key=lambda item: (-item[1], item[0]))[:10]
        ]
    if "wcc" in op_set:
        results["wcc"] = wcc_info

    choravp1 = _encode_csr_choravp1(
        node_ids,
        row_ptr,
        col_idx,
        weights,
        pagerank=pr_scores,
        centrality=cent_scores,
        node_to_component=wcc_info["node_to_component"],
    )
    return {
        "results": results,
        "choravp1": choravp1,
    }


def _default_http_post(url: str, payload: Mapping[str, Any], headers: Mapping[str, str]) -> Mapping[str, Any]:
    req = urllib.request.Request(
        url,
        data=_canonical_json_bytes(payload),
        headers=dict(headers),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        if resp.status != 200:
            raise NoesisError("chora_http_error", f"Chora returned HTTP {resp.status}")
        parsed = json.loads(resp.read().decode("utf-8"))
        if not isinstance(parsed, Mapping):
            raise NoesisError("chora_invalid_response", "Chora /v2/csr/analyze response must be a JSON object")
        return parsed


def analyze_bitemporal_kg_via_chora(
    csr_payload: Mapping[str, Any],
    *,
    operators: Sequence[str] = ("pagerank", "centrality", "wcc"),
    chora_endpoint: str | None = None,
    traceparent: str | None = None,
    http_client: ChoraHttpClient | None = None,
    alpha: float = DEFAULT_ALPHA,
    tol: float = DEFAULT_TOL,
    max_iter: int = DEFAULT_MAX_ITER,
    span_exporter: SpanExporter | None = None,
) -> dict[str, Any]:
    """Analyze a read-only ``chora.csr-v1`` bitemporal slice via Chora ``:8200 /v2/csr/analyze`` or local fallback.

    Sends ONLY the validated, read-only ``chora.csr-v1`` payload (zero DuckDB handles, zero raw document text),
    preserving ``custody_class`` and W3C ``traceparent`` across ADR-0014 spans and wire headers.
    """
    clean_csr = _validate_csr_payload(csr_payload)
    custody_class = str(clean_csr["custody_class"])

    requested_ops = tuple(dict.fromkeys(str(op).strip().lower() for op in operators if str(op).strip()))
    if not requested_ops:
        raise NoesisError("invalid_operator", "operators must be non-empty")
    unknown_ops = sorted(set(requested_ops) - SUPPORTED_CSR_OPERATORS)
    if unknown_ops:
        raise NoesisError(
            "invalid_operator",
            f"unsupported CSR operators: {', '.join(unknown_ops)} (supported: {', '.join(sorted(SUPPORTED_CSR_OPERATORS))})",
        )

    parent_ctx: TraceContext | None = None
    if traceparent is not None:
        parent_ctx = parse_traceparent(traceparent)
        if parent_ctx is None:
            raise NoesisError("invalid_traceparent", f"malformed W3C traceparent: {traceparent!r}")
    else:
        parent_ctx = current_trace_context()

    created_root = False
    if parent_ctx is None:
        parent_ctx = TraceContext.new_root()
        created_root = True

    wire_request: dict[str, Any] = {
        "csr": clean_csr,
        "operators": list(requested_ops),
        "options": {"alpha": alpha, "tol": tol, "max_iter": max_iter},
        "custody_class": custody_class,
    }

    resolved_endpoint = (
        chora_endpoint.strip()
        if isinstance(chora_endpoint, str) and chora_endpoint.strip()
        else os.environ.get("NOESIS_CHORA_URL", "").strip() or None
    )
    if http_client is not None and resolved_endpoint is None:
        resolved_endpoint = DEFAULT_CHORA_ENDPOINT

    with (
        activate_trace_context(
            parent_ctx,
            propagation={"aristoteles.custody.class": custody_class},
            exporter=span_exporter,
        )
        if (traceparent is not None or created_root)
        else contextlib.nullcontext(),
        trace_outgoing_call(
            "chora/v2_csr_analyze",
            custody_class=custody_class,
            exporter=span_exporter,
            args_payload=wire_request,
        ) as call,
    ):
        child_ctx = call.context
        wire_meta: dict[str, Any] = dict(call.meta)
        wire_meta["aristoteles.custody.class"] = custody_class
        wire_request["_meta"] = wire_meta

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "X-Aristoteles-Custody-Class": custody_class,
        }
        headers.update(call.headers)

        backend = "local_csr"
        remote_response: Mapping[str, Any] | None = None
        target_url = f"{resolved_endpoint.rstrip('/')}/v2/csr/analyze" if resolved_endpoint else None

        if target_url is not None:
            transport = http_client if http_client is not None else _default_http_post
            try:
                remote_response = transport(target_url, wire_request, headers)
                backend = "chora_http"
            except urllib.error.HTTPError as exc:
                call.record_http_status(int(exc.code))
                remote_response = None
            except (OSError, urllib.error.URLError, ValueError, NoesisError) as exc:
                if http_client is not None and isinstance(exc, NoesisError):
                    call.record_exception(exc)
                    raise
                call.record_exception(exc)
                remote_response = None

        if remote_response is not None:
            results = dict(remote_response.get("results", {}))
            for op in requested_ops:
                if op not in results and op in remote_response:
                    results[op] = remote_response[op]
            choravp1 = remote_response.get("choravp1")
            if not isinstance(choravp1, Mapping):
                local_eval = _evaluate_csr_locally(
                    clean_csr,
                    operators=requested_ops,
                    alpha=alpha,
                    tol=tol,
                    max_iter=max_iter,
                )
                choravp1 = local_eval["choravp1"]
            else:
                choravp1 = dict(choravp1)
        else:
            local_eval = _evaluate_csr_locally(
                clean_csr,
                operators=requested_ops,
                alpha=alpha,
                tol=tol,
                max_iter=max_iter,
            )
            results = local_eval["results"]
            choravp1 = local_eval["choravp1"]

        trace_metadata: dict[str, Any] = {
            "traceparent": child_ctx.to_traceparent() if child_ctx is not None else parent_ctx.to_traceparent(),
            "trace_id": child_ctx.trace_id if child_ctx is not None else parent_ctx.trace_id,
            "span_id": child_ctx.span_id if child_ctx is not None else parent_ctx.span_id,
            "parent_span_id": child_ctx.parent_span_id if child_ctx is not None else parent_ctx.span_id,
            "custody_class": custody_class,
        }

        output: dict[str, Any] = {
            "schema": CHORA_CSR_ANALYSIS_SCHEMA,
            "backend": backend,
            "endpoint": target_url if backend == "chora_http" else None,
            "csr_sha256": clean_csr["csr_sha256"],
            "bitemporal_slice": dict(clean_csr["bitemporal_slice"]),
            "custody_class": custody_class,
            "node_count": len(clean_csr["node_ids"]),
            "edge_count": clean_csr["edge_count"],
            "operators": list(requested_ops),
            "pagerank": results.get("pagerank"),
            "centrality": results.get("centrality"),
            "top_bottlenecks": results.get("top_bottlenecks"),
            "wcc": results.get("wcc"),
            "choravp1": choravp1,
            "trace_metadata": trace_metadata,
        }
        call.record_response(output, http_status=200)
        return output

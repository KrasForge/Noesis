"""Bitemporal Graph Projection, Deterministic HippoRAG-2 PPR & CHORAVP1 Viewport Bridge (ADR-009 / NOESIS-3302).

Projects ``as_of`` / ``valid_at``-filtered bipartite ``(entity <-> assertion <-> entity)`` and
``(entity <-> passage)`` tables from DuckDB via PyArrow, runs deterministic Personalized PageRank
(``alpha=0.85, tol=1e-7``, fixed index-order summation, optional delegation to ``Chora :8200``),
computes deterministic Louvain communities, encodes ``CHORAVP1`` binary viewport payloads, and
enforces ``INV-01`` (quote SHA-256), ``INV-02`` (contradiction abstention), and ``INV-03``
(origin-cluster collapsing).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import struct
import urllib.error
import urllib.request
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pyarrow as pa

from ..errors import NoesisError
from ..kb.text import sha256 as sha256_text
from ..kb.text import words
from ..mcp.tracing import trace_outgoing_call
from ..times import AsOf
from .federation import FederatedKbSession
from .registry import KbRegistry

CHORAVP1_MAGIC = b"CHORAVP1"
CHORAVP1_VERSION = 1
DEFAULT_ALPHA = 0.85
DEFAULT_TOL = 1e-7
DEFAULT_MAX_ITER = 200
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class KgEntityRow:
    kb_id: str
    entity_id: str
    entity_kind: str
    canonical_name: str
    wiki_slug: str
    summary_cited: str | None
    decimal_division: str
    wikidata_qid: str | None
    lei: str | None
    ror_id: str | None
    cpe_or_purl: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kb_id": self.kb_id,
            "entity_id": self.entity_id,
            "entity_kind": self.entity_kind,
            "canonical_name": self.canonical_name,
            "wiki_slug": self.wiki_slug,
            "summary_cited": self.summary_cited,
            "decimal_division": self.decimal_division,
            "wikidata_qid": self.wikidata_qid,
            "lei": self.lei,
            "ror_id": self.ror_id,
            "cpe_or_purl": self.cpe_or_purl,
        }


@dataclass(frozen=True)
class KgAssertionRow:
    kb_id: str
    assertion_id: str
    subject_id: str
    predicate: str
    object_entity_id: str | None
    literal_num: float | None
    literal_text: str | None
    unit_ucum: str | None
    ci_lower: float | None
    ci_upper: float | None
    sample_size_n: int | None
    stance: str
    derivation_kind: str
    origin_cluster_id: str
    valid_from: str | None
    valid_to: str | None
    recorded_at: str
    superseded_at: str | None
    superseded_by: str | None
    logos_receipt_id: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kb_id": self.kb_id,
            "assertion_id": self.assertion_id,
            "subject_id": self.subject_id,
            "predicate": self.predicate,
            "object_entity_id": self.object_entity_id,
            "literal_num": self.literal_num,
            "literal_text": self.literal_text,
            "unit_ucum": self.unit_ucum,
            "ci_lower": self.ci_lower,
            "ci_upper": self.ci_upper,
            "sample_size_n": self.sample_size_n,
            "stance": self.stance,
            "derivation_kind": self.derivation_kind,
            "origin_cluster_id": self.origin_cluster_id,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "recorded_at": self.recorded_at,
            "superseded_at": self.superseded_at,
            "superseded_by": self.superseded_by,
            "logos_receipt_id": self.logos_receipt_id,
        }


@dataclass(frozen=True)
class KgSpanRow:
    kb_id: str
    assertion_id: str
    span_id: str
    artifact_sha256: str
    locator_kind: str
    start_offset: int | None
    end_offset: int | None
    bbox_json: str | None
    row_primary_key: str | None
    quote_sha256: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "kb_id": self.kb_id,
            "assertion_id": self.assertion_id,
            "span_id": self.span_id,
            "artifact_sha256": self.artifact_sha256,
            "locator_kind": self.locator_kind,
            "start_offset": self.start_offset,
            "end_offset": self.end_offset,
            "bbox_json": self.bbox_json,
            "row_primary_key": self.row_primary_key,
            "quote_sha256": self.quote_sha256,
        }


@dataclass(frozen=True)
class KgPassageMentionRow:
    kb_id: str
    passage_id: str
    entity_id: str
    mention_weight: float
    recorded_at: str


@dataclass(frozen=True)
class ProjectedGraph:
    kb_id: str
    as_of: AsOf
    entities: dict[str, KgEntityRow]
    assertions: list[KgAssertionRow]
    spans_by_assertion: dict[str, list[KgSpanRow]]
    passage_mentions: list[KgPassageMentionRow]
    bipartite_arrow: pa.Table


def _fmt_ts_expr(column: str) -> str:
    return (
        f"CASE WHEN {column} IS NULL THEN NULL ELSE strftime({column} AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') END"
    )


def project_bitemporal_graph(
    registry: KbRegistry,
    kb_id: str,
    *,
    as_of: AsOf | None = None,
    attach_kb_ids: Sequence[str] | None = None,
) -> ProjectedGraph:
    """Project active entities, assertions, evidence spans, passage mentions, and Arrow bipartite edges."""
    point = as_of or AsOf.of()
    entities: dict[str, KgEntityRow] = {}
    assertions: list[KgAssertionRow] = []
    spans_by_assertion: dict[str, list[KgSpanRow]] = defaultdict(list)
    passage_mentions: list[KgPassageMentionRow] = []

    with FederatedKbSession(registry, kb_id, attach_kb_ids=attach_kb_ids) as session:
        for cat_kb_id, prefix in session.catalogs():
            ent_rows = session.execute(
                f"""SELECT entity_id, entity_kind, canonical_name, wiki_slug, summary_cited,
                           decimal_division, wikidata_qid, lei, ror_id, cpe_or_purl
                    FROM {prefix}kg_entities
                    WHERE superseded_by IS NULL
                      AND recorded_at <= CAST(? AS TIMESTAMPTZ)
                    ORDER BY entity_id""",
                [point.recorded_at],
            ).fetchall()
            for row in ent_rows:
                eid = str(row[0])
                if eid not in entities:
                    entities[eid] = KgEntityRow(
                        kb_id=cat_kb_id,
                        entity_id=eid,
                        entity_kind=str(row[1]),
                        canonical_name=str(row[2]),
                        wiki_slug=str(row[3]),
                        summary_cited=str(row[4]) if row[4] is not None else None,
                        decimal_division=str(row[5]),
                        wikidata_qid=str(row[6]) if row[6] is not None else None,
                        lei=str(row[7]) if row[7] is not None else None,
                        ror_id=str(row[8]) if row[8] is not None else None,
                        cpe_or_purl=str(row[9]) if row[9] is not None else None,
                    )

            asrt_rows = session.execute(
                f"""SELECT assertion_id, subject_id, predicate, object_entity_id,
                           literal_num, literal_text, unit_ucum, ci_lower, ci_upper, sample_size_n,
                           stance, derivation_kind, origin_cluster_id,
                           {_fmt_ts_expr("valid_from")},
                           {_fmt_ts_expr("valid_to")},
                           {_fmt_ts_expr("recorded_at")},
                           {_fmt_ts_expr("superseded_at")},
                           superseded_by,
                           logos_receipt_id
                    FROM {prefix}kg_assertions
                    WHERE recorded_at <= CAST(? AS TIMESTAMPTZ)
                      AND (superseded_at IS NULL OR superseded_at > CAST(? AS TIMESTAMPTZ))
                      AND (valid_from IS NULL OR valid_from <= CAST(? AS TIMESTAMPTZ))
                      AND (valid_to IS NULL OR valid_to >= CAST(? AS TIMESTAMPTZ))
                    ORDER BY assertion_id""",
                [point.recorded_at, point.recorded_at, point.valid_at, point.valid_at],
            ).fetchall()
            active_ids: set[str] = set()
            for row in asrt_rows:
                aid = str(row[0])
                active_ids.add(aid)
                assertions.append(
                    KgAssertionRow(
                        kb_id=cat_kb_id,
                        assertion_id=aid,
                        subject_id=str(row[1]),
                        predicate=str(row[2]),
                        object_entity_id=str(row[3]) if row[3] is not None else None,
                        literal_num=float(row[4]) if row[4] is not None else None,
                        literal_text=str(row[5]) if row[5] is not None else None,
                        unit_ucum=str(row[6]) if row[6] is not None else None,
                        ci_lower=float(row[7]) if row[7] is not None else None,
                        ci_upper=float(row[8]) if row[8] is not None else None,
                        sample_size_n=int(row[9]) if row[9] is not None else None,
                        stance=str(row[10]),
                        derivation_kind=str(row[11]),
                        origin_cluster_id=str(row[12]),
                        valid_from=str(row[13]) if row[13] is not None else None,
                        valid_to=str(row[14]) if row[14] is not None else None,
                        recorded_at=str(row[15]),
                        superseded_at=str(row[16]) if row[16] is not None else None,
                        superseded_by=str(row[17]) if row[17] is not None else None,
                        logos_receipt_id=str(row[18]) if row[18] is not None else None,
                    )
                )

            if active_ids:
                span_rows = session.execute(
                    f"""SELECT assertion_id, span_id, artifact_sha256, locator_kind,
                               start_offset, end_offset, bbox_json, row_primary_key, quote_sha256
                        FROM {prefix}kg_evidence_spans
                        ORDER BY assertion_id, span_id"""
                ).fetchall()
                for row in span_rows:
                    aid = str(row[0])
                    if aid in active_ids:
                        spans_by_assertion[aid].append(
                            KgSpanRow(
                                kb_id=cat_kb_id,
                                assertion_id=aid,
                                span_id=str(row[1]),
                                artifact_sha256=str(row[2]),
                                locator_kind=str(row[3]),
                                start_offset=int(row[4]) if row[4] is not None else None,
                                end_offset=int(row[5]) if row[5] is not None else None,
                                bbox_json=str(row[6]) if row[6] is not None else None,
                                row_primary_key=str(row[7]) if row[7] is not None else None,
                                quote_sha256=str(row[8]),
                            )
                        )

            pm_rows = session.execute(
                f"""SELECT passage_id, entity_id, mention_weight, {_fmt_ts_expr("recorded_at")}
                    FROM {prefix}kg_passage_mentions
                    WHERE recorded_at <= CAST(? AS TIMESTAMPTZ)
                    ORDER BY passage_id, entity_id""",
                [point.recorded_at],
            ).fetchall()
            for row in pm_rows:
                passage_mentions.append(
                    KgPassageMentionRow(
                        kb_id=cat_kb_id,
                        passage_id=str(row[0]),
                        entity_id=str(row[1]),
                        mention_weight=float(row[2]),
                        recorded_at=str(row[3]),
                    )
                )

    arrow_table = build_bipartite_arrow(assertions, passage_mentions)
    return ProjectedGraph(
        kb_id=kb_id,
        as_of=point,
        entities=entities,
        assertions=assertions,
        spans_by_assertion=dict(spans_by_assertion),
        passage_mentions=passage_mentions,
        bipartite_arrow=arrow_table,
    )


def build_bipartite_arrow(
    assertions: Sequence[KgAssertionRow],
    passage_mentions: Sequence[KgPassageMentionRow],
) -> pa.Table:
    """Build deterministic Arrow edge table for (entity <-> assertion <-> entity) and (entity <-> passage)."""
    # Compute node degrees first for inverse-degree weighting (HippoRAG-2 hub damping)
    degree: dict[str, int] = defaultdict(int)
    raw_edges: list[tuple[str, str, str, float, str, str]] = []

    for asrt in sorted(assertions, key=lambda a: a.assertion_id):
        if asrt.object_entity_id is None:
            continue
        subj = f"ent:{asrt.subject_id}"
        obj = f"ent:{asrt.object_entity_id}"
        anode = f"asrt:{asrt.assertion_id}"
        base_w = 1.0 if asrt.stance == "SUPPORTS" else 0.5
        for u, v, kind in (
            (subj, anode, "entity_assertion"),
            (anode, subj, "assertion_entity"),
            (anode, obj, "assertion_entity"),
            (obj, anode, "entity_assertion"),
        ):
            degree[u] += 1
            raw_edges.append((u, v, kind, base_w, asrt.assertion_id, asrt.predicate))

    for pm in sorted(passage_mentions, key=lambda m: (m.passage_id, m.entity_id)):
        enode = f"ent:{pm.entity_id}"
        pnode = f"pas:{pm.passage_id}"
        w = float(pm.mention_weight)
        for u, v, kind in (
            (enode, pnode, "entity_passage"),
            (pnode, enode, "passage_entity"),
        ):
            degree[u] += 1
            raw_edges.append((u, v, kind, w, "", "mentioned_in"))

    src_col: list[str] = []
    dst_col: list[str] = []
    kind_col: list[str] = []
    weight_col: list[float] = []
    asrt_col: list[str] = []
    pred_col: list[str] = []

    for u, v, kind, base_w, aid, pred in raw_edges:
        inv_deg = 1.0 / math.sqrt(max(1, degree[u]))
        src_col.append(u)
        dst_col.append(v)
        kind_col.append(kind)
        weight_col.append(round(base_w * inv_deg, 12))
        asrt_col.append(aid)
        pred_col.append(pred)

    return pa.table(
        {
            "src_id": pa.array(src_col, type=pa.string()),
            "dst_id": pa.array(dst_col, type=pa.string()),
            "edge_kind": pa.array(kind_col, type=pa.string()),
            "weight": pa.array(weight_col, type=pa.float64()),
            "assertion_id": pa.array(asrt_col, type=pa.string()),
            "predicate": pa.array(pred_col, type=pa.string()),
        }
    )


def _try_chora_ppr(
    chora_url: str,
    edge_table: pa.Table,
    seed_weights: Mapping[str, float],
    alpha: float,
    tol: float,
    *,
    custody_class: str | None = None,
) -> dict[str, float] | None:
    """Optional delegation to Chora (:8200) personalized_pagerank endpoint; returns None if unreachable."""
    payload: dict[str, Any] = {
        "edges": edge_table.to_pylist(),
        "seed_weights": dict(seed_weights),
        "alpha": alpha,
        "tol": tol,
    }
    headers: dict[str, str] = {"Content-Type": "application/json"}
    with trace_outgoing_call(
        "chora/personalized_pagerank",
        custody_class=custody_class,
        args_payload=payload,
    ) as call:
        if call.meta:
            payload["_meta"] = dict(call.meta)
            headers.update(call.headers)
        req = urllib.request.Request(
            chora_url.rstrip("/") + "/api/v1/personalized_pagerank",
            data=json.dumps(payload, sort_keys=True).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status != 200:
                    call.record_http_status(int(resp.status))
                    return None
                body = json.loads(resp.read().decode("utf-8"))
                if isinstance(body, Mapping):
                    call.record_response(body, http_status=int(resp.status))
                    scores = body.get("scores")
                    if isinstance(scores, Mapping):
                        return {str(k): float(v) for k, v in scores.items()}
        except urllib.error.HTTPError as exc:
            call.record_http_status(int(exc.code))
            return None
        except (OSError, urllib.error.URLError, ValueError) as exc:
            call.record_exception(exc)
            return None
    return None


def personalized_pagerank(
    edge_table: pa.Table,
    seed_weights: Mapping[str, float],
    *,
    alpha: float = DEFAULT_ALPHA,
    tol: float = DEFAULT_TOL,
    max_iter: int = DEFAULT_MAX_ITER,
    chora_url: str | None = None,
    custody_class: str | None = None,
) -> tuple[dict[str, float], str]:
    """Deterministic Personalized PageRank with fixed index-order summation (CHORA-INV-01 parity).

    Returns ``(scores_by_node_id, backend)`` where ``backend`` is ``"chora"`` or ``"local_ppr"``.
    """
    if not 0.0 < alpha < 1.0:
        raise NoesisError("invalid_ppr", "alpha must lie strictly between 0 and 1")
    if tol <= 0.0:
        raise NoesisError("invalid_ppr", "tol must be > 0")

    endpoint = chora_url or os.environ.get("NOESIS_CHORA_URL", "").strip()
    if endpoint:
        remote = _try_chora_ppr(endpoint, edge_table, seed_weights, alpha, tol, custody_class=custody_class)
        if remote is not None:
            return remote, "chora"

    src_list: list[str] = edge_table.column("src_id").to_pylist()
    dst_list: list[str] = edge_table.column("dst_id").to_pylist()
    wt_list: list[float] = edge_table.column("weight").to_pylist()

    node_set: set[str] = set(src_list) | set(dst_list) | set(seed_weights.keys())
    if not node_set:
        return {}, "local_ppr"

    nodes = sorted(node_set)
    idx_of = {node: i for i, node in enumerate(nodes)}
    n = len(nodes)

    # Build deterministic CSR-style incoming adjacency lists sorted by source index.
    out_weight = [0.0] * n
    raw_adj: list[dict[int, float]] = [defaultdict(float) for _ in range(n)]
    for s, d, w in zip(src_list, dst_list, wt_list, strict=True):
        if w <= 0.0:
            continue
        si, di = idx_of[s], idx_of[d]
        raw_adj[si][di] += float(w)
        out_weight[si] += float(w)

    incoming: list[list[tuple[int, float]]] = [[] for _ in range(n)]
    dangling: list[int] = []
    for si in range(n):
        ow = out_weight[si]
        if ow <= 0.0:
            dangling.append(si)
            continue
        for di in sorted(raw_adj[si].keys()):
            incoming[di].append((si, raw_adj[si][di] / ow))

    # Normalized teleport vector
    teleport = [0.0] * n
    seed_total = sum(max(0.0, float(v)) for v in seed_weights.values())
    if seed_total > 0.0:
        for node, weight in sorted(seed_weights.items()):
            if weight > 0.0 and node in idx_of:
                teleport[idx_of[node]] = float(weight) / seed_total
    else:
        uniform = 1.0 / n
        teleport = [uniform] * n

    rank = list(teleport)
    for _ in range(max_iter):
        dangling_mass = 0.0
        for di in dangling:
            dangling_mass += rank[di]

        next_rank = [0.0] * n
        diff = 0.0
        for i in range(n):
            acc = 0.0
            for src_i, prob in incoming[i]:
                acc += rank[src_i] * prob
            val = (1.0 - alpha) * teleport[i] + alpha * (acc + dangling_mass * teleport[i])
            next_rank[i] = val
            diff += abs(val - rank[i])
        rank = next_rank
        if diff < tol:
            break

    return {nodes[i]: round(rank[i], 15) for i in range(n)}, "local_ppr"


def detect_communities(
    entity_ids: Sequence[str],
    assertions: Sequence[KgAssertionRow],
) -> dict[str, str]:
    """Deterministic greedy modularity (Louvain-style) community assignment over the entity graph."""
    nodes = sorted(set(entity_ids))
    if not nodes:
        return {}

    adj: dict[str, dict[str, float]] = {nid: defaultdict(float) for nid in nodes}
    total_weight = 0.0
    for asrt in sorted(assertions, key=lambda a: a.assertion_id):
        if asrt.object_entity_id is None:
            continue
        u, v = asrt.subject_id, asrt.object_entity_id
        if u not in adj or v not in adj or u == v:
            continue
        w = 1.0 if asrt.stance == "SUPPORTS" else 0.25
        adj[u][v] += w
        adj[v][u] += w
        total_weight += w

    if total_weight <= 0.0:
        return {nid: f"cluster_{i:03d}" for i, nid in enumerate(nodes, start=1)}

    m2 = 2.0 * total_weight
    degree = {nid: sum(adj[nid].values()) for nid in nodes}
    comm: dict[str, int] = {nid: i for i, nid in enumerate(nodes)}
    comm_deg: dict[int, float] = {i: degree[nid] for i, nid in enumerate(nodes)}

    for _ in range(16):
        moved = False
        for nid in nodes:
            current_c = comm[nid]
            k_i = degree[nid]
            if k_i <= 0.0:
                continue
            comm_deg[current_c] -= k_i
            weights_to_c: dict[int, float] = defaultdict(float)
            for nb, w in sorted(adj[nid].items()):
                weights_to_c[comm[nb]] += w

            best_c = current_c
            best_gain = 0.0
            for candidate_c in sorted(weights_to_c.keys()):
                k_in = weights_to_c[candidate_c]
                gain = k_in - (comm_deg[candidate_c] * k_i) / m2
                if gain > best_gain + 1e-12 or (abs(gain - best_gain) <= 1e-12 and candidate_c < best_c and gain > 0):
                    best_gain = gain
                    best_c = candidate_c

            comm[nid] = best_c
            comm_deg[best_c] += k_i
            if best_c != current_c:
                moved = True
        if not moved:
            break

    # Canonical cluster numbering by smallest member entity_id
    members_by_raw: dict[int, list[str]] = defaultdict(list)
    for nid in nodes:
        members_by_raw[comm[nid]].append(nid)
    ordered_groups = sorted(members_by_raw.values(), key=lambda grp: (grp[0], len(grp)))
    result: dict[str, str] = {}
    for idx, group in enumerate(ordered_groups, start=1):
        cid = f"cluster_{idx:03d}"
        for nid in group:
            result[nid] = cid
    return result


def encode_choravp1(
    entities: Sequence[KgEntityRow],
    assertions: Sequence[KgAssertionRow],
    *,
    ppr_scores: Mapping[str, float] | None = None,
    communities: Mapping[str, str] | None = None,
) -> bytes:
    """Encode a deterministic ``CHORAVP1`` binary viewport buffer for ``<ChoraCanvas />``."""
    sorted_entities = sorted(entities, key=lambda e: e.entity_id)
    sorted_edges = sorted(
        [a for a in assertions if a.object_entity_id is not None],
        key=lambda a: a.assertion_id,
    )
    comm_map = communities or {}
    scores = ppr_scores or {}

    # Deterministic radial cluster layout
    by_cluster: dict[str, list[KgEntityRow]] = defaultdict(list)
    for ent in sorted_entities:
        by_cluster[comm_map.get(ent.entity_id, "cluster_001")].append(ent)

    cluster_names = sorted(by_cluster.keys())
    cluster_count = max(1, len(cluster_names))
    node_payloads: list[dict[str, Any]] = []
    for c_idx, cname in enumerate(cluster_names):
        c_angle = (2.0 * math.pi * c_idx) / cluster_count
        cx = 240.0 * math.cos(c_angle) if cluster_count > 1 else 0.0
        cy = 240.0 * math.sin(c_angle) if cluster_count > 1 else 0.0
        members = by_cluster[cname]
        m_count = max(1, len(members))
        for m_idx, ent in enumerate(members):
            m_angle = (2.0 * math.pi * m_idx) / m_count
            radius = 80.0 if m_count > 1 else 0.0
            x = round(cx + radius * math.cos(m_angle), 4)
            y = round(cy + radius * math.sin(m_angle), 4)
            node_payloads.append(
                {
                    "id": ent.entity_id,
                    "label": ent.canonical_name,
                    "kind": ent.entity_kind,
                    "division": ent.decimal_division,
                    "cluster": cname,
                    "score": round(float(scores.get(f"ent:{ent.entity_id}", scores.get(ent.entity_id, 0.0))), 8),
                    "x": x,
                    "y": y,
                }
            )
    node_payloads.sort(key=lambda item: str(item["id"]))

    edge_payloads = [
        {
            "id": a.assertion_id,
            "source": a.subject_id,
            "target": a.object_entity_id,
            "predicate": a.predicate,
            "stance": a.stance,
            "derivation_kind": a.derivation_kind,
            "origin_cluster_id": a.origin_cluster_id,
        }
        for a in sorted_edges
    ]

    body = json.dumps(
        {"schema": "chora.viewport-v1", "nodes": node_payloads, "edges": edge_payloads},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    header = struct.pack(">8sHIII", CHORAVP1_MAGIC, CHORAVP1_VERSION, len(node_payloads), len(edge_payloads), len(body))
    digest = hashlib.sha256(header + body).digest()
    return header + body + digest


def decode_choravp1(data: bytes) -> dict[str, Any]:
    """Decode and verify checksum of a ``CHORAVP1`` binary viewport buffer."""
    header_size = struct.calcsize(">8sHIII")
    if len(data) < header_size + 32:
        raise NoesisError("invalid_viewport", "CHORAVP1 buffer is truncated")
    magic, version, node_count, edge_count, body_len = struct.unpack(">8sHIII", data[:header_size])
    if magic != CHORAVP1_MAGIC or version != CHORAVP1_VERSION:
        raise NoesisError("invalid_viewport", f"unexpected CHORAVP1 header: {magic!r} v{version}")
    if len(data) != header_size + body_len + 32:
        raise NoesisError("invalid_viewport", "CHORAVP1 length mismatch")
    body = data[header_size : header_size + body_len]
    trailer = data[header_size + body_len :]
    if hashlib.sha256(data[: header_size + body_len]).digest() != trailer:
        raise NoesisError("invalid_viewport", "CHORAVP1 SHA-256 trailer mismatch")
    parsed: dict[str, Any] = json.loads(body.decode("utf-8"))
    if len(parsed.get("nodes", ())) != node_count or len(parsed.get("edges", ())) != edge_count:
        raise NoesisError("invalid_viewport", "CHORAVP1 node/edge count mismatch")
    return parsed


def verify_assertion_evidence(
    assertions: Sequence[KgAssertionRow],
    spans_by_assertion: Mapping[str, Sequence[KgSpanRow]],
    *,
    capture_root: Path | None = None,
    artifact_texts: Mapping[str, str] | None = None,
    min_independent_origins: int = 2,
) -> dict[str, Any]:
    """Verify INV-01 evidence span digests, collapse INV-03 origins, and compute INV-02 epistemic verdict."""
    span_failures: list[dict[str, Any]] = []
    verified_assertions: list[KgAssertionRow] = []

    for asrt in assertions:
        spans = spans_by_assertion.get(asrt.assertion_id, ())
        asrt_ok = True
        for span in spans:
            if not _SHA256_RE.fullmatch(span.quote_sha256) or not _SHA256_RE.fullmatch(span.artifact_sha256):
                span_failures.append(
                    {
                        "assertion_id": asrt.assertion_id,
                        "span_id": span.span_id,
                        "reason": "invalid_sha256_format",
                    }
                )
                asrt_ok = False
                continue
            blob_text: str | None = None
            if artifact_texts and span.artifact_sha256 in artifact_texts:
                blob_text = artifact_texts[span.artifact_sha256]
            elif capture_root is not None:
                candidate = capture_root / f"{span.artifact_sha256}.txt"
                if candidate.is_file():
                    blob_text = candidate.read_text(encoding="utf-8")
            if (
                blob_text is not None
                and span.locator_kind == "utf8_char_range"
                and span.start_offset is not None
                and span.end_offset is not None
            ):
                if not 0 <= span.start_offset < span.end_offset <= len(blob_text):
                    span_failures.append(
                        {
                            "assertion_id": asrt.assertion_id,
                            "span_id": span.span_id,
                            "reason": "span_out_of_range",
                        }
                    )
                    asrt_ok = False
                else:
                    actual_digest = sha256_text(blob_text[span.start_offset : span.end_offset])
                    if actual_digest != span.quote_sha256:
                        span_failures.append(
                            {
                                "assertion_id": asrt.assertion_id,
                                "span_id": span.span_id,
                                "reason": "quote_sha256_mismatch",
                                "expected": span.quote_sha256,
                                "actual": actual_digest,
                            }
                        )
                        asrt_ok = False
        if asrt_ok:
            verified_assertions.append(asrt)

    # Group by proposition key (subject, predicate, target) to check INV-02 contradictions & INV-03 origins
    grouped: dict[tuple[str, str, str], dict[str, set[str]]] = defaultdict(
        lambda: {"SUPPORTS": set(), "REFUTES": set()}
    )
    all_support_origins: set[str] = set()
    all_refute_origins: set[str] = set()
    for asrt in verified_assertions:
        target = (
            asrt.object_entity_id
            if asrt.object_entity_id is not None
            else f"num:{asrt.literal_num}:{asrt.unit_ucum or ''}"
            if asrt.literal_num is not None
            else f"txt:{asrt.literal_text or ''}"
        )
        key = (asrt.subject_id, asrt.predicate, target)
        grouped[key][asrt.stance].add(asrt.origin_cluster_id)
        if asrt.stance == "SUPPORTS":
            all_support_origins.add(asrt.origin_cluster_id)
        else:
            all_refute_origins.add(asrt.origin_cluster_id)

    contradictions: list[dict[str, Any]] = []
    for (subj, pred, target), stances in sorted(grouped.items()):
        if stances["SUPPORTS"] and stances["REFUTES"]:
            contradictions.append(
                {
                    "subject_id": subj,
                    "predicate": pred,
                    "target": target,
                    "supporting_origins": sorted(stances["SUPPORTS"]),
                    "refuting_origins": sorted(stances["REFUTES"]),
                }
            )

    if span_failures:
        verdict = "ABSTAIN"
        reason = "span_integrity_failed"
    elif contradictions:
        verdict = "ABSTAIN"
        reason = "contradiction"
    elif all_refute_origins and not all_support_origins:
        verdict = "REFUTED" if len(all_refute_origins) >= min_independent_origins else "ABSTAIN"
        reason = "corroborated_refutation" if verdict == "REFUTED" else "insufficient_independent_origins"
    elif all_support_origins:
        verdict = "SUPPORTED" if len(all_support_origins) >= min_independent_origins else "ABSTAIN"
        reason = "corroborated_support" if verdict == "SUPPORTED" else "insufficient_independent_origins"
    else:
        verdict = "ABSTAIN"
        reason = "no_supporting_assertions"

    return {
        "verdict": verdict,
        "reason": reason,
        "min_independent_origins": min_independent_origins,
        "supporting_origins": sorted(all_support_origins),
        "refuting_origins": sorted(all_refute_origins),
        "effective_origins": len(all_support_origins) if verdict == "SUPPORTED" else len(all_refute_origins),
        "contradictions": contradictions,
        "span_failures": span_failures,
        "verified_assertion_ids": [a.assertion_id for a in verified_assertions],
    }


def _extract_seeds(
    graph: ProjectedGraph,
    *,
    query: str | None = None,
    seed_entities: Sequence[str] = (),
) -> dict[str, float]:
    seeds: dict[str, float] = {}
    for eid in seed_entities:
        if eid in graph.entities:
            seeds[f"ent:{eid}"] = seeds.get(f"ent:{eid}", 0.0) + 1.0
    if query:
        q_lower = query.strip().lower()
        q_tokens = set(words(query))
        for ent in sorted(graph.entities.values(), key=lambda e: e.entity_id):
            name_lower = ent.canonical_name.lower()
            haystack_tokens = set(words(ent.canonical_name)) | set(words(ent.summary_cited or ""))
            overlap = len(q_tokens & haystack_tokens)
            if q_lower and (q_lower in name_lower or name_lower in q_lower):
                seeds[f"ent:{ent.entity_id}"] = seeds.get(f"ent:{ent.entity_id}", 0.0) + 2.0
            elif overlap > 0:
                seeds[f"ent:{ent.entity_id}"] = seeds.get(f"ent:{ent.entity_id}", 0.0) + float(overlap) / max(
                    1, len(q_tokens)
                )
        for pm in graph.passage_mentions:
            p_tokens = set(words(pm.passage_id.replace("_", " ").replace("#", " ")))
            overlap = len(q_tokens & p_tokens)
            if overlap > 0:
                seeds[f"pas:{pm.passage_id}"] = seeds.get(f"pas:{pm.passage_id}", 0.0) + float(overlap)
    return seeds


def _k_hop_entities(
    graph: ProjectedGraph,
    seed_entity_ids: Sequence[str],
    hops: int,
) -> set[str]:
    adj: dict[str, set[str]] = defaultdict(set)
    for asrt in graph.assertions:
        if asrt.object_entity_id is not None:
            adj[asrt.subject_id].add(asrt.object_entity_id)
            adj[asrt.object_entity_id].add(asrt.subject_id)
    visited: set[str] = set()
    frontier: deque[tuple[str, int]] = deque()
    for eid in sorted(set(seed_entity_ids)):
        if eid in graph.entities:
            visited.add(eid)
            frontier.append((eid, 0))
    while frontier:
        curr, dist = frontier.popleft()
        if dist >= hops:
            continue
        for nb in sorted(adj.get(curr, ())):
            if nb not in visited:
                visited.add(nb)
                frontier.append((nb, dist + 1))
    return visited


def query_subgraph(
    registry: KbRegistry,
    kb_id: str,
    *,
    query: str | None = None,
    seed_entities: Sequence[str] = (),
    mode: str = "ppr",
    hops: int = 2,
    top_k: int = 20,
    valid_at: str | None = None,
    recorded_at: str | None = None,
    alpha: float = DEFAULT_ALPHA,
    tol: float = DEFAULT_TOL,
    attach_kb_ids: Sequence[str] | None = None,
    artifacts_dir: Path | None = None,
    chora_url: str | None = None,
) -> dict[str, Any]:
    """Run bitemporal k-hop or HippoRAG-2 PPR subgraph retrieval with CHORAVP1 layout and INV-01..03 checks."""
    if mode not in ("ppr", "k_hop"):
        raise NoesisError("invalid_query", "mode must be 'ppr' or 'k_hop'")
    if not 1 <= hops <= 6:
        raise NoesisError("invalid_query", "hops must be between 1 and 6")
    if not 1 <= top_k <= 200:
        raise NoesisError("invalid_query", "top_k must be between 1 and 200")

    record = registry.kb_get(kb_id)
    point = AsOf.of(valid_at, recorded_at)
    graph = project_bitemporal_graph(registry, kb_id, as_of=point, attach_kb_ids=attach_kb_ids)
    seeds = _extract_seeds(graph, query=query, seed_entities=seed_entities)
    direct_seed_entities = {k[4:] for k in seeds if k.startswith("ent:")}

    ppr_scores, backend = personalized_pagerank(
        graph.bipartite_arrow,
        seeds,
        alpha=alpha,
        tol=tol,
        chora_url=chora_url,
        custody_class=record.manifest.custody_class,
    )

    if mode == "k_hop" and direct_seed_entities:
        selected_ids = _k_hop_entities(graph, sorted(direct_seed_entities), hops)
        ranked_entity_ids = sorted(
            selected_ids,
            key=lambda eid: (-ppr_scores.get(f"ent:{eid}", 0.0), eid),
        )[:top_k]
    else:
        ranked_entity_ids = sorted(
            graph.entities.keys(),
            key=lambda eid: (-ppr_scores.get(f"ent:{eid}", 0.0), eid),
        )[:top_k]
        if seeds:
            ranked_entity_ids = [
                eid
                for eid in ranked_entity_ids
                if ppr_scores.get(f"ent:{eid}", 0.0) > 0.0 or eid in direct_seed_entities
            ]

    selected_set = set(ranked_entity_ids)
    selected_entities = [graph.entities[eid] for eid in ranked_entity_ids]
    selected_assertions = [
        asrt
        for asrt in graph.assertions
        if asrt.subject_id in selected_set and (asrt.object_entity_id is None or asrt.object_entity_id in selected_set)
    ]

    communities = detect_communities(ranked_entity_ids, selected_assertions)
    verification = verify_assertion_evidence(
        selected_assertions,
        graph.spans_by_assertion,
        capture_root=record.capture_root,
        min_independent_origins=record.manifest.policy.min_independent_origins,
    )

    # Top passages ranked by PPR
    passage_scores = sorted(
        ((node[4:], score) for node, score in ppr_scores.items() if node.startswith("pas:") and score > 0.0),
        key=lambda item: (-item[1], item[0]),
    )[:top_k]

    # Bridge entities: recovered via multi-hop PPR that were NOT in direct lexical/seed matches
    bridge_entities = [
        {
            "entity_id": ent.entity_id,
            "canonical_name": ent.canonical_name,
            "ppr_score": ppr_scores.get(f"ent:{ent.entity_id}", 0.0),
            "cluster_id": communities.get(ent.entity_id, "cluster_001"),
        }
        for ent in selected_entities
        if ent.entity_id not in direct_seed_entities and ppr_scores.get(f"ent:{ent.entity_id}", 0.0) > 0.0
    ]

    viewport_bytes = encode_choravp1(
        selected_entities,
        selected_assertions,
        ppr_scores=ppr_scores,
        communities=communities,
    )
    viewport_sha256 = hashlib.sha256(viewport_bytes).hexdigest()
    viewport_uri: str | None = None
    if artifacts_dir is not None:
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        vp_path = artifacts_dir / f"{viewport_sha256}.viewport"
        if not vp_path.exists():
            vp_path.write_bytes(viewport_bytes)
        viewport_uri = f"artifact://{viewport_sha256}"

    return {
        "kb_id": kb_id,
        "custody_class": record.manifest.custody_class,
        "mode": mode,
        "backend": backend,
        "as_of": point.as_dict(),
        "seed_entities": sorted(direct_seed_entities),
        "verdict": verification["verdict"],
        "reason": verification["reason"],
        "effective_origins": verification["effective_origins"],
        "min_independent_origins": verification["min_independent_origins"],
        "contradictions": verification["contradictions"],
        "span_failures": verification["span_failures"],
        "entity_count": len(selected_entities),
        "assertion_count": len(selected_assertions),
        "entities": [
            ent.as_dict()
            | {
                "ppr_score": ppr_scores.get(f"ent:{ent.entity_id}", 0.0),
                "cluster_id": communities.get(ent.entity_id, "cluster_001"),
                "is_bridge": ent.entity_id not in direct_seed_entities,
            }
            for ent in selected_entities
        ],
        "bridge_entities": bridge_entities,
        "passages": [{"passage_id": pid, "ppr_score": score} for pid, score in passage_scores],
        "assertions": [
            asrt.as_dict()
            | {"evidence_spans": [s.as_dict() for s in graph.spans_by_assertion.get(asrt.assertion_id, ())]}
            for asrt in selected_assertions
        ],
        "communities": communities,
        "viewport_sha256": viewport_sha256,
        "viewport_uri": viewport_uri,
        "viewport_b64": base64.b64encode(viewport_bytes).decode("ascii"),
    }

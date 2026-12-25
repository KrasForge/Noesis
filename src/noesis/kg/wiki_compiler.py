"""Deterministic KB-to-Modulo Markdown Wiki Compiler (ADR-009 / NOESIS-3303).

Compiles any isolated Knowledge Base (``kb_id``) or filtered decimal/cluster/PPR subgraph into
four deterministic ``Modulo`` Markdown page archetypes:
  1. Wiki Home & MOC (``[[KB: <Title> — Index]]``) with ``CHORAVP1`` viewport embed.
  2. Entity Dossier pages (``[[<Canonical Name>]]``) with ``noesis.wiki-page.v1`` YAML frontmatter,
     human-owned ``## Operator Notes & Theses``, fenced ``noesis:managed`` evidence regions,
     ``[[Target Entity]]`` wikilinks, ``noesis-evidence`` blocks, and Logos inference annotations.
  3. Topic & Cluster Synthesis pages (``[[Cluster: <Decimal/Louvain Topic>]]``).
  4. Epistemic Contradictions & Open Gaps Ledger (``[[KB: <Title> — Contradictions & Abstentions]]``).

Enforces custody propagation (``visibility: private_vault``, ``public_garden_blocked: true`` for
restricted KBs), non-destructive incremental merge/diff (``sync_wiki_against_existing``), and
deterministic offline portable export (``--format dir | zip | pack-v2``).
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import zipfile
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import NoesisError
from ..times import AsOf
from .deduction import build_cutset_payload, build_datalog_payload, solve_minimal_cutset_locally
from .ppr_bridge import (
    KgAssertionRow,
    KgEntityRow,
    KgSpanRow,
    ProjectedGraph,
    detect_communities,
    encode_choravp1,
    personalized_pagerank,
    project_bitemporal_graph,
    verify_assertion_evidence,
)
from .registry import RESTRICTED_CUSTODY_CLASSES, KbRecord, KbRegistry, load_predicates

WIKI_PAGE_SCHEMA = "noesis.wiki-page.v1"
WIKI_MANIFEST_SCHEMA = "noesis.wiki-bundle-v1"
PACK_V2_SCHEMA = "pack-manifest-v2.schema.json"
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)

_MANAGED_BLOCK_RE = re.compile(
    r'<!--\s*noesis:managed:start\s+section="(?P<section>[^"]+)"\s+sha256="(?P<sha256>[0-9a-f]{32,64})"\s*-->\n'
    r"(?P<body>[\s\S]*?)\n"
    r"<!--\s*noesis:managed:end\s*-->",
    re.MULTILINE,
)
_FRONTMATTER_RE = re.compile(r"^---\n(?P<fm>[\s\S]*?)\n---\n", re.MULTILINE)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _managed_digest(body: str) -> str:
    return _sha256_text(body)[:32]


def _safe_filename(title: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", title.strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return f"{cleaned}.md"


def _yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list):
        return json.dumps(value, ensure_ascii=False)
    text = str(value)
    if re.fullmatch(r"[A-Za-z0-9_.:/-]+", text) and not re.fullmatch(r"[0-9]+", text):
        return text
    return json.dumps(text, ensure_ascii=False)


def _render_frontmatter(fields: Sequence[tuple[str, Any]]) -> str:
    lines = ["---"]
    for key, val in fields:
        if val is not None:
            lines.append(f"{key}: {_yaml_scalar(val)}")
    lines.append("---")
    return "\n".join(lines) + "\n"


def _fenced_managed(section: str, body: str) -> str:
    clean_body = body.strip("\n")
    digest = _managed_digest(clean_body)
    return (
        f'<!-- noesis:managed:start section="{section}" sha256="{digest}" -->\n'
        f"{clean_body}\n"
        "<!-- noesis:managed:end -->"
    )


def _compute_kb_snapshot_sha256(record: KbRecord, graph: ProjectedGraph) -> str:
    payload = {
        "kb_id": record.manifest.kb_id,
        "manifest_sha256": record.manifest.sha256(),
        "entities": [graph.entities[eid].as_dict() for eid in sorted(graph.entities.keys())],
        "assertions": [a.as_dict() for a in sorted(graph.assertions, key=lambda x: x.assertion_id)],
        "spans": {
            aid: [s.as_dict() for s in sorted(spans, key=lambda x: x.span_id)]
            for aid, spans in sorted(graph.spans_by_assertion.items())
        },
    }
    return _sha256_text(json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")))


def _resolve_deterministic_as_of(
    registry: KbRegistry,
    kb_id: str,
    valid_at: str | None,
    recorded_at: str | None,
) -> tuple[AsOf, str]:
    """Return ``(as_of_filter, display_date_utc)`` deterministically so repeated builds are byte-identical."""
    if valid_at is not None or recorded_at is not None:
        point = AsOf.of(valid_at, recorded_at)
        return point, point.valid_at[:10]

    with registry.open_store(kb_id, read_only=True) as store:
        row = store.fetchone(
            """SELECT max(ts) FROM (
                   SELECT strftime(recorded_at AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS ts FROM kg_assertions
                   UNION ALL
                   SELECT strftime(recorded_at AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS ts FROM kg_entities
                   UNION ALL
                   SELECT strftime(created_at AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS ts FROM kb_metadata
               )"""
        )
    latest = str(row[0]) if (row and row[0] is not None) else "1970-01-01T00:00:00.000000Z"
    point = AsOf(valid_at=latest, recorded_at=latest)
    return point, latest[:10]


def _custody_visibility(record: KbRecord) -> tuple[str, bool]:
    blocked = (
        record.manifest.custody_class in RESTRICTED_CUSTODY_CLASSES
        or not record.manifest.policy.allow_public_garden_export
    )
    return ("private_vault" if blocked else "workspace"), blocked


@dataclass(frozen=True)
class CompiledWikiPage:
    rel_path: str
    title: str
    archetype: str
    content: str
    content_sha256: str
    managed_digests: dict[str, str]
    visibility: str
    public_garden_blocked: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "title": self.title,
            "archetype": self.archetype,
            "content_sha256": self.content_sha256,
            "managed_digests": dict(self.managed_digests),
            "visibility": self.visibility,
            "public_garden_blocked": self.public_garden_blocked,
        }


@dataclass(frozen=True)
class CompiledWiki:
    kb_id: str
    title: str
    custody_class: str
    visibility: str
    public_garden_blocked: bool
    kb_snapshot_sha256: str
    as_of: AsOf
    viewport_filename: str
    viewport_bytes: bytes
    viewport_sha256: str
    pages: tuple[CompiledWikiPage, ...]
    manifest: dict[str, Any]

    def page_map(self) -> dict[str, str]:
        return {page.rel_path: page.content for page in self.pages}

    def as_summary(self) -> dict[str, Any]:
        return {
            "kb_id": self.kb_id,
            "title": self.title,
            "custody_class": self.custody_class,
            "visibility": self.visibility,
            "public_garden_blocked": self.public_garden_blocked,
            "kb_snapshot_sha256": self.kb_snapshot_sha256,
            "as_of": self.as_of.as_dict(),
            "viewport_filename": self.viewport_filename,
            "viewport_sha256": self.viewport_sha256,
            "page_count": len(self.pages),
            "pages": [page.as_dict() for page in self.pages],
        }


def _extract_managed_blocks(markdown: str) -> list[tuple[str, str, str, int, int]]:
    """Return ``[(section, stamped_sha256, body, span_start, span_end)]``."""
    return [
        (m.group("section"), m.group("sha256"), m.group("body"), m.start(), m.end())
        for m in _MANAGED_BLOCK_RE.finditer(markdown)
    ]


def _page_from_markdown(
    rel_path: str,
    title: str,
    archetype: str,
    content: str,
    visibility: str,
    public_garden_blocked: bool,
) -> CompiledWikiPage:
    blocks = _extract_managed_blocks(content)
    return CompiledWikiPage(
        rel_path=rel_path,
        title=title,
        archetype=archetype,
        content=content,
        content_sha256=_sha256_text(content),
        managed_digests={section: digest for section, digest, _, _, _ in blocks},
        visibility=visibility,
        public_garden_blocked=public_garden_blocked,
    )


def _load_aliases_by_entity(registry: KbRegistry, kb_id: str) -> dict[str, list[str]]:
    aliases: dict[str, list[str]] = defaultdict(list)
    with registry.open_store(kb_id, read_only=True) as store:
        rows = store.fetchall(
            "SELECT entity_id, raw_identifier FROM kg_entity_aliases ORDER BY entity_id, raw_identifier"
        )
    for row in rows:
        aliases[str(row[0])].append(str(row[1]))
    return {eid: sorted(set(vals)) for eid, vals in aliases.items()}


def _format_target(asrt: KgAssertionRow, entities: Mapping[str, KgEntityRow]) -> str:
    if asrt.object_entity_id is not None:
        target = entities.get(asrt.object_entity_id)
        name = target.wiki_slug if target is not None else asrt.object_entity_id
        return f"[[{name}]]"
    if asrt.literal_num is not None:
        unit = f" {asrt.unit_ucum}" if asrt.unit_ucum else ""
        ci = ""
        if asrt.ci_lower is not None and asrt.ci_upper is not None:
            ci = f" (95% CI [{asrt.ci_lower:g}, {asrt.ci_upper:g}])"
        sample = f" (n={asrt.sample_size_n})" if asrt.sample_size_n is not None else ""
        return f"`{asrt.literal_num:g}{unit}`{ci}{sample}"
    return f"`{asrt.literal_text or ''}`"


def compile_wiki(
    registry: KbRegistry,
    kb_id: str,
    *,
    decimal_division: str | None = None,
    cluster_id: str | None = None,
    query: str | None = None,
    seed_entities: Sequence[str] = (),
    valid_at: str | None = None,
    recorded_at: str | None = None,
    attach_kb_ids: Sequence[str] | None = None,
) -> CompiledWiki:
    """Compile a Knowledge Base (or filtered decimal/cluster/PPR subgraph) deterministically into Modulo Markdown."""
    record = registry.kb_get(kb_id)
    visibility, public_garden_blocked = _custody_visibility(record)
    point, display_date = _resolve_deterministic_as_of(registry, kb_id, valid_at, recorded_at)
    full_graph = project_bitemporal_graph(registry, kb_id, as_of=point, attach_kb_ids=attach_kb_ids)
    pred_defs = load_predicates()
    aliases_by_entity = _load_aliases_by_entity(registry, kb_id)

    # Compute communities & PPR scores deterministically
    all_entity_ids = sorted(full_graph.entities.keys())
    communities = detect_communities(all_entity_ids, full_graph.assertions)

    seed_weights: dict[str, float] = {}
    for eid in seed_entities:
        if eid in full_graph.entities:
            seed_weights[f"ent:{eid}"] = 1.0
    if query:
        q_low = query.strip().lower()
        for eid in all_entity_ids:
            ent = full_graph.entities[eid]
            if q_low and (q_low in ent.canonical_name.lower() or q_low in (ent.summary_cited or "").lower()):
                seed_weights[f"ent:{eid}"] = seed_weights.get(f"ent:{eid}", 0.0) + 1.0

    ppr_scores, _ = personalized_pagerank(full_graph.bipartite_arrow, seed_weights)

    # Filter entity subset if decimal_division, cluster_id, or query/seed_entities was requested
    selected_ids: set[str] = set(all_entity_ids)
    if decimal_division is not None:
        selected_ids &= {eid for eid in all_entity_ids if full_graph.entities[eid].decimal_division == decimal_division}
    if cluster_id is not None:
        selected_ids &= {eid for eid in all_entity_ids if communities.get(eid) == cluster_id}
    if seed_weights:
        selected_ids &= {
            eid for eid in all_entity_ids if ppr_scores.get(f"ent:{eid}", 0.0) > 0.0 or f"ent:{eid}" in seed_weights
        }

    ordered_ids = sorted(selected_ids)
    selected_entities = [full_graph.entities[eid] for eid in ordered_ids]
    selected_assertions = [
        a
        for a in full_graph.assertions
        if a.subject_id in selected_ids and (a.object_entity_id is None or a.object_entity_id in selected_ids)
    ]

    filtered_graph = ProjectedGraph(
        kb_id=kb_id,
        as_of=point,
        entities={eid: full_graph.entities[eid] for eid in ordered_ids},
        assertions=selected_assertions,
        spans_by_assertion={
            aid: full_graph.spans_by_assertion[aid]
            for aid in sorted({a.assertion_id for a in selected_assertions})
            if aid in full_graph.spans_by_assertion
        },
        passage_mentions=[pm for pm in full_graph.passage_mentions if pm.entity_id in selected_ids],
        bipartite_arrow=full_graph.bipartite_arrow,
    )

    kb_snapshot_sha256 = _compute_kb_snapshot_sha256(record, filtered_graph)
    viewport_filename = f"{kb_id}.viewport"
    viewport_bytes = encode_choravp1(
        selected_entities,
        selected_assertions,
        ppr_scores=ppr_scores,
        communities=communities,
    )
    viewport_sha256 = _sha256_bytes(viewport_bytes)

    # Evaluate global epistemic status & bitemporal functional conflicts for ledger + dossiers
    min_origins = record.manifest.policy.min_independent_origins
    evidence_summary = verify_assertion_evidence(
        selected_assertions,
        filtered_graph.spans_by_assertion,
        capture_root=record.capture_root,
        min_independent_origins=min_origins,
    )
    datalog_payload = build_datalog_payload(filtered_graph)
    from .deduction import _evaluate_datalog_locally

    datalog_results = _evaluate_datalog_locally(filtered_graph, datalog_payload["functional_predicates"])
    functional_conflicts: list[dict[str, Any]] = datalog_results["bitemporal_functional_conflicts"]
    effective_control: list[dict[str, Any]] = datalog_results["effective_control"]

    # Group assertions by proposition key to classify SUPPORTED / REFUTED / CONTRADICTED / ABSTAIN
    prop_groups: dict[tuple[str, str, str], list[KgAssertionRow]] = defaultdict(list)
    for asrt in selected_assertions:
        tgt = (
            asrt.object_entity_id
            if asrt.object_entity_id is not None
            else f"num:{asrt.literal_num}:{asrt.unit_ucum or ''}"
            if asrt.literal_num is not None
            else f"txt:{asrt.literal_text or ''}"
        )
        prop_groups[(asrt.subject_id, asrt.predicate, tgt)].append(asrt)

    contradictions_ledger: list[dict[str, Any]] = []
    abstentions_ledger: list[dict[str, Any]] = []
    span_failed_ids = {f["assertion_id"] for f in evidence_summary["span_failures"]}

    for (subj_id, pred, tgt), rows in sorted(prop_groups.items()):
        sup_origins = sorted({r.origin_cluster_id for r in rows if r.stance == "SUPPORTS"})
        ref_origins = sorted({r.origin_cluster_id for r in rows if r.stance == "REFUTES"})
        if sup_origins and ref_origins:
            contradictions_ledger.append(
                {
                    "kind": "stance_collision",
                    "subject_id": subj_id,
                    "predicate": pred,
                    "target": tgt,
                    "supporting_origins": sup_origins,
                    "refuting_origins": ref_origins,
                    "assertion_ids": sorted(r.assertion_id for r in rows),
                }
            )
        elif any(r.assertion_id in span_failed_ids for r in rows):
            abstentions_ledger.append(
                {
                    "reason": "span_integrity_failed",
                    "subject_id": subj_id,
                    "predicate": pred,
                    "target": tgt,
                    "origin_count": len(set(sup_origins) | set(ref_origins)),
                    "assertion_ids": sorted(r.assertion_id for r in rows),
                }
            )
        else:
            origins = sup_origins or ref_origins
            if len(origins) < min_origins:
                abstentions_ledger.append(
                    {
                        "reason": "single_origin" if len(origins) == 1 else "insufficient_independent_origins",
                        "subject_id": subj_id,
                        "predicate": pred,
                        "target": tgt,
                        "origin_count": len(origins),
                        "assertion_ids": sorted(r.assertion_id for r in rows),
                    }
                )

    for fconf in functional_conflicts:
        contradictions_ledger.append(
            {
                "kind": "bitemporal_functional_conflict",
                "subject_id": fconf["subject_id"],
                "predicate": fconf["predicate"],
                "target": f"{fconf['value_a']} vs {fconf['value_b']}",
                "supporting_origins": sorted({fconf["origin_a"], fconf["origin_b"]}),
                "refuting_origins": [],
                "assertion_ids": sorted([fconf["assertion_a"], fconf["assertion_b"]]),
            }
        )

    pages: list[CompiledWikiPage] = []

    # Group clusters for Topic & Cluster Synthesis pages
    clusters: dict[str, list[KgEntityRow]] = defaultdict(list)
    for ent in selected_entities:
        cid = communities.get(ent.entity_id, "cluster_001")
        clusters[cid].append(ent)

    cluster_titles: dict[str, str] = {}
    for cid in sorted(clusters.keys()):
        members = sorted(clusters[cid], key=lambda e: (-ppr_scores.get(f"ent:{e.entity_id}", 0.0), e.entity_id))
        divisions = sorted({m.decimal_division for m in members})
        primary_div = divisions[0] if divisions else "000"
        lead = members[0].canonical_name if members else cid
        cluster_titles[cid] = f"Cluster: d{primary_div} {cid} — {lead}"

    index_title = f"KB: {record.manifest.title} — Index"
    contradictions_title = f"KB: {record.manifest.title} — Contradictions & Abstentions"

    # 1. Entity Dossier Pages
    for ent in sorted(selected_entities, key=lambda e: (e.wiki_slug, e.entity_id)):
        ent_aliases = aliases_by_entity.get(ent.entity_id, [])
        outgoing = [a for a in selected_assertions if a.subject_id == ent.entity_id]
        incoming = [a for a in selected_assertions if a.object_entity_id == ent.entity_id]
        ent_origins = sorted({a.origin_cluster_id for a in (*outgoing, *incoming)})

        fm = _render_frontmatter(
            [
                ("modulo_schema", WIKI_PAGE_SCHEMA),
                ("page_archetype", "entity_dossier"),
                ("kb_id", kb_id),
                ("kb_snapshot_sha256", kb_snapshot_sha256),
                ("entity_id", ent.entity_id),
                ("entity_kind", ent.entity_kind),
                ("decimal_division", ent.decimal_division),
                ("visibility", visibility),
                ("public_garden_blocked", public_garden_blocked),
                ("aliases", ent_aliases),
                ("wikidata_qid", ent.wikidata_qid),
                ("lei", ent.lei),
                ("ror_id", ent.ror_id),
                ("cpe_or_purl", ent.cpe_or_purl),
                ("origin_count", len(ent_origins)),
                ("cluster_id", communities.get(ent.entity_id, "cluster_001")),
            ]
        )

        body_lines: list[str] = [f"## Verified Relationships & Facts (As of {display_date} UTC)", ""]
        if ent.summary_cited:
            body_lines.extend([ent.summary_cited, ""])

        # Group outgoing assertions by predicate
        out_by_pred: dict[str, list[KgAssertionRow]] = defaultdict(list)
        for a in outgoing:
            out_by_pred[a.predicate].append(a)

        if out_by_pred:
            for pred_name in sorted(out_by_pred.keys()):
                rows = sorted(out_by_pred[pred_name], key=lambda x: x.assertion_id)
                label = pred_defs[pred_name].display_label if pred_name in pred_defs else pred_name
                # Group by (target, stance, derivation_kind, logos_receipt_id)
                grouped_items: dict[tuple[str, str, str, str | None], set[str]] = defaultdict(set)
                for row in rows:
                    tgt_str = _format_target(row, full_graph.entities)
                    grouped_items[(tgt_str, row.stance, row.derivation_kind, row.logos_receipt_id)].add(
                        row.origin_cluster_id
                    )
                for (tgt_str, stance, deriv, receipt), group_origins in sorted(grouped_items.items()):
                    origin_word = "origin" if len(group_origins) == 1 else "origins"
                    extra = f" · [Inferred via Logos receipt `{receipt}`]" if deriv == "LOGOS_INFERRED" else ""
                    body_lines.append(
                        f"* **{label}:** {tgt_str} (`{stance}` · {len(group_origins)} independent {origin_word} · `{deriv}`{extra})"
                    )
        else:
            body_lines.append("* No outgoing assertions recorded in this snapshot.")

        # Logos-inferred transitive effective_control relations for this entity
        inferred_ctrl = [c for c in effective_control if c["inferred"] and c["controller_id"] == ent.entity_id]
        if inferred_ctrl:
            body_lines.extend(["", "### Inferred Structural Relations (`Logos`)"])
            for item in inferred_ctrl:
                tgt_ent = full_graph.entities.get(item["controlled_id"])
                tgt_label = f"[[{tgt_ent.wiki_slug}]]" if tgt_ent else item["controlled_id"]
                receipt_sig = _sha256_text(json.dumps(item, sort_keys=True))[:12]
                body_lines.append(
                    f"* **Effective Control (Transitive):** {tgt_label} "
                    f"([Inferred via Logos receipt `lg_{receipt_sig}`] · premises: {', '.join(item['supporting_assertion_ids'])})"
                )

        # Incoming relationships
        if incoming:
            body_lines.extend(["", "### Incoming References"])
            in_by_pred: dict[str, list[KgAssertionRow]] = defaultdict(list)
            for a in incoming:
                in_by_pred[a.predicate].append(a)
            for pred_name in sorted(in_by_pred.keys()):
                inv_label = pred_defs[pred_name].inverse_label if pred_name in pred_defs else pred_name
                src_links = sorted(
                    {
                        f"[[{full_graph.entities[a.subject_id].wiki_slug}]]"
                        if a.subject_id in full_graph.entities
                        else a.subject_id
                        for a in in_by_pred[pred_name]
                    }
                )
                body_lines.append(f"* **{inv_label}:** {', '.join(src_links)}")

        # Quantitative metrics table if any numeric assertions exist
        numeric_rows = [a for a in outgoing if a.literal_num is not None]
        if numeric_rows:
            body_lines.extend(
                [
                    "",
                    "### Quantitative Assertions",
                    "| Predicate | Value | Unit | CI Envelope | Valid Window | Origin |",
                    "| --- | ---: | --- | --- | --- | --- |",
                ]
            )
            for nr in sorted(numeric_rows, key=lambda x: (x.predicate, x.valid_from or "", x.assertion_id)):
                ci_str = (
                    f"[{nr.ci_lower:g}, {nr.ci_upper:g}]"
                    if (nr.ci_lower is not None and nr.ci_upper is not None)
                    else "n/a"
                )
                win = f"{(nr.valid_from or 'unbounded')[:10]}..{(nr.valid_to or 'ongoing')[:10]}"
                body_lines.append(
                    f"| `{nr.predicate}` | {nr.literal_num:g} | `{nr.unit_ucum or ''}` | {ci_str} | {win} | `{nr.origin_cluster_id}` |"
                )

        # Inline noesis-evidence verification blocks
        evidence_blocks: list[tuple[KgAssertionRow, KgSpanRow]] = []
        for a in sorted(outgoing, key=lambda x: x.assertion_id):
            for sp in sorted(filtered_graph.spans_by_assertion.get(a.assertion_id, ()), key=lambda s: s.span_id):
                evidence_blocks.append((a, sp))
        if evidence_blocks:
            body_lines.extend(["", "### Evidence Grounding"])
            for asrt_row, span_row in evidence_blocks:
                claim_desc = (
                    f"{ent.canonical_name} {asrt_row.predicate} {_format_target(asrt_row, full_graph.entities)}"
                )
                body_lines.extend(
                    [
                        "```noesis-evidence",
                        f"claim: {claim_desc}",
                        f"kb_id: {kb_id}",
                        f"assertion_id: {asrt_row.assertion_id}",
                        f"span_id: {span_row.span_id}",
                        f"artifact_sha256: {span_row.artifact_sha256}",
                        f"quote_sha256: {span_row.quote_sha256}",
                        "```",
                    ]
                )

        # Entity-level contested claims & open gaps
        ent_contradictions = [c for c in contradictions_ledger if c["subject_id"] == ent.entity_id]
        ent_abstentions = [g for g in abstentions_ledger if g["subject_id"] == ent.entity_id]
        body_lines.extend(["", "## Contested Claims & Open Gaps"])
        if ent_contradictions or ent_abstentions:
            for item in ent_contradictions:
                body_lines.append(
                    f"* **{item['predicate']} ({item['target']}):** `CONTRADICTED` (`{item['kind']}` · "
                    f"assertions: {', '.join(item['assertion_ids'])})"
                )
            for item in ent_abstentions:
                body_lines.append(
                    f"* **{item['predicate']} ({item['target']}):** `ABSTAIN` (`reason: {item['reason']}` · "
                    f"origins: {item['origin_count']})"
                )
        else:
            body_lines.append("* No contested claims or open abstentions for this entity.")

        cluster_link = cluster_titles.get(communities.get(ent.entity_id, "cluster_001"))
        body_lines.extend(
            [
                "",
                f"See also: [[{index_title}]]" + (f" · [[{cluster_link}]]" if cluster_link else ""),
            ]
        )

        markdown = (
            fm
            + f"# {ent.canonical_name}\n\n"
            + "## Operator Notes & Theses\n"
            + "<!-- Human-owned section: never overwritten by wiki re-compilation -->\n\n"
            + _fenced_managed("facts", "\n".join(body_lines))
            + "\n"
        )
        pages.append(
            _page_from_markdown(
                rel_path=f"entities/{_safe_filename(ent.wiki_slug)}",
                title=ent.wiki_slug,
                archetype="entity_dossier",
                content=markdown,
                visibility=visibility,
                public_garden_blocked=public_garden_blocked,
            )
        )

    # 2. Topic & Cluster Synthesis Pages
    for cid in sorted(clusters.keys()):
        members = sorted(clusters[cid], key=lambda e: (-ppr_scores.get(f"ent:{e.entity_id}", 0.0), e.entity_id))
        member_ids = {m.entity_id for m in members}
        cluster_assertions = [
            a
            for a in selected_assertions
            if a.subject_id in member_ids and (a.object_entity_id is None or a.object_entity_id in member_ids)
        ]
        divisions = sorted({m.decimal_division for m in members})
        primary_div = divisions[0] if divisions else "000"
        c_title = cluster_titles[cid]

        # Compute minimal epistemic cutset across internal assertions' origin clusters
        clauses = [[a.origin_cluster_id] for a in cluster_assertions if a.stance == "SUPPORTS"]
        cutset = solve_minimal_cutset_locally(clauses) if clauses else []
        cutset_spec = build_cutset_payload(
            kb_id,
            members[0].entity_id if members else cid,
            members[-1].entity_id if members else cid,
            [{"origins": [a.origin_cluster_id]} for a in cluster_assertions if a.stance == "SUPPORTS"],
        )
        origins = sorted({a.origin_cluster_id for a in cluster_assertions})

        fm = _render_frontmatter(
            [
                ("modulo_schema", WIKI_PAGE_SCHEMA),
                ("page_archetype", "cluster_synthesis"),
                ("kb_id", kb_id),
                ("kb_snapshot_sha256", kb_snapshot_sha256),
                ("cluster_id", cid),
                ("decimal_division", primary_div),
                ("visibility", visibility),
                ("public_garden_blocked", public_garden_blocked),
                ("entity_count", len(members)),
                ("assertion_count", len(cluster_assertions)),
            ]
        )

        clines: list[str] = [
            f"## Cluster Summary (`{cid}` · Decimal Divisions: {', '.join('d' + d for d in divisions)})",
            "",
            f"* **Member Entities:** {len(members)}",
            f"* **Internal Assertions:** {len(cluster_assertions)}",
            f"* **Primary Origin Clusters:** {', '.join(f'`{o}`' for o in origins) if origins else 'none'}",
            f"* **Key Structural Bottleneck Cutset (`{cutset_spec['schema']}`):** "
            + (", ".join(f"`{o}`" for o in cutset) if cutset else "none"),
            "",
            "### High-PageRank Bridge & Member Entities",
        ]
        for m in members:
            score = ppr_scores.get(f"ent:{m.entity_id}", 0.0)
            clines.append(f"* [[{m.wiki_slug}]] (`{m.entity_kind}` · `d{m.decimal_division}` · PPR `{score:.6f}`)")
        clines.extend(["", f"Back to [[{index_title}]]"])

        markdown = (
            fm
            + f"# {c_title}\n\n"
            + "## Operator Notes & Theses\n"
            + "<!-- Human-owned section: never overwritten by wiki re-compilation -->\n\n"
            + _fenced_managed("cluster", "\n".join(clines))
            + "\n"
        )
        pages.append(
            _page_from_markdown(
                rel_path=f"clusters/{_safe_filename(c_title)}",
                title=c_title,
                archetype="cluster_synthesis",
                content=markdown,
                visibility=visibility,
                public_garden_blocked=public_garden_blocked,
            )
        )

    # 3. Epistemic Contradictions & Open Gaps Ledger
    ledger_fm = _render_frontmatter(
        [
            ("modulo_schema", WIKI_PAGE_SCHEMA),
            ("page_archetype", "contradictions_ledger"),
            ("kb_id", kb_id),
            ("kb_snapshot_sha256", kb_snapshot_sha256),
            ("visibility", visibility),
            ("public_garden_blocked", public_garden_blocked),
            ("contradiction_count", len(contradictions_ledger)),
            ("abstention_count", len(abstentions_ledger)),
        ]
    )
    llines: list[str] = [
        f"## Epistemic Audit Ledger (As of {display_date} UTC)",
        "",
        f"### Contradictions (`CONTRADICTED`: {len(contradictions_ledger)})",
    ]
    if contradictions_ledger:
        for c in contradictions_ledger:
            subj = full_graph.entities.get(c["subject_id"])
            subj_link = f"[[{subj.wiki_slug}]]" if subj else c["subject_id"]
            llines.append(
                f"* {subj_link} · `{c['predicate']}` → `{c['target']}` "
                f"(`{c['kind']}` · supporting: {c['supporting_origins']} · refuting: {c['refuting_origins']})"
            )
    else:
        llines.append("* No active contradictions detected.")

    llines.extend(["", f"### Open Gaps & Abstentions (`ABSTAIN`: {len(abstentions_ledger)})"])
    if abstentions_ledger:
        for gap in abstentions_ledger:
            subj = full_graph.entities.get(gap["subject_id"])
            subj_link = f"[[{subj.wiki_slug}]]" if subj else gap["subject_id"]
            llines.append(
                f"* {subj_link} · `{gap['predicate']}` → `{gap['target']}` "
                f"(`reason: {gap['reason']}` · origins: {gap['origin_count']} · assertions: {', '.join(gap['assertion_ids'])})"
            )
    else:
        llines.append("* No open abstentions.")

    llines.extend(["", f"Back to [[{index_title}]]"])
    ledger_md = (
        ledger_fm
        + f"# {contradictions_title}\n\n"
        + "## Operator Notes & Theses\n"
        + "<!-- Human-owned section: never overwritten by wiki re-compilation -->\n\n"
        + _fenced_managed("contradictions", "\n".join(llines))
        + "\n"
    )
    pages.append(
        _page_from_markdown(
            rel_path=_safe_filename(contradictions_title),
            title=contradictions_title,
            archetype="contradictions_ledger",
            content=ledger_md,
            visibility=visibility,
            public_garden_blocked=public_garden_blocked,
        )
    )

    # 4. Wiki Home & Map of Content (MOC)
    active_divisions = sorted({e.decimal_division for e in selected_entities})
    index_fm = _render_frontmatter(
        [
            ("modulo_schema", WIKI_PAGE_SCHEMA),
            ("page_archetype", "index"),
            ("kb_id", kb_id),
            ("kb_snapshot_sha256", kb_snapshot_sha256),
            ("custody_class", record.manifest.custody_class),
            ("visibility", visibility),
            ("public_garden_blocked", public_garden_blocked),
            ("as_of", point.valid_at),
            ("entity_count", len(selected_entities)),
            ("assertion_count", len(selected_assertions)),
            ("contradiction_count", len(contradictions_ledger)),
            ("abstention_count", len(abstentions_ledger)),
        ]
    )
    ilines: list[str] = [
        f"## Knowledge Base Overview (As of {display_date} UTC)",
        "",
        f"* **KB ID:** `{kb_id}` (`{record.manifest.custody_class}`)",
        f"* **Manifest SHA-256:** `{record.manifest.sha256()}`",
        f"* **Snapshot SHA-256:** `{kb_snapshot_sha256}`",
        f"* **Active Decimal Divisions:** {', '.join('d' + d for d in active_divisions) if active_divisions else 'none'}",
        f"* **Counts:** {len(selected_entities)} entities · {len(selected_assertions)} assertions · "
        f"{len(contradictions_ledger)} contradictions · {len(abstentions_ledger)} abstentions",
        f"* **Audit Ledger:** [[{contradictions_title}]]",
        "",
        "## Global Topology (`CHORAVP1`)",
        "```chora-viewport",
        "format: CHORAVP1",
        f"file: {viewport_filename}",
        f"sha256: {viewport_sha256}",
        f"nodes: {len(selected_entities)}",
        f"edges: {sum(1 for a in selected_assertions if a.object_entity_id is not None)}",
        "```",
        "",
        "## Louvain Cluster Directory",
    ]
    if cluster_titles:
        for cid in sorted(cluster_titles.keys()):
            ilines.append(f"* [[{cluster_titles[cid]}]] ({len(clusters[cid])} entities)")
    else:
        ilines.append("* No clusters.")

    ilines.extend(["", "## Alphabetical Entity Directory"])
    if selected_entities:
        for ent in sorted(selected_entities, key=lambda e: (e.wiki_slug.lower(), e.entity_id)):
            ilines.append(f"* [[{ent.wiki_slug}]] (`{ent.entity_kind}` · `d{ent.decimal_division}`)")
    else:
        ilines.append("* No entities.")

    index_md = (
        index_fm
        + f"# {index_title}\n\n"
        + "## Operator Notes & Theses\n"
        + "<!-- Human-owned section: never overwritten by wiki re-compilation -->\n\n"
        + _fenced_managed("index", "\n".join(ilines))
        + "\n"
    )
    pages.insert(
        0,
        _page_from_markdown(
            rel_path=_safe_filename(index_title),
            title=index_title,
            archetype="index",
            content=index_md,
            visibility=visibility,
            public_garden_blocked=public_garden_blocked,
        ),
    )

    pages.sort(key=lambda p: p.rel_path)

    bundle_manifest: dict[str, Any] = {
        "schema": WIKI_MANIFEST_SCHEMA,
        "kb_id": kb_id,
        "title": record.manifest.title,
        "custody_class": record.manifest.custody_class,
        "visibility": visibility,
        "public_garden_blocked": public_garden_blocked,
        "manifest_sha256": record.manifest.sha256(),
        "kb_snapshot_sha256": kb_snapshot_sha256,
        "as_of": point.as_dict(),
        "viewport": {
            "filename": viewport_filename,
            "format": "CHORAVP1",
            "sha256": viewport_sha256,
            "bytes": len(viewport_bytes),
        },
        "pages": [p.as_dict() for p in pages],
    }

    return CompiledWiki(
        kb_id=kb_id,
        title=record.manifest.title,
        custody_class=record.manifest.custody_class,
        visibility=visibility,
        public_garden_blocked=public_garden_blocked,
        kb_snapshot_sha256=kb_snapshot_sha256,
        as_of=point,
        viewport_filename=viewport_filename,
        viewport_bytes=viewport_bytes,
        viewport_sha256=viewport_sha256,
        pages=tuple(pages),
        manifest=bundle_manifest,
    )


def _merge_frontmatter(existing_md: str, compiled_md: str) -> str:
    """Update only machine-owned frontmatter keys while preserving custom human frontmatter keys."""
    m_old = _FRONTMATTER_RE.match(existing_md)
    m_new = _FRONTMATTER_RE.match(compiled_md)
    if m_old is None or m_new is None:
        return existing_md
    new_lines = m_new.group("fm").splitlines()
    new_kv: dict[str, str] = {}
    new_order: list[str] = []
    for line in new_lines:
        if ":" in line:
            k, v = line.split(":", 1)
            key = k.strip()
            new_kv[key] = v.strip()
            new_order.append(key)

    old_lines = m_old.group("fm").splitlines()
    extra_lines: list[str] = []
    for line in old_lines:
        if ":" in line:
            k = line.split(":", 1)[0].strip()
            if k not in new_kv:
                extra_lines.append(line)
        elif line.strip():
            extra_lines.append(line)

    merged_fm_lines = [f"{k}: {new_kv[k]}" for k in new_order] + extra_lines
    return "---\n" + "\n".join(merged_fm_lines) + "\n---\n" + existing_md[m_old.end() :]


def sync_wiki_against_existing(
    compiled: CompiledWiki,
    existing: Mapping[str, str] | Path,
) -> dict[str, Any]:
    """Non-destructive incremental sync/diff preserving 100% of human prose and flagging managed-block edits.

    Actions per page:
      - ``"create"``: page does not exist yet.
      - ``"unchanged"``: all managed block SHA-256 digests match (0 writes needed).
      - ``"update"``: existing managed block(s) intact and upstream changed -> splices ONLY managed
        block(s) & machine frontmatter, keeping human ``## Operator Notes & Theses`` & custom ``[[Links]]`` 100% intact.
      - ``"conflict"``: human modified text *inside* a ``noesis:managed`` fence (actual SHA-256 != stamped SHA-256)
        -> returns unified diff instead of silently overwriting!
    """
    existing_map: dict[str, str] = {}
    if isinstance(existing, Path):
        if existing.is_dir():
            for md_file in sorted(existing.rglob("*.md")):
                rel = md_file.relative_to(existing).as_posix()
                existing_map[rel] = md_file.read_text(encoding="utf-8")
    else:
        existing_map = {str(k): str(v) for k, v in existing.items()}

    items: list[dict[str, Any]] = []
    counts = {"create": 0, "update": 0, "unchanged": 0, "conflict": 0}

    for page in compiled.pages:
        old_md = existing_map.get(page.rel_path)
        if old_md is None:
            counts["create"] += 1
            items.append(
                {
                    "rel_path": page.rel_path,
                    "title": page.title,
                    "action": "create",
                    "content": page.content,
                    "diff": [],
                }
            )
            continue

        old_blocks = _extract_managed_blocks(old_md)
        new_blocks = _extract_managed_blocks(page.content)
        new_by_section = {sec: (sha, body) for sec, sha, body, _, _ in new_blocks}

        # Check every existing managed block for tampering/human edits inside the fence
        conflicts: list[dict[str, Any]] = []
        for sec, stamped_sha, old_body, _, _ in old_blocks:
            actual_sha = _managed_digest(old_body)
            if actual_sha != stamped_sha:
                proposed_sha, proposed_body = new_by_section.get(sec, ("", ""))
                diff_lines = list(
                    difflib.unified_diff(
                        old_body.splitlines(),
                        proposed_body.splitlines(),
                        fromfile=f"{page.rel_path} (existing:{sec})",
                        tofile=f"{page.rel_path} (compiled:{sec})",
                        lineterm="",
                    )
                )
                conflicts.append(
                    {
                        "section": sec,
                        "stamped_sha256": stamped_sha,
                        "actual_sha256": actual_sha,
                        "proposed_sha256": proposed_sha,
                        "diff": diff_lines,
                    }
                )

        if conflicts:
            counts["conflict"] += 1
            items.append(
                {
                    "rel_path": page.rel_path,
                    "title": page.title,
                    "action": "conflict",
                    "conflicts": conflicts,
                    "content": old_md,
                    "proposed_content": page.content,
                }
            )
            continue

        # Check if all managed sections match upstream SHA-256
        old_by_section = {sec: sha for sec, sha, _, _, _ in old_blocks}
        if old_by_section == {sec: sha for sec, sha, _, _, _ in new_blocks} and bool(old_blocks):
            counts["unchanged"] += 1
            items.append(
                {
                    "rel_path": page.rel_path,
                    "title": page.title,
                    "action": "unchanged",
                    "content": old_md,
                    "diff": [],
                }
            )
            continue

        # Splice ONLY managed blocks & machine frontmatter, preserving 100% of human-authored sections
        merged = _merge_frontmatter(old_md, page.content)
        merged_blocks = _extract_managed_blocks(merged)
        rebuilt_parts: list[str] = []
        cursor = 0
        seen_sections: set[str] = set()
        for sec, _sha, _body, start, end in merged_blocks:
            rebuilt_parts.append(merged[cursor:start])
            if sec in new_by_section:
                _, new_body = new_by_section[sec]
                rebuilt_parts.append(_fenced_managed(sec, new_body))
                seen_sections.add(sec)
            else:
                rebuilt_parts.append(merged[start:end])
            cursor = end
        rebuilt_parts.append(merged[cursor:])
        merged_text = "".join(rebuilt_parts)
        for sec, _sha, new_body, _, _ in new_blocks:
            if sec not in seen_sections:
                merged_text = merged_text.rstrip("\n") + "\n\n" + _fenced_managed(sec, new_body) + "\n"

        diff_lines = list(
            difflib.unified_diff(
                old_md.splitlines(),
                merged_text.splitlines(),
                fromfile=f"{page.rel_path} (before)",
                tofile=f"{page.rel_path} (after)",
                lineterm="",
            )
        )
        counts["update"] += 1
        items.append(
            {
                "rel_path": page.rel_path,
                "title": page.title,
                "action": "update",
                "content": merged_text,
                "diff": diff_lines,
            }
        )

    return {
        "kb_id": compiled.kb_id,
        "kb_snapshot_sha256": compiled.kb_snapshot_sha256,
        "counts": counts,
        "writes_required": counts["create"] + counts["update"],
        "has_conflicts": counts["conflict"] > 0,
        "items": items,
    }


def apply_wiki_sync(output_dir: Path, compiled: CompiledWiki, sync_plan: Mapping[str, Any]) -> dict[str, Any]:
    """Apply a ``sync_wiki_against_existing`` plan to disk: 0 writes for unchanged, never overwrites conflicts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    skipped_unchanged: list[str] = []
    skipped_conflicts: list[str] = []

    for item in sync_plan.get("items", ()):
        rel = str(item["rel_path"])
        action = str(item["action"])
        if action in ("create", "update"):
            target = output_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(item["content"]), encoding="utf-8")
            written.append(rel)
        elif action == "unchanged":
            skipped_unchanged.append(rel)
        elif action == "conflict":
            skipped_conflicts.append(rel)

    if written or not (output_dir / "manifest.json").exists():
        (output_dir / "manifest.json").write_text(
            json.dumps(compiled.manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        (output_dir / compiled.viewport_filename).write_bytes(compiled.viewport_bytes)

    return {
        "output_dir": str(output_dir),
        "written": written,
        "written_count": len(written),
        "unchanged": skipped_unchanged,
        "conflicts": skipped_conflicts,
    }


def build_pack_manifest_v2(compiled: CompiledWiki) -> dict[str, Any]:
    """Build Modulo ``pack-manifest-v2.schema.json`` descriptor with ``upgrade: preserve-user-content``."""
    return {
        "schema": PACK_V2_SCHEMA,
        "pack_id": f"noesis-wiki-{compiled.kb_id}",
        "version": "1.0.0",
        "title": f"{compiled.title} — Compiled Wiki",
        "kb_id": compiled.kb_id,
        "custody_class": compiled.custody_class,
        "kb_snapshot_sha256": compiled.kb_snapshot_sha256,
        "policies": {
            "upgrade": "preserve-user-content",
            "visibility": compiled.visibility,
            "public_garden_blocked": compiled.public_garden_blocked,
        },
        "viewport": {
            "file": compiled.viewport_filename,
            "format": "CHORAVP1",
            "sha256": compiled.viewport_sha256,
        },
        "notes": [
            {
                "path": p.rel_path,
                "title": p.title,
                "archetype": p.archetype,
                "sha256": p.content_sha256,
                "visibility": p.visibility,
                "public_garden_blocked": p.public_garden_blocked,
            }
            for p in compiled.pages
        ],
    }


def export_wiki_bundle(
    compiled: CompiledWiki,
    output_path: Path,
    *,
    export_format: str = "dir",
    public_garden: bool = False,
) -> dict[str, Any]:
    """Write compiled wiki deterministically as ``dir``, ``zip``, or ``pack-v2``."""
    if public_garden and compiled.public_garden_blocked:
        raise NoesisError(
            "custody_lattice_violation",
            f"Public garden export of {compiled.kb_id!r} ({compiled.custody_class}) is forbidden by the custody lattice",
        )
    if export_format not in ("dir", "zip", "pack-v2"):
        raise NoesisError("invalid_format", "export_format must be 'dir', 'zip', or 'pack-v2'")

    manifest_bytes = (json.dumps(compiled.manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    entries: list[tuple[str, bytes]] = [
        ("manifest.json", manifest_bytes),
        (compiled.viewport_filename, compiled.viewport_bytes),
    ]
    if export_format == "pack-v2":
        pack_v2_bytes = (
            json.dumps(build_pack_manifest_v2(compiled), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        entries.append(("pack-manifest-v2.json", pack_v2_bytes))

    for page in compiled.pages:
        entries.append((page.rel_path, page.content.encode("utf-8")))
    entries.sort(key=lambda pair: pair[0])

    if export_format == "dir":
        output_path.mkdir(parents=True, exist_ok=True)
        for rel, data in entries:
            target = output_path / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        return {
            "format": "dir",
            "output": str(output_path),
            "file_count": len(entries),
            "kb_snapshot_sha256": compiled.kb_snapshot_sha256,
        }

    # zip or pack-v2 zip archive (byte-identical deterministic zip headers)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for rel, data in entries:
            info = zipfile.ZipInfo(filename=rel, date_time=FIXED_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, data)

    return {
        "format": export_format,
        "output": str(output_path),
        "archive_sha256": _sha256_bytes(output_path.read_bytes()),
        "file_count": len(entries),
        "kb_snapshot_sha256": compiled.kb_snapshot_sha256,
    }

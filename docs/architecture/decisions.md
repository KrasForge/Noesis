---
type: reference
title: "Decisions"
description: "The binding architecture decisions ADR-001 to ADR-009, with what each one still requires."
tags: ["adr", "decisions", "taxonomy", "coverage", "genui"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-cbce04429f208d88c6884af6
    resource: repo://packs/taxonomy.json
  - id: openwiki-source-b58423d97f5758cddbfda59f
    resource: repo://src/composition/__init__.py
  - id: openwiki-source-4119bc8b776e0388edaba69f
    resource: repo://tests/unit/composition/test_pack_taxonomy.py
  - id: openwiki-source-527fbd80e3bb1d4a7d7308db
    resource: repo://tests/unit/composition/test_source_depth.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Decisions

These decisions are binding until a later one replaces them. Add a new one here with the next number. Do not rewrite an
accepted one; say which it replaces. The full original texts are in
[commit 10108ddc](https://github.com/KrasForge/Noesis/tree/10108ddc/docs/architecture/decisions).

| Number | Subject | Status |
| --- | --- | --- |
| [ADR-001](#adr-001-tools-that-feed-a-panel) | Tools that feed a panel | accepted |
| [ADR-002](#adr-002-panel-data-over-mcp) | Panel data over MCP | accepted with conditions |
| [ADR-003](#adr-003-composition-state) | Composition state | accepted |
| [ADR-004](#adr-004-taxonomy-of-the-packs) | Taxonomy of the packs | superseded by ADR-008 |
| [ADR-005](#adr-005-coverage) | Coverage | superseded by ADR-008 |
| [ADR-006](#adr-006-source-depth) | Source depth | accepted (preserved by ADR-008) |
| [ADR-007](#adr-007-the-culture-bundle) | The culture bundle | superseded by ADR-008 |
| [ADR-008](#adr-008-universal-decimal-pack-taxonomy) | Universal decimal pack taxonomy | accepted |
| [ADR-009](#adr-009-bitemporal-knowledge-graph-multi-corpus-kbs--modulo-wiki-compiler) | Bitemporal knowledge graph, multi-corpus KBs & Modulo wiki compiler | accepted |

## ADR-001: Tools that feed a panel

A tool that fills a panel says so in the `panel` block of its MCP `_meta` field, not in FastMCP tags, because `_meta` belongs to
the protocol. The tool must declare an output schema. A wrong block is skipped with a warning and never breaks the
catalogue. One tool has at most one panel. The panel interface itself was retired later; the annotations remain on the tools.

## ADR-002: Panel data over MCP

Panel data may come through an MCP proxy for one family, `articles`, behind `NOESIS_GENUI_DATA_PROXY`, off by default. REST stays.
Measured with 200 rows, a cold call through MCP took about 3.8 times as long as REST, a cached one far less. A wider use needs
a cold call within about 1.5 times REST at the 95th percentile. Otherwise the proxy is to be removed.

## ADR-003: Composition state

Which packs are selected and active is stored in tables of the existing DuckDB warehouse. There is no second database.
Published states never change, and one pointer names the active state. It moves in one transaction. At start, Noesis rebuilds its
registrations from that state. It reads receipts to settle steps that were interrupted. It **never** makes requests, runs
sources, accepts licences or publishes a state by itself.

## ADR-004: Taxonomy of the packs

Every bundle has exactly one of nine domains. Every provider has one or more of six record shapes and any number of themes. The
file is `packs/taxonomy.json`; the bundles are not moved or renamed. The rules for something new:

- A new source names its domain and record shape. If a bundle for them exists, it becomes a provider there.
- A new record shape or a new domain needs a decision first.

The clause that empty fields are no task was replaced by ADR-005.

## ADR-005: Coverage

The domains have 89 subdomains. A domain is covered when a provider names each of them. Offline coverage (tested with
fixtures) and live coverage (accepted against the real source) are reported separately. The list of subdomains is closed; a change
needs a decision. The table of gaps in the [coverage program](../../evidence/roadmaps/domain-coverage-program.md) must equal what
the test computes.

## ADR-006: Source depth

Depth is the number of different publishers behind a subdomain. It is computed from `packs/depth.json`, never entered by hand.
Services of one organisation count once, and a republisher counts as its origin. The minimum is two. Depth never raises the number
of independent origins of an answer, because two publishers can share one origin. The table of thin subdomains is in the
[depth program](../../evidence/roadmaps/source-depth-program.md).

## ADR-007: The culture bundle

Film, stage, games, archives and religion get a new bundle, `culture`. It arrives together with its first provider, because the
test refuses an empty bundle. No existing provider moves. The tracks share one reader for Wikidata, which keeps statement id,
rank, qualifiers and references, and a record is always presented as what Wikidata states. Ownership of broadcasters stays out.

## ADR-008: Universal decimal pack taxonomy

Replaces ADR-004, ADR-005, and ADR-007 while preserving ADR-006. Every subject pack maps to a closed 100-division decimal
backbone (`000`–`990`) defined under CC0-1.0 in `packs/decimal_schedule.json` with zero proprietary or trademarked schedule
prose. Record shapes expand from six to eight (`entity_registry`, `relation_graph`, `event_ledger`, `time_series`,
`document_corpus`, `normative_rule`, `spatial_layer`, `artifact_catalogue`). `pack_api = "v2"` adds decimal classification,
privacy gates, jurisdictions, crosswalks, and `[[providers]]` (with `origin_org` for ADR-006 depth computation in
`packs/depth.json`) while remaining compatible with `pack_api = "v1"` and existing `areas/<area>/` layouts. `NOESIS_AREAS`
supports class/division prefix globs (`d33*`, `d005*`) and ranges (`d500..599`) with fail-closed validation. Full text:
[ADR-008-decimal-pack-taxonomy.md](decisions/ADR-008-decimal-pack-taxonomy.md).

## ADR-009: Bitemporal knowledge graph, multi-corpus KBs & Modulo wiki compiler

Extends ADR-003 and ADR-008 without adding a standalone or archived graph server (`Neo4j`, `Memgraph`, `FalkorDB`, `KuzuDB`
are explicitly rejected). `src/noesis/kg/` manages physically isolated Knowledge Bases (`kb_id`) described by `kb.toml`
(`noesis.kb-manifest-v1`) across four custody classes (`public_reference`, `topical_corpus`, `engagement_airgap`,
`owner_private`), each with its own normalized DuckDB schema (`kb_metadata`, `kg_entities`, `kg_entity_aliases`,
`kg_assertions`, `kg_evidence_spans`, `kg_passage_mentions`), append-only assertion write guard, and custody-lattice
`ATTACH ... (READ_ONLY)` federation. Stateless coprocessor bridges project bitemporal subgraphs to `Chora` (deterministic
Personalized PageRank, communities, `CHORAVP1` viewport) and `Logos` (stratified Datalog closure and minimal epistemic
cutsets), exposed via per-KB scoped MCP tools (`kb_manage_corpora`, `kg_resolve_entity`, `kg_query_subgraph`,
`kg_audit_path`, `kg_compile_wiki`) alongside a deterministic KB-to-Modulo Markdown Wiki compiler with fenced managed
regions and custody-propagated `private_vault` visibility. Full text:
[ADR-009-bitemporal-knowledge-graph.md](decisions/ADR-009-bitemporal-knowledge-graph.md).

---
type: decision
id: ADR-008
title: "Universal Decimal Pack Taxonomy & Source Registry"
status: accepted
supersedes: ["ADR-004", "ADR-005", "ADR-007"]
preserves: ["ADR-006"]
date: 2026-12-25
---

# ADR-008: Universal Decimal Pack Taxonomy & Source Registry

## Status

**Accepted.** Supersedes **ADR-004** (9 domains / 30 bundles / 6 shapes), **ADR-005** (89 subdomains), and **ADR-007** (`culture` catch-all bundle). Preserves **ADR-006** (minimum independent origin depth >= 2, grouping providers by `origin_org`).

## Context

Previously, Noesis split subject knowledge across three overlapping concepts (`Area`, `Bundle`, `Source pack`), left `companies` and `ownership` inside the core repository while maintaining 58 active areas and 1 frozen cold area in the packs layout, froze 89 custom subdomains (ADR-005), and grouped film, stage, games, archives, and religion into a single `culture` bundle (ADR-007).

As subject coverage expands across Noesis and Metron, an ad-hoc domain taxonomy causes:

1. Ambiguous placement for new open-data sources and cross-engine packs.
2. Duplicate geography-prefixed area folders instead of orthogonal facets.
3. Unbounded toolsets when agents load all areas instead of class- or division-scoped slices.
4. Gap reporting drift whenever arbitrary subdomains are added or split.

## License Hygiene Policy

Contemporary proprietary library classification schedules and captions are trademarked by OCLC. To comply with Noesis's mandatory source-license and redistribution gate, all machine-readable schedule and taxonomy files committed in Noesis (`packs/decimal_schedule.json`, `packs/taxonomy.json`, `packs/depth.json`, `packs/toolsets.json`) use the **three-digit decimal notation (`000`–`990`)** paired strictly with **clean-room CC0-1.0 captions** derived from the pre-1923 public-domain Melvil Decimal structure, Wikidata `P1036` numeric crosswalks, and ISO/DCAT standard terms.

Zero OCLC trademarked strings or copyrighted schedule prose may appear in any machine-readable schedule or taxonomy file; automated tests and `make source-pack-check` enforce this invariant on every commit.

## Decision

### 1. Closed 100-Division Decimal Backbone (`000`–`990`)

Every subject maps deterministically to one of **10 Main Classes (`000`–`900`)** subdivided into **100 canonical three-digit divisions (`000`, `010`, ..., `990`)**, defined in clean-room CC0 [`packs/decimal_schedule.json`](../../../packs/decimal_schedule.json):

| Main Class | Scope |
| --- | --- |
| `000` | Computer science, information & general works |
| `100` | Philosophy, logic & psychology |
| `200` | Religion & comparative theology |
| `300` | Social sciences, economics, law & public administration |
| `400` | Language, linguistics & lexicography |
| `500` | Natural sciences & mathematics |
| `600` | Technology, medicine, engineering & applied sciences |
| `700` | Arts, urban planning, architecture, music & recreation |
| `800` | Literature & rhetoric |
| `900` | History, geography & auxiliary disciplines |

Dense divisions may additionally split along three-digit section slots (such as `004` computing networks, `005` software & security, `006` AI models, `355` military & security, and `621` electrical & power engineering) while canonical coverage is always tallied across all **100 divisions (`covered + stubs == 100`)**.

### 2. Eight Canonical Epistemic Record Shapes

Replaces the 6 record shapes of ADR-004 with **8 canonical shapes**:

- `entity_registry`
- `relation_graph`
- `event_ledger`
- `time_series`
- `document_corpus`
- `normative_rule`
- `spatial_layer`
- `artifact_catalogue`

### 3. Orthogonal Facets & `pack_api = "v2"`

Jurisdiction (`jurisdictions`), epistemic record shape (`record_shapes`), privacy gate (`gate`: `public`, `person_research`, `osint_gated`), external crosswalks (`[crosswalks]`), decimal classification (`decimal_class`, `decimal_division`, `decimal_sections`, `decimal_id`), and structured provider provenance (`[[providers]]` with `origin_org`) live inside `pack.toml` rather than proliferating geography-specific folders.

The engine (`src/noesis/packs/`) natively supports both `pack_api = "v1"` (backward-compatible, with optional decimal fields) and `pack_api = "v2"` (requiring decimal metadata, `gate`, `record_shapes`, and `[[providers]]`). Existing `areas/<area>/` and `cold/<area>/` directory layouts, `sources.toml`, `match.toml`, `monitors.toml`, `sql/`, and `pack-lock.toml` remain 100% compatible with both `noesis validate-packs .` and `metron validate-packs`.

### 4. Range- and Prefix-Scoped `NOESIS_AREAS`

`NOESIS_AREAS` continues to accept `all`, `none`, and legacy comma-separated area IDs (with optional `+` additive prefix), and adds decimal class/division prefix and range selectors:

- Class/division prefix globs: `d33*`, `+d33*`, `d005*`, `+d00*`
- Numeric ranges: `d500..599`, `+d500..599`, `d300..399`
- Exact decimal identifiers: `d330`, `d330_economics_markets`

Syntactically invalid decimal selectors or decimal selectors matching zero known divisions/packs fail closed at startup.

### 5. Coverage, Source Depth (ADR-006 Preserved), & Provenance

- **`packs/taxonomy.json` (`noesis.taxonomy-v2`):** Maps all 100 canonical divisions (`000`–`990`), recording every active pack, frozen cold pack, archived core straggler (`companies`, `ownership` under `d380_commerce_transport`), and public Metron asset (`d330_economics_markets`, `d710_urban_spatial_planning`), with `status = "catalog_stub"` for unbuilt divisions so `covered + stubs == 100`.
- **`packs/depth.json` (`noesis.depth-v2`):** Preserves ADR-006 by grouping providers strictly by `origin_org` (multiple datasets or APIs from one institution count once), computing `corroborated_divisions` (`depth >= 2`) and `thin_divisions` (`depth < 2`).
- **`PROVENANCE.tsv`:** Records the canonical migration mapping from every legacy area, archived core area, and public Metron asset to its `d<NNN>_<slug>` division.
- **`packs/toolsets.json`:** Defines class-scoped toolset presets (`everyday`, `research`, `security`, `economics`, `engineering`) aligned to `000`–`900`.

### 6. Superseding ADR-007 (`culture`)

The catch-all `culture` bundle is retired in favor of distinct decimal divisions: `d020_libraries_archives`, `d200`–`d290` (religion & scriptural corpora), `d700_visual_arts_general`, `d780_music_acoustics`, and `d790_performing_arts_sports` (film, stage, games, and competitive sports).

### 7. Private Data Boundary

Owner-private operational vaults (personal ledgers, private journals, personal health/fitness logs, and private home inventories) remain strictly outside `packs/` and `areas/` so private personal records cannot be synced or served through shared warehouses.

## Consequences

- `make source-pack-check` (via `scripts/check_taxonomy.py`) enforces license hygiene, `covered + stubs == 100`, exact consistency between `packs/depth.json` and `packs/taxonomy.json`, `PROVENANCE.tsv` completeness, and `noesis validate-packs .` in CI.
- Existing `areas/<area>/` paths, `pack-lock.toml` SHA-256 verification, and Metron pack validation continue operating without disruption.

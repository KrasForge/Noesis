---
type: decision
id: ADR-009
title: "Bitemporal Knowledge Graph, Multi-Corpus KBs & Modulo Wiki Compiler"
status: accepted
date: 2026-12-25
---

# ADR-009: Bitemporal Knowledge Graph, Multi-Corpus KBs & Modulo Wiki Compiler

## Status

**Accepted.** Extends **ADR-003** (DuckDB as single persistent authority) and **ADR-008** (universal decimal pack taxonomy `000`–`990`) to support multi-hop bitemporal knowledge graphs, physically isolated multi-corpus Knowledge Bases (`kb_id`), and deterministic Markdown Wiki compilation for `Modulo`.

## Context

`Noesis` v2.1 enforces five epistemic invariants across retained documents and federated `Metron` tables: exact UTF-8 character/byte spans with SHA-256 digests (`INV-01`), three-valued `ABSTAIN` on contradictions (`INV-02`), wire/reprint origin collapsing (`INV-03`), bitemporal `valid_at` / `recorded_at` cutoffs (`INV-04`), and statistical interval completeness (`INV-05`). Three higher-order requirements arise in Domain III investigative and engineering workflows:

1. **Multi-Hop Structural Reasoning:** Flat lexical retrieval misses bridge entities and indirect relationships spanning separate filings, advisories, and structured registries (for example linking a beneficial owner in `d380` corporate records to a `d350` procurement award, `d355` sanctions entry, or `d005` supply-chain advisory).
2. **Multi-Corpus Knowledge Base Isolation:** Separate missions require physically isolated Knowledge Bases (`kb_id`) with strict custody and egress boundaries—such as an air-gapped client security-audit corpus, a curated topical research corpus, or an owner-private archive—without cross-contaminating entities, captures, or public exports.
3. **Deterministic KB-to-Markdown Wiki Compilation:** Operators need a reproducible way to compile any Knowledge Base (or bounded subgraph) into cross-linked `[[Title]]` Markdown Wiki notes for `Modulo` with typed properties, `noesis-evidence` blocks, and non-destructive incremental sync that preserves human prose.

## Decision

### 1. Explicit Rejection of Standalone & Archived Graph Engines

`Noesis` **rejects** standalone graph database servers (`Neo4j`, `Memgraph`, `FalkorDB`) and archived embedded Cypher engines (`KuzuDB`):

- **Single-Writer Authority (`ADR-003`):** Adding an external graph server introduces dual-write synchronization lag against DuckDB and `Metron`'s WAP-verified Parquet snapshots, allowing graph traversals to disagree with signed receipts.
- **Resource & Licensing Envelope:** JVM/in-RAM graph servers violate `Oikos`'s 16 GB swap-disabled `compact` host envelope and introduce `SSPLv1`/`BSL`/`GPLv3` commercial-appliance friction, whereas DuckDB + `Metron` remain compact and permissively licensed.
- **Supply-Chain Risk:** Upstream `KuzuDB` was archived prior to `1.0`, leaving unpatched storage/concurrency paths and fragmented forks while requiring duplicate on-disk copies of Parquet data.
- **Reified Provenance & Stateless Coprocessors:** Bare `(s)-[:P]->(o)` edges strip `INV-01`..`INV-05` span digests, units, confidence intervals, and `REFUTES` stances. Reifying assertions into normalized DuckDB tables allows DuckDB to scan them natively, **`Chora`** (`:8200`) to run deterministic CSR Personalized PageRank, Louvain community detection, and `CHORAVP1` viewport layouts over Arrow streams, and **`Logos`** (`:8300`) to execute stratified Soufflé Datalog closure and Clingo minimal epistemic cutsets.

### 2. Multi-Corpus Knowledge Base Registry (`src/noesis/kg/registry.py`)

Each Knowledge Base (`kb_id`) is defined by a declarative `kb.toml` manifest (`schema = "noesis.kb-manifest-v1"`), an isolated `<kb_id>.duckdb` file, and a dedicated `capture/` CAS directory under one of **four custody classes**:

| Custody Class | Storage Isolation | Policy & Egress Rules |
| :--- | :--- | :--- |
| `public_reference` | `<root>/main.duckdb` + federated `NOESIS_METRON_ROOT` | Public reference corpora & ADR-008 `d000`–`d990` packs |
| `topical_corpus` | `<root>/<kb_id>.duckdb` + dedicated `capture/` | Selected local corpora + allowlisted packs |
| `engagement_airgap` | `<root>/airgap_<kb_id>.duckdb` (`0600`) | `allow_live_network = false`, `allow_public_garden_export = false` unconditionally |
| `owner_private` | `<root>/private/<kb_id>.duckdb` (`0600`) | `allow_public_garden_export = false` unconditionally; snapshot export requires explicit `include_private` |

### 3. Canonical Normalized DuckDB Schema (`src/noesis/kg/schema.sql`)

Every `<kb_id>.duckdb` initializes six normalized tables:

1. `kb_metadata` — self-describing KB header, custody class, manifest SHA-256, and garden-export flag.
2. `kg_entities` — canonical entities with collision-free `wiki_slug`, ADR-008 `decimal_division`, authority IDs (`wikidata_qid`, `lei`, `ror_id`, `cpe_or_purl`), and merge pointer `superseded_by`.
3. `kg_entity_aliases` — surface mentions and pack crosswalks bound to resolution method, confidence, and receipt/card ID.
4. `kg_assertions` — reified bitemporal edges and quantitative attributes validated against closed `predicates.toml`, mandatory `unit_ucum` for numeric literals, `INV-05` intervals, `SUPPORTS`/`REFUTES` stance, `derivation_kind` (`EXTRACTED`, `TABULAR_METRON`, `LOGOS_INFERRED`), `origin_cluster_id`, `valid_from`/`valid_to`, and `recorded_at`/`superseded_at`/`superseded_by`.
5. `kg_evidence_spans` — mandatory `INV-01` byte/page/row grounding with `artifact_sha256` and `quote_sha256`.
6. `kg_passage_mentions` — bipartite passage-to-entity weights driving `HippoRAG-2` Personalized PageRank.

Because DuckDB 1.5.x does not support PostgreSQL-style `CREATE TRIGGER`, append-only immutability on `kg_assertions` and `kg_evidence_spans` is enforced fail-closed by `KgStore`'s SQL write guard (`immutable_assertion_error`), rejecting arbitrary `UPDATE`, `DELETE`, `TRUNCATE`, `DROP`, `ALTER`, or `INSERT OR REPLACE` statements. Corrections must go through `supersede_assertion`, which appends a new assertion row and records `superseded_at` + `superseded_by` on the prior assertion in a single audited transaction.

### 4. Custody-Lattice Read-Only Federation (`src/noesis/kg/federation.py`)

Cross-KB queries attach secondary KBs strictly via DuckDB `ATTACH '<path>' AS kb_<id> (READ_ONLY)` after validating the custody lattice:

- `public_reference` **may** be attached read-only into `public_reference`, `topical_corpus`, `engagement_airgap`, or `owner_private`.
- `topical_corpus` **may** be attached read-only into `topical_corpus`, `engagement_airgap`, or `owner_private`, **never** into `public_reference`.
- `engagement_airgap` and `owner_private` **may never** be attached into any other KB (`public_reference`, `topical_corpus`, another `engagement_airgap`, or `owner_private`). Any forbidden attach raises `CustodyLatticeViolation` (`custody_lattice_violation`) fail-closed before touching DuckDB.

### 5. Coprocessor Bridges & Per-KB Scoped MCP Surface

- **`ppr_bridge.py`:** Projects `as_of`/`valid_at`-filtered bipartite `(entity <-> assertion <-> entity)` and `(entity <-> passage)` tables via PyArrow, runs deterministic Personalized PageRank (`alpha=0.85, tol=1e-7`, fixed index-order summation, optional `Chora :8200` delegation) and deterministic community detection, emits `CHORAVP1` viewport payloads, and enforces `INV-01`/`INV-02`/`INV-03`.
- **`deduction.py`:** Lowers active bounded subgraphs into `logos.datalog-check-v1` (`effective_control`, `bitemporal_functional_conflict`, `supply_chain_exposure`) and `logos.opt-problem-v1` (`kind = "cutset"`), with deterministic offline fallback evaluation.
- **Per-KB Authorization (`src/noesis/mcp/auth.py`):** Adds `noesis:kb:<kb_id>:read`, `noesis:kb:<kb_id>:write`, `noesis:kb:public_*`, and `noesis:kb:admin` scopes while preserving backward compatibility with existing `knowledge:*` scopes.
- **MCP Tools (`src/noesis/mcp/server.py`):** Exposes `kb_manage_corpora`, `kg_resolve_entity`, `kg_query_subgraph`, `kg_audit_path`, and `kg_compile_wiki`, all honoring the `< 2 KiB` `artifact://` spill contract (`HARNESS-03`).

### 6. Deterministic KB-to-Modulo Markdown Wiki Compiler (`src/noesis/kg/wiki_compiler.py`)

Compiles any `<kb_id>` (or filtered decimal/cluster/PPR subgraph) deterministically into four Markdown page archetypes:

1. **Wiki Home & MOC** (`[[KB: <Title> — Index]]`) with `CHORAVP1` canvas embed and directory links.
2. **Entity Dossier Pages** (`[[<Canonical Name>]]`) with `modulo_schema: noesis.wiki-page.v1` YAML frontmatter, human-owned `## Operator Notes & Theses`, fenced `<!-- noesis:managed:start section="facts" sha256="..." --> ... <!-- noesis:managed:end -->` region, `[[Target Entity]]` wikilinks, `noesis-evidence` blocks, and `[Inferred via Logos receipt ...]` annotations.
3. **Topic & Cluster Synthesis Pages** (`[[Cluster: <Decimal/Louvain Topic>]]`).
4. **Epistemic Contradictions & Open Gaps Ledger** (`[[KB: <Title> — Contradictions & Abstentions]]`).

Custody propagation guarantees that any KB with `custody_class` in `('engagement_airgap', 'owner_private')` or `allow_public_garden_export = false` stamps `visibility: private_vault` and `public_garden_blocked: true` onto every compiled page. Non-destructive incremental sync (`sync_wiki_against_existing`) skips unchanged managed hashes (`action = "unchanged"`), preserves 100% of human prose outside managed blocks on upstream updates, and returns `action = "conflict"` diffs rather than silently overwriting human edits inside managed regions. Offline export supports `--format zip` and `--format pack-v2` (`policies.upgrade = "preserve-user-content"`).

## Consequences

- Multi-corpus isolation, custody-lattice federation, and append-only assertion immutability are enforced by automated unit and sabotage tests (`tests/engine/test_kg_registry.py`, `tests/engine/test_kg_ppr_mcp.py`, `tests/engine/test_wiki_compiler.py`).
- Existing warehouse (`local_warehouse.duckdb`), control SQLite state, `NOESIS_AREAS` packs, and legacy MCP tools remain unaffected and 100% backward compatible.

---
type: architecture
title: "Architecture"
description: "The parts of Noesis, how a document becomes a cited answer, and the rules that hold on every surface."
tags: ["architecture", "data-flow", "mcp", "evidence"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-9c4bc081d8f6e09d74c51fef
    resource: repo://src/analytics/honesty.py
  - id: openwiki-source-43ecee75dd2c8ee41adee2a7
    resource: repo://src/ingestion/document_store.py
  - id: openwiki-source-9f011c5ca7b5488c7c660d34
    resource: repo://src/kb/answer.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Architecture

```mermaid
flowchart LR
  S[Sources and private files] --> I[Ingestion: discover, fetch, parse]
  I --> V{valid?}
  V -- no --> R[rejected and logged]
  V -- yes --> D[(DuckDB warehouse)]
  D --> A[Claims, entities, events, statistics]
  A --> D
  D --> P[Answers, briefs, dossiers, bundles]
  P --> C[CLI] & M[MCP servers] & H[REST]
```

1. **Sources** come from subject areas or from files that you ingest. See [ingestion](ingestion.md).
2. **`DocumentStore`** is the one place where documents are written. It checks the contract, recognises repeats and appends
   revisions.
3. **Analysis** reads documents and writes claims, stances, entities, events and series, each with the extractor version.
4. **Answers** select what was extracted. They do not write new statements. See [stores and answers](stores-and-answers.md).
5. **All surfaces call the same Python functions**, so the CLI, MCP and REST agree.

## Rules that always hold

- **Cited or marked.** A line without a source is shown as `uncited`, never hidden.
- **Refusal is an answer.** Too little evidence is reported as such. A check without data is `unverifiable`.
- **Numbers carry uncertainty.** An analytic result has `n`, `method`, `assumptions` and an interval for its main figure.
- **Origins count, not articles.** Reprints of one report are one origin. Unknown origin stays unknown.
- **History stays.** A correction is a new revision. Questions can be asked as of an earlier date.
- **One writer.** DuckDB is the authority. Vector, graph and search indexes are derived and can be rebuilt.
- **Partial results say so.** A missing model, key or table gives a degraded result, not a success.

## Where the code is

| Part | Path |
| --- | --- |
| Connectors, document store, source packs | `src/ingestion/` |
| Knowledge base: answers, watches, transactions, research, intake | `src/kb/` |
| Claims, stances, frames | `src/argument_mining/` |
| Statistics and the honesty envelope | `src/analytics/` |
| Investigation tools | `src/osint/` |
| Pack and workflow composition | `src/composition/` |
| MCP servers and their transport | `tools/*_mcp/`, `src/mcp_host/` |
| REST API | `src/api/` |
| Command line | `src/noesis_cli/` |
| Evidence engine v2.1 | `src/noesis/` |
| Contracts and schemas | `contracts/` |
| Bundle descriptions, taxonomy, source depth | `packs/` |

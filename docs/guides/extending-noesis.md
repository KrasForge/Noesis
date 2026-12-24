---
type: guide
title: "Extending Noesis"
description: "How to add a source, a connector, a tool or an area without creating a second truth."
tags: ["extending", "connectors", "tools", "contracts"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-f317ee207e1653d2033c81a4
    resource: repo://CONTRIBUTING.md
  - id: openwiki-source-ad314fe9267de8de0951045a
    resource: repo://src/ingestion/connectors/base.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Extending Noesis

## What to add

| You have | Add |
| --- | --- |
| a new source in a known subject | a provider and a source in the existing bundle ([ADR-004](../architecture/decisions.md#adr-004-taxonomy-of-the-packs)) |
| a new file or service format | a connector |
| a new subject | an area in [noesis-packs](https://github.com/KrasForge/noesis-packs) |
| a question the KB contract cannot express | an MCP tool |

## A new source

1. Write the source audit first: access, licence, redistribution, limits. It goes to `evidence/`, next to the
   [others](../../evidence/README.md). If the terms do not allow the use, record that and stop.
2. Add the source to its pack in `config/source_packs/` and raise the version of the pack.
3. Name its publisher in `packs/depth.json` and its subdomain in `packs/taxonomy.json`. Update the gap tables that the
   tests compare.
4. Add an offline fixture. Say plainly that live access is unverified until somebody has run it.

## A new connector

Implement `discover`, `fetch` and `parse`, register it in `src/ingestion/connectors/__init__.py`, and write through
`DocumentStore`. Do not create a second table of documents.

## A new tool

Give it a description, typed input, and a structured result or a stable error code. Open DuckDB read-only for questions. An
analytic result needs the honesty envelope. A tool that could harm people needs a [review gate](../security.md) and a refusal
before it gets outside access. Run `python scripts/generate_mcp_catalog.py` afterwards; a test compares the catalogue.

## Contracts

Schemas are in `contracts/schemas`. Change a contract by adding a version, with tests for the old one. Preserve source text,
citations and ids. Write lasting decisions into [decisions](../architecture/decisions.md).

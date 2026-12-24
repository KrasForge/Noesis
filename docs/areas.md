---
type: architecture
title: "How an area is built"
description: "The two forms of an area: Python modules for the Noesis servers, and TOML with SQL for Metron and the v2.1 engine."
tags: ["areas", "architecture", "metron", "lock-file"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:40:53.151Z
sources:
  - id: openwiki-source-47191a8f33aec7c6044c3ab8
    resource: repo://areas.json
  - id: openwiki-source-95f3e65dfac1f4cebf90332f
    resource: repo://areas/labour/pack.toml
  - id: openwiki-source-1141a4c451a4be286bea27a0
    resource: repo://pack-lock.toml
  - id: openwiki-source-b22a2b77fad2dcf9eb343eaf
    resource: repo://src/ingestion/labour_sources.py
generated: { by: "claude-code", at: "2026-12-24T00:40:53.151Z" }
---

# How an area is built

An area has up to two forms. Every area has the first and a `pack.toml`. 33 of the 59 also have tables for Metron.

## Python, for the Noesis servers

The folders are the same as in Noesis, so a module keeps its import name.

| File | Does |
| --- | --- |
| `src/ingestion/<area>_sources.py` | reads what a publisher sends |
| `src/kb/<area>_records.py`, `_store.py` | the records and their tables |
| `src/kb/<area>_identity.py`, `_links.py` | proposed matches, which a person accepts or rejects |
| `src/kb/<area>_queries.py`, `_monitoring.py` | answers, and notices about changes |
| `tools/knowledge_engine_mcp/<area>.py` | the MCP tools and their scopes |

`areas.json` ties them together. For each area it names the module of its tools, the constants that list all tools and those that
write, and the store for each record schema. Noesis reads only this file to know an area.

## Tables, for Metron and the v2.1 engine

| File in `areas/<area>/` | Does |
| --- | --- |
| `pack.toml` | name, tier, tables, and which columns hold value, unit and interval |
| `sources.toml` | the address, format and columns of each table |
| `connector.py` | a reader, only where TOML is not enough |
| `sql/` | the published tables |
| `monitors.toml` | limits: greatest age, change in rows, drift |

[Metron](https://github.com/KrasForge/Metron) builds the tables with `metron --packs . build`. The engine reads what Metron
published. If a publisher gives no interval, a claim about a value there ends in `ABSTAIN`. That is intended.

## The lock file

`pack-lock.toml` has a digest of each pack. The v2.1 engine sets a pack aside if it is not the locked version. After a change you
mean, run `noesis engine lock-packs .` and commit the result.

## Rules for every area

- A value is stored as published, with its source, version and time. Nothing is filled in, forecast or blended.
- A match between two records is a proposal until somebody reviews it.
- Data about individual people follow the rules in
  [Noesis: security](https://github.com/KrasForge/Noesis/blob/main/docs/security.md).

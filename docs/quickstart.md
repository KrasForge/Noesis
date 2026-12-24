---
type: guide
title: "noesis-packs quickstart"
description: "What this repository is, how to switch an area on, and where to read on."
tags: ["quickstart", "areas", "noesis", "metron"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:40:53.151Z
sources:
  - id: openwiki-source-47191a8f33aec7c6044c3ab8
    resource: repo://areas.json
generated: { by: "claude-code", at: "2026-12-24T00:40:53.151Z" }
---

# noesis-packs quickstart

This repository has 59 subject areas for [Noesis](https://github.com/KrasForge/Noesis), such as elections, labour statistics and
vulnerabilities. An area brings sources, tables and tools. The code cannot run without Noesis.

```bash
git clone https://github.com/KrasForge/noesis-packs
export NOESIS_PACKS_DIR=$PWD/noesis-packs
export NOESIS_AREAS=+elections,lobbying
cd Noesis && python -m src.areas      # what is on, what is available
```

`+` adds to what is on anyway, `all` switches everything on. Restart the server afterwards. An area that is off offers no tools.
Its records stay.

`market` has an MCP server of its own, `noesis-market`. The other areas appear in the knowledge-engine server.

## Where to go

| I want to | Page |
| --- | --- |
| understand what belongs to an area | [Areas](areas.md) |
| know which sources really answer, and which need a key | [Which sources work](live-status.md) |
| add or repair a source | [Adding a source](adding-a-source.md) |
| run the tests | [Testing](testing.md) |

Source lists, record schemas, licence audits and coverage tables are in Noesis, in `config/source_packs/`, `contracts/`,
`evidence/` and `packs/`.

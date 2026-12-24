---
type: guide
title: "The command line and configuration"
description: "The noesis commands, keeping feeds current, exporting evidence, and the settings that matter."
tags: ["cli", "configuration", "sync", "export"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-1843a7963035f58903b9ecb5
    resource: repo://src/noesis_cli/app.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# The command line and configuration

| Command | Does |
| --- | --- |
| `init`, `doctor` | create a private workspace, check it |
| `ingest` | add a file or address and index it |
| `ask`, `brief` | cited answer, short overview across domains |
| `watch create/poll/scan/replay/pause/resume/delete` | keep an eye on a topic or claim |
| `sync` | fetch the feeds you switched on |
| `export answer/claim/integrity`, `verify` | make and check an evidence bundle |
| `namespace export/verify/import` | move a knowledge namespace |
| `serve` | gateway, REST API or KB server |
| `engine …`, `verify-bundle` | the [evidence engine](../architecture/engine-v2.1.md) |

With `--json` only the documented result goes to stdout; messages go to stderr. The
[contract](../../contracts/noesis-cli-v1.md) has shapes and exit codes. Errors are printed with secrets removed.

## Keep feeds current

```bash
noesis sync --dry-run --json     # what would happen
noesis sync                      # once
noesis sync --daemon             # every 300 seconds
```

A pass takes at most 200 new items by default. It fetches only feeds that you switched on. It does not start research, run
source packs or cost money.

## Export an answer

```bash
noesis export answer --domain local --question "What was the mission result?" --include-private --output answer.bundle.json
noesis verify answer.bundle.json
```

A private answer needs `--include-private`, so nothing private leaves by accident.

## Settings

Names start with `NOESIS_`. The old `NEURONEWS_` names work with a warning until version 2.0, not before 1 September 2027.

| Variable | Meaning |
| --- | --- |
| `NOESIS_DB_PATH` | the DuckDB file |
| `NOESIS_METRON_ROOT` | tables of Metron, read only |
| `NOESIS_PACKS_DIR`, `NOESIS_AREAS` | [subject areas](../areas.md) |
| `NOESIS_TOOLSET=everyday` | offer agents fewer tools |
| `NOESIS_OSINT_GATED_TOOLS`, `NOESIS_PERSON_RESEARCH` | see [security](../security.md); off |
| `NOESIS_AGENT_API`, `NOESIS_PACKS_ADMIN` | agent routes, routes to install packs; off |
| `NOESIS_JEV_ENABLED` with `TYPESAFE_API_KEY` | sends text to an outside service, see [private files](private-corpus.md) |

Larger functions are extras in `pyproject.toml`, for example `server`, `optional-conversion` or `archives`. An extra never
downloads model weights.

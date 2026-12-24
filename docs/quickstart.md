---
type: guide
title: "Noesis quickstart"
description: "What Noesis is, how to run it in five minutes, and which page answers which question."
tags: ["quickstart", "evidence", "mcp", "duckdb"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-05ccef8d4cf1698187f20464
    resource: repo://pyproject.toml
  - id: openwiki-source-6be5d7d3b75e6504e4a46186
    resource: repo://src/mcp_host/transport.py
  - id: openwiki-source-1843a7963035f58903b9ecb5
    resource: repo://src/noesis_cli/app.py
  - id: openwiki-source-3c0cddd20cfbf603c4ef8cdb
    resource: repo://src/noesis/settings.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Noesis quickstart

Noesis is an evidence engine for agents. It collects documents and public data, keeps every version, and answers with
citations that can be checked later. Other programs call it over MCP, REST or the command line. It has no chat window and
runs on one machine with DuckDB.

## First run

```bash
python -m pip install -e ".[minimal]"
noesis init --non-interactive
noesis doctor
noesis ingest examples/quickstart/moon-mission.md --domain local
noesis ask "What was the mission result?" --domain local
```

No Docker, API key or model is needed. Without a claim model the document is still indexed, and the result says that
coverage is reduced. If the evidence is not enough, `ask` refuses. [The command line](guides/cli.md) has the rest.

## Serve agents

```bash
python -m pip install -e ".[server]"
export NOESIS_MCP_AUTH_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
noesis serve        # http://127.0.0.1:8100/mcp
```

## Two engines side by side

| | Where | Port | For |
| --- | --- | --- | --- |
| Noesis servers | `src/`, `tools/*_mcp` | 8100 | everything: intake, research, claims, REST, subject areas in Python |
| Evidence engine v2.1 | `src/noesis` | 8101 | strict verification with 13 tools and tables from Metron |

The second does not replace the first. See [the evidence engine](architecture/engine-v2.1.md).

## Where to go

| I want to | Page |
| --- | --- |
| see how data flows | [Architecture](architecture/overview.md) |
| add a source or connector | [Ingestion](architecture/ingestion.md), [extending](guides/extending-noesis.md) |
| understand stores, answers and corrections | [Stores and answers](architecture/stores-and-answers.md) |
| connect an agent or a service | [MCP and REST](integration/mcp-and-api.md) |
| switch on elections, labour or another area | [Subject areas](areas.md) |
| know which rules are binding | [Decisions](architecture/decisions.md) |
| work with sensitive tools or personal data | [Security and review gates](security.md) |
| run intake modes or research projects | [Intake modes](subsystems/intake-modes.md) |
| work on claims, stances and models | [Argument mining](subsystems/argument-mining.md) |
| deploy or maintain it | [Operations](operations.md) |
| run the tests | [Testing](testing.md) |
| find something that is gone | [History and old paths](history.md) |

[`evidence/`](../evidence/README.md) holds the source audits and coverage tables that tests and answers refer to.

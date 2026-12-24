---
type: integration
title: "MCP and REST"
description: "How to connect agents and services: the gateway, the specialist servers, tokens, scopes and REST roles."
tags: ["mcp", "rest", "authentication", "integration"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-48922bff4bac7a29c93b86bb
    resource: repo://src/api/rbac/rbac_middleware.py
  - id: openwiki-source-6be5d7d3b75e6504e4a46186
    resource: repo://src/mcp_host/transport.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# MCP and REST

## Start with the gateway

```bash
NOESIS_MCP_AUTH_TOKEN=<32 or more random characters> noesis serve
# http://127.0.0.1:8100/mcp
```

The gateway `noesis` has the everyday tools: `domains`, `add`, `search`, `ask`, `brief`, `documents`, `claims`, `inspect_source`,
`coverage`, `watch`, `inbox`, `explore`, `research`, `projects`, `reviews`, `citations` and `export`. An error comes back with a
code and, where possible, the command that repairs it.

The specialist servers are in `tools/*_mcp/` and declared in [`.mcp.json`](../../.mcp.json). Add one only when a workflow needs it.
`noesis-catalog` finds a tool without loading all schemas: `catalog_search`, then `catalog_schema`.

A local host can start a server itself over stdio:

```json
{"mcpServers": {"noesis": {"command": "python", "args": ["tools/noesis_mcp/server.py"],
  "env": {"NOESIS_CONFIG": "/path/to/.noesis/config.json"}}}}
```

## HTTP and tokens

| Variable | Meaning |
| --- | --- |
| `NOESIS_MCP_TRANSPORT` | `stdio` (default for single servers) or `http` |
| `NOESIS_MCP_HTTP_HOST`, `NOESIS_MCP_HTTP_PORT` | default `127.0.0.1` and `8100` |
| `NOESIS_MCP_AUTH_TOKEN` | one shared token |
| `NOESIS_MCP_AUTH_TOKENS_FILE` | a private file that maps each token to a `client_id` and `scopes` |
| `NOESIS_MCP_ALLOW_UNAUTHENTICATED=1` | no token, only on a loopback address |

Without a token HTTP does not start. It does not start either if the installed FastMCP cannot check tokens. Set only one of the
two token variables. Use the file as soon as there is more than one caller: the intake tools need to know who asks. The file must
be readable by its owner only, and a token has at least 32 characters.

Modulo connects to the knowledge-engine server (`tools/knowledge_engine_mcp/server.py`) with such a file.
`noesis serve --surface kb-mcp` starts another server without the intake tools.

## REST

`noesis serve --surface api` starts the FastAPI application. Every route needs a login or an API key, except `/`, `/health`,
`/metrics`, the API documentation and the login routes.

- `NOESIS_PUBLIC_PATHS` opens more paths. An entry means exactly that path unless it ends in `/*`. `/*` alone is refused.
- An API key has the rights of an ordinary user within its own permissions. It never passes administration.
- Deleting documents, installing packs and resetting limits need the role `admin`.
- `/metrics` is open, so keep the port on a private network.

Before December 2026 a mistake left every path open. A client that never sent credentials now gets 401.

## Agents that write memory

An agent token needs a receipt signed by the Praxis host. Both share `NOESIS_PRAXIS_RECEIPT_KEY`; without the key every receipt is
refused. Verified batches arrive at `POST /memory/assertions`. See [stores](../architecture/stores-and-answers.md#memory).

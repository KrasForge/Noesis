---
type: operations
title: "Operations"
description: "The two images, their settings and limits, model files, updates, and what has not been deployed."
tags: ["operations", "docker", "deployment", "maintenance"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-d444f8d44276b508fd82e939
    resource: repo://deploy/engine/compose.yaml
  - id: openwiki-source-6bc105d0782b9852615ca577
    resource: repo://deploy/oci/Dockerfile
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Operations

## Two images

| | `deploy/oci` | `deploy/engine` |
| --- | --- | --- |
| Runs | REST API and the older servers | evidence engine v2.1 |
| Port | 8000 | 8101 |
| Areas | noesis-packs, pinned to one commit, below `/opt/noesis-packs` | mounted at `/srv/packs`, read only |
| Data | `/data` | `/srv/data/noesis` |
| User | 10001 | 10001 |

Both run as an ordinary user and have a health check. The areas in the first image are off until `NOESIS_AREAS` names them. To
use newer areas, change the commit in `deploy/oci/Dockerfile`. `docs/` is not in the image.

The Kubernetes files of the running system are in [Oikos](https://github.com/KrasForge/Oikos) below `apps/noesis`. The files in
`deploy/oikos/noesis` for the new engine render, but were never applied.

## The engine with Metron

`deploy/engine/compose.yaml` starts both on one computer with a profile for memory:

```bash
cd deploy/engine && docker compose --env-file .env.compact up -d
```

Create the data folders first: `noesis/` for user 10001, `metron/` for user 1000, and `cold/`. The containers have fixed memory limits,
a read-only file system and no extra rights. The port is open only on this computer. Metron's worker runs pack code without a
sandbox in this setup, so mount only packs that you trust.

## Copying the code by hand

`src/` alone is not enough. Copy `services/`, `contracts/`, `scripts/`, `models/pins.lock.json` and `pyproject.toml` too. Without
the pins file the language models do not start.

## Updating

1. Make a copy of the DuckDB file while nothing writes to it. There is one writer, so stop the server first.
2. Update Noesis, then the areas, and restart.
3. Check `/health`, `noesis doctor` and `python -m src.areas`.

If an update removed an area from the core, set `NOESIS_PACKS_DIR` and `NOESIS_AREAS` for the server, or its tools are gone. The
records are still there.

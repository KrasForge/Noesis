---
type: architecture
title: "Ingestion"
description: "How sources enter Noesis: connectors, source packs with licence and network checks, snapshots and staged re-fetching."
tags: ["ingestion", "connectors", "source-packs", "snapshots"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-ad314fe9267de8de0951045a
    resource: repo://src/ingestion/connectors/base.py
  - id: openwiki-source-f8c959959f0911c4b585c1b7
    resource: repo://src/ingestion/refetch.py
  - id: openwiki-source-c04708efe878cf8f6dd2c4a9
    resource: repo://src/ingestion/source_pack_runtime.py
  - id: openwiki-source-d6e36d4affc6711455c338bf
    resource: repo://src/ingestion/source_packs.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Ingestion

## Connectors

A connector does three things: `discover()` lists what there is, `fetch()` gets the raw bytes, `parse()` turns them into
`Document` records. `harvest()` chains the three. A permanent failure such as a 404 is skipped at once; any other failure is
retried with a growing delay.

## Source packs

A source pack is a JSON file in `config/source_packs/`. It names each source with its publisher, licence, connector, schedule,
limits, the name of its key and an offline fixture. Two rules matter in daily work:

- **An installed version never changes.** The same version with other content is refused as `immutable_version`. To change a
  source list, raise its version.
- **A version cannot go back** in place (`version_downgrade`).

`make source-pack-check` validates the packs and replays the fixtures without a network. `preview_source_pack_upgrade` shows
what an upgrade would change.

## Before a real request

`preflight_source_pack_run` stops a run unless all of this is true:

| Check | Failure |
| --- | --- |
| the address is public | `network_policy` |
| the code of the source's area is there | `area_not_installed` |
| a required key is set | `credential_missing` |
| somebody accepted these terms | `license_not_accepted` |

The acceptance is stored with a hash of the terms' address and redistribution rule. If the pack changes either, it has to be
given again. A run replays fixtures unless the caller sets `live_network=true`.

A run stores its page cursor, counts, hashes and quarantined rows. A repeated run goes on after the last finished page. A
backfill does not move the cursor of the regular run.

## Pages that change later

Cited pages are kept as snapshots, named by the SHA-256 of their HTML. A scheduler fetches documents again 1, 7 and 30 days
after ingestion and records what changed. This finds silent edits and removed pages. A failed fetch skips only that document.

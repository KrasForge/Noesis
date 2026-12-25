---
type: guide
title: "Adding or repairing a source"
description: "The order of work across both repositories when a source is added or a publisher changed its file."
tags: ["sources", "contributing", "connectors"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:40:53.151Z
sources:
  - id: openwiki-source-b113739d9008f05bfcaca28d
    resource: repo://scripts/live_check.py
  - id: openwiki-source-b22a2b77fad2dcf9eb343eaf
    resource: repo://src/ingestion/labour_sources.py
generated: { by: "claude-code", at: "2026-12-24T00:40:53.151Z" }
---

# Adding or repairing a source

## A new source

1. **Read the terms.** May the data be stored, cited and passed on? Write it into the source audit in Noesis
   (`evidence/`). If the answer is no, record that and stop.
2. **Describe it** in the source list in Noesis (`config/source_packs/`) and raise the version of that list. A published version
   never changes.
3. **Write the reader** in `src/ingestion/`. Keep values, flags and notes as published. Send a key only in the request and never
   write it into a record or an address that is stored.
4. **Add a fixture** and tests here.
5. **Add real identifiers** to `live/selections.json` and run the [live check](live-status.md#check-again). Until then the source
   counts as untested.
6. For Metron, add the table to `areas/<area>/sources.toml` and renew the [lock file](areas.md#the-lock-file).

The change in Noesis has to be merged first, because the tests here use its `main` branch.

## A source stopped working

Run the live check for this source. Then compare the real file with the fixture:

| What happened | What to do |
| --- | --- |
| the address moved | change it in the source list, with a new version |
| the format changed | change the reader and add the new form as a fixture; keep the old one |
| the publisher refuses programs | remove the source from the list, keep the reader, and note it in [which sources work](live-status.md) |

A new subject needs an entry in `areas.json` and a `pack.toml` too.

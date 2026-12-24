---
type: reference
title: "History and old paths"
description: "Where moved code and removed documents are, and what old names mean."
tags: ["history", "migration", "deprecation"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-62b589c617d670ca4e8ea290
    resource: repo://evidence/README.md
  - id: openwiki-source-2d0202926eb689e2e3b3cbf5
    resource: repo://src/config/env.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# History and old paths

Noesis began as **NeuroNews**, a pipeline that analysed news. It became a general engine without an interface of its own. Names
from that time remain: `NEURONEWS_` settings, and `neuronews.duckdb` as the default file of older installations.

## Code that moved in December 2026

| What | Where |
| --- | --- |
| 59 subject areas | [noesis-packs](https://github.com/KrasForge/noesis-packs), same paths |
| Airflow, dbt, Spark, data quality, the old scraper, `src/ml` | [Metron](https://github.com/KrasForge/Metron), below `imported/` |
| Kubernetes, Ansible, Terraform, monitoring | [Oikos](https://github.com/KrasForge/Oikos), below `legacy/noesis-neuronews/` |

Each has a `PROVENANCE.tsv` with the old and new path of every file. Commit `4f603a24` is the last with everything in one place.

## Documents that are gone

The 669 files in `docs/` were replaced by this wiki in December 2026. Those that code, tests or answers refer to are in
[`evidence/`](../evidence/README.md). The rest is in commit
[`10108ddc`](https://github.com/KrasForge/Noesis/tree/10108ddc/docs): guides for each subject, roadmaps, milestone reports and dated
evidence.

Comments, published source lists and stored records still name paths like `docs/guides/x.md`. Look for them first in
`evidence/`, then in that commit:

```bash
git show 10108ddc:docs/guides/x.md
```

# Where things went (December 2026)

Noesis held three kinds of code: the evidence engine, 62 subject areas, and the
pipelines and infrastructure of an earlier version. The last two have their own
repositories now. Nothing was thrown away.

| What | Where |
|---|---|
| 59 subject areas: connectors, stores, MCP tools, tests | [noesis-packs](https://github.com/KrasForge/noesis-packs), same paths |
| Airflow, dbt, Spark, Marquez, CDC, data quality, demos, the old web scraper (`src/scraper`), AWS-era text processing (parts of `src/nlp`), `src/ml`, the archived `legacy/` and `archive/` folders | [Metron](https://github.com/KrasForge/Metron), below `imported/` |
| Kubernetes, Ansible, Terraform, Docker and monitoring files that no deployment uses | [Oikos](https://github.com/KrasForge/Oikos), below `legacy/noesis-neuronews/` |
| Host units for maintenance and bulk releases (`deploy/systemd`, `deploy/bulk`) | Oikos, `apps/noesis/host/` |

`PROVENANCE.tsv` in Metron (`imported/`) and Oikos (`legacy/noesis-neuronews/`) lists every file with its old and
new path. Many files existed two or three times with the same content; they are
there once. Commit `4f603a24` is the last one that has everything in one place.

## What stayed

- Ownership, companies and competition. The core uses them.
- The check whether cited market evidence may be exported. Without the market area,
  a warehouse that holds market tables refuses every report export.
- The source lists (`config/source_packs/`), record schemas (`contracts/`) and
  bundle descriptions (`packs/`) of all areas.
- `deploy/oci`, `deploy/analysis`: the image builds. No other deployment files are left.
- `db/`, `migrations/`, `configs/`, `jobs/rag`, `docker/vector`: the optional
  PostgreSQL search.

Older documents in `docs/` still use the old paths.

## After an update of a running server

Without `NOESIS_PACKS_DIR` the knowledge-engine server offers the tools of the
core only. To keep an area, put a `noesis-packs` checkout on the server and set
both variables for the server process. See
[`src/areas.py`](../../src/areas.py).

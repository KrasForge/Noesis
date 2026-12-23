# The evidence engine (v2.1)

`src/noesis` is a package of its own. It imports nothing from the other modules in `src`, has 13 MCP tools on port 8101 and
runs beside the older servers. (v2.1 asked for port 8100, where the `noesis` server already is.) It does not replace them; see [What is open](#what-is-open).

```bash
noesis engine init                      # databases in NOESIS_HOME
noesis engine ingest report.txt --publisher "Some Paper"
noesis engine verify "Acme acquired Beta in 2024."
noesis engine export "Acme acquired Beta in 2024." --output bundle.json
noesis verify-bundle bundle.json        # offline: needs only the file
noesis validate-packs ../noesis-packs
noesis engine serve --transport http
```

`mise run check-engine` runs lint, strict types and the tests. `NOESIS_LOAD_SECONDS=60` makes the load test the acceptance run.

## Parts

| Directory | Does |
|---|---|
| `kb/` | DuckDB with one writing thread; revisions; search by words and hashed vectors |
| `verifier/` | character spans, the comparison of sentences, figures, verdicts, bundles |
| `origins/` | which publications go back to one source |
| `packs/` | reads `pack.toml`; sets broken packs aside; `pack-lock.toml` |
| `federation/` | reads Metron's published tables and frozen Parquet files, never raw SQL from a caller |
| `control/` | SQLite: reviews, monitors, the ingest queue |
| `mcp/` | the tools, tokens and scopes; answers above 2 KiB become an `artifact://` resource |

## Rules

| | |
|---|---|
| INV-01 | A quote is a range of characters with its SHA-256. If either is wrong, the call fails. |
| INV-02 | A verdict is SUPPORTED, REFUTED or ABSTAIN. Contradictions lead to ABSTAIN and are listed, not outvoted. |
| INV-03 | Copies, agency texts, press releases and one publisher count as one origin. An unknown publisher does too. |
| INV-04 | `valid_at` and `recorded_at` limit everything, also evidence that the caller hands in and the search ranking. |
| INV-05 | A figure without interval, level, sample size, estimator and unit ends in ABSTAIN. |
| INV-06 | A broken pack is set aside alone. |

## Decisions

- **Sentences are compared by words, not by a model.** It misses paraphrases and does not guess. A caller can hand in a
  paraphrase as evidence; the answer then says `judged_by: caller:<name>`.
- **`min_independent_origins` counts documents.** A published figure has one origin, its publisher.
- **No vector index and no DuckDB extension**, so nothing is downloaded at run time.
- **Metron matches, Noesis reviews.** `run_entity_match` takes over the pairs that Metron published.
- **A bundle proves that it is intact and consistent, not who made it.** It has a digest, no signature.
- **At most as many queries run at once as DuckDB has threads**, in the order of arrival.

## Measured on 2026-12-23

| | Required | Measured |
|---|---|---|
| 32 readers, ingest and reviews for 60 s in a 3.5 GB container | no lock error | none; slowest read 7.7 s, peak 618 MB |
| Tool list | 95 % smaller | 11.8 KB instead of a 1,497 KB catalog |
| Engine | 15,000 to 25,000 lines | about 4,100 |
| Pilot with Metron, both containers | 7 GB | about 280 MB after a build, limits 2 × 3.5 GB |

The pilot switched on `labour`, `housing` and `vulnerabilities`: five tables with 441,929 rows from Eurostat, Berlin, CISA and
FIRST, built by Metron from `noesis-packs`. The computer was in use, so times are upper bounds.

## Areas

Plan v2.2 replaces the tiers of v2.1. An area is **on**, **available** or **retired**, and only its owner retires one, by name.
`NOESIS_AREAS` means here what it means in `src/areas.py`: `all`, or ids with commas. Without it every pack is available and
none is on. Nothing is frozen, exported or deleted. The engine can read frozen Parquet files (`cold/`), but no area uses that.

## What is open

- **Areas.** All 59 packs have a `pack.toml`. Three have tables here; the other 56 are served by their Python modules.
  Whether they are worth rewriting is decided after the shared base for matching, review and monitoring (v2.2, step 8).
  [The inventory](area-inventory-v2.1.md) counts them. It is not signed.
- **No purge.** NOESIS-210 is dropped. Intake, feeds, research projects, paper reviews and citation checks stay in the
  `noesis` server, which gets tools for the last three on the branch `v2.2/everyday-tools`. Clients connect to both.
- **Techne and Modulo.** Their formats are followed (spill handle, review cursor), but neither was tested against this server.
- **Oikos.** `deploy/oikos/noesis` renders; it was never applied, and no image is published. It comes after a server upgrade.

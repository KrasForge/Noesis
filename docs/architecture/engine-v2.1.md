---
type: architecture
title: "The evidence engine v2.1"
description: "The small engine in src/noesis: strict verdicts, origins, areas, figures, limits and open points."
tags: ["engine", "verification", "origins", "duckdb", "mcp"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-6b6643cec4791929eb4c8cea
    resource: repo://src/noesis/kb/store.py
  - id: openwiki-source-b6612d530c04689ebb2df66a
    resource: repo://src/noesis/origins/graph.py
  - id: openwiki-source-3c0cddd20cfbf603c4ef8cdb
    resource: repo://src/noesis/settings.py
  - id: openwiki-source-5f92df4681eee696eca74e24
    resource: repo://src/noesis/verifier/bundle.py
  - id: openwiki-source-3280b5f73a66c2bdf4522563
    resource: repo://src/noesis/verifier/engine.py
  - id: openwiki-source-fe4514d13765082bbb19cdea
    resource: repo://src/noesis/verifier/statement.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# The evidence engine v2.1

`src/noesis` is a package of its own and imports nothing from the other modules in `src`. It would rather say nothing than
something wrong.

```bash
noesis engine init
noesis engine ingest report.txt --publisher "Some Paper"
noesis engine verify "Acme acquired Beta in 2024."
noesis engine export "Acme acquired Beta in 2024." --output bundle.json
noesis verify-bundle bundle.json      # needs only the file
noesis engine serve --transport http
```

## How a verdict comes about

1. **Candidates.** Every sentence with at least half of the claim's words is read, so that a contradiction is not missed.
2. **Stance.** A sentence supports a claim only if it has the same content words in the same order, the same numbers and the
   same negations, and no word of doubt such as "allegedly". It refutes the claim if exactly one thing turns it around. Anything
   else counts as neither. No language model is involved, so paraphrases are missed. A caller can bring one as evidence; it is
   then marked as the caller's judgement.
3. **Origins.** Publications with the same publisher, address, agency, text or passage are one origin. Publications of unknown
   origin are one origin together.
4. **Verdict.** `SUPPORTED` or `REFUTED` needs enough independent origins (2 by default) and nobody who disagrees. Otherwise the
   answer is `ABSTAIN` with the reason. Contradictions are listed, not outvoted.

A published figure is judged by its interval. If interval, level, sample size, estimator or unit is missing, the answer is
`ABSTAIN`.

## Rules in the code

| Rule | Meaning |
| --- | --- |
| INV-01 | A quote is a range of characters with its SHA-256. If either is wrong, the call fails. |
| INV-02 | Three verdicts. A contradiction leads to `ABSTAIN`. |
| INV-03 | Copies and press releases count as one origin. |
| INV-04 | `valid_at` and `recorded_at` limit everything, also the ranking of the search. |
| INV-05 | A figure without its statistics decides nothing. |
| INV-06 | A broken pack is set aside alone. The others go on. |

## Parts

| Directory | Does |
| --- | --- |
| `kb/` | DuckDB file with one writing thread; readers see the last commit and do not wait |
| `verifier/` | spans, sentences, figures, verdicts, bundles |
| `origins/` | which publications go back to one source |
| `packs/`, `federation/` | areas, and the tables of Metron read where they are |
| `control/` | reviews, monitors and the ingest queue in SQLite |
| `mcp/` | 13 tools; an answer over 2 KiB becomes an `artifact://` address |

A bundle holds the full text of the cited documents. Checking it draws the conclusion again and expects the same answer. Its
digest shows that it is intact, **not who made it**.

## Measured on 23 December 2026

| | Result |
| --- | --- |
| 32 readers, ingestion and reviews for 60 s in a 3.5 GB container | no lock error; slowest read 7.7 s; peak 618 MB |
| Tool list | 11.8 KB instead of 1,497 KB for the older catalogue |
| Pilot with Metron (labour, housing, vulnerabilities; 441,929 rows) | about 280 MB in both containers after a build |

The computer was in use, so the times are upper bounds.

## Open

- It was never deployed. `deploy/oikos/noesis` renders, but no image is published.
- Techne and Modulo have not been tested against it.
- Intake, feeds, research projects and reviews exist only in the `noesis` server, so clients connect to both.
- Most areas are still served by their Python modules. See [subject areas](../areas.md).

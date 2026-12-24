---
type: concept
title: "Subject areas and packs"
description: "What an area, a bundle and a source pack are, how to switch areas on, and what coverage means today."
tags: ["areas", "packs", "coverage", "configuration"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-89f5c75f604422b4a4d5c803
    resource: repo://src/areas.py
  - id: openwiki-source-cab455f77c978cbeacf1b416
    resource: repo://src/noesis/packs/__init__.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Subject areas and packs

Three words that sound alike:

| Word | Meaning | Where |
| --- | --- | --- |
| **Area** | code and tools for one subject, switched on or off | [noesis-packs](https://github.com/KrasForge/noesis-packs); `companies` and `ownership` are in this repository |
| **Bundle** | description of related providers, classified by domain | `packs/` |
| **Source pack** | list of sources with licence, limits and fixtures | `config/source_packs/` |

## Switch areas on

```bash
export NOESIS_PACKS_DIR=/path/to/noesis-packs
export NOESIS_AREAS=+elections,lobbying
python -m src.areas          # what is on, what is available
```

| `NOESIS_AREAS` | Effect |
| --- | --- |
| not set | only the areas of this repository |
| `+a,b` | these in addition |
| `a,b` | exactly these |
| `all`, `none` | everything, nothing |

An unknown name stops the start with an error. An area that is off offers no tool and stores no record. Its records stay in the
warehouse. If code of an area is needed and missing, the error names `NOESIS_PACKS_DIR`. Restart the server after a change.

An agent does not have to see every tool: `NOESIS_TOOLSET=everyday` offers the selection in `config/toolsets.json`.

## In the evidence engine

The engine in `src/noesis` reads `areas/<area>/pack.toml` from `NOESIS_PACKS_ROOT` and uses `NOESIS_AREAS` too, but there no area is
on by default. With a `pack-lock.toml` it serves a pack only in the locked version. A wrong pack is quarantined with the reason,
and comes back by itself when it is repaired.

## Coverage today

The taxonomy counts 30 bundles, 110 providers, nine domains and 89 subdomains. 72 subdomains are covered, 17 are gaps. This
is **offline** coverage: a provider passed its tests with fixtures. Whether the real sources answer is measured in
noesis-packs. Two tables are kept equal to the computed values by tests:

- [gaps](../evidence/roadmaps/domain-coverage-program.md)
- [subdomains with one publisher](../evidence/roadmaps/source-depth-program.md)

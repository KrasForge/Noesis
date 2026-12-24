---
type: testing
title: "Testing"
description: "Which command checks what, what CI runs, and what a green run does not prove."
tags: ["testing", "ci", "fixtures"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-da5ce9b2f007ceacfe51e34a
    resource: repo://.github/workflows/unit-tests.yml
  - id: openwiki-source-9c06bd9d7d25770709e07c7c
    resource: repo://.mise.toml
  - id: openwiki-source-b4b772f474ba3812b7d2dd24
    resource: repo://pytest.engine.ini
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Testing

| Command | Checks |
| --- | --- |
| `mise run check` | the command line and the main contracts; run it before you call a core change done |
| `mise run check-engine` | format, strict types and tests of `src/noesis` |
| `make source-pack-check` | the source packs, with fixtures |
| `python scripts/generate_mcp_catalog.py --check` | whether the tool catalogue is current |
| `mise run check-full` | everything; needs all dependencies |

`NOESIS_LOAD_SECONDS=60` turns the engine's load test into the long acceptance run.

## In CI

`unit-tests.yml` runs the core suites on pull requests that change `src`, `tools`, `services`, `contracts` or `tests`. A change
in `evidence/` alone does not start it, although some tests read tables there; run `tests/unit/composition` yourself then.
`full-test-suite.yml` runs weekly. `argument-model-benchmarks.yml` checks the models.

The tests of the subject areas are in noesis-packs. They need both repositories in one tree and run there, against the `main`
branch of Noesis.

## What a green run does not say

Fixtures are files written for the test. They show that the code reads what a publisher once promised, not that the publisher
still answers. Live runs, model quality and judgement by people are separate checks. Name in a pull request which of them you
really ran.

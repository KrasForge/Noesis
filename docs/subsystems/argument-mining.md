---
type: concept
title: "Argument mining and models"
description: "Claims, stances and frames, the pinned models behind them, and how good they are."
tags: ["argument-mining", "models", "benchmarks", "claims"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-19790087f881f66577a265be
    resource: repo://scripts/benchmark_models.py
  - id: openwiki-source-4756e1323f2af3bbd96c2742
    resource: repo://src/argument_mining/model_registry.py
  - id: openwiki-source-ab7c15788c0a9c32ee71c7b5
    resource: repo://tools/argument_mcp/server.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Argument mining and models

`src/argument_mining` finds claims, the stance of a text towards them, the frame it uses, the actors and their positions. It also
follows whether positions were kept, which claims conflict, and how outlets group together.

## Models

Two models are pinned to one exact revision each: a natural-language-inference model for stance, frames and claim links, and a
ClaimBuster model for claims. `make models` downloads them, `make models-verify` compares the cache with `models/pins.lock.json`.
Nothing is downloaded during a question. If weights are missing, inference stops and says what to do.

`NOESIS_NLI_MODEL` and `NOESIS_CLAIM_MODEL` choose others for a trial.

## How good they are

| Model | F1 | Meaning |
| --- | --- | --- |
| Claims | 0.92 | usable; 0.80 to 0.94 on three outside data sets |
| Stance | 0.33 (macro) | weak: treat a stance as a hint |
| Frames | 0.42 (macro) | weak, above all for political and humanitarian frames |

The internal test set is synthetic. A set annotated by two people does not exist yet, and a new stance model is not to be
promoted before it does. The [full report](../../evidence/subsystems/argument-mining-benchmarks.md) has all numbers.

## Benchmark

```bash
python scripts/benchmark_models.py --gate
```

It writes `evidence/benchmark_results.json` and the report. With `--gate` it fails if an F1 score fell by 2 points or more. The tool
`get_benchmark_results` reads the JSON file.

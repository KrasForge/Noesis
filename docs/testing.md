---
type: testing
title: "Testing"
description: "How to run the tests of the areas together with Noesis, and what CI does."
tags: ["testing", "ci", "noesis"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:40:53.151Z
sources:
  - id: openwiki-source-164e2da859b5277df81c7d94
    resource: repo://.github/workflows/ci.yml
  - id: openwiki-source-7dcf3415a501fb442d0caff8
    resource: repo://scripts/merged_checkout.py
generated: { by: "claude-code", at: "2026-12-24T00:40:53.151Z" }
---

# Testing

The tests read schemas, source lists and fixtures below one folder. So both repositories are first put into one tree:

```bash
python scripts/merged_checkout.py ../Noesis build/merged
cd build/merged && python -m pytest tests/unit/domains/test_lobbying_sources.py
```

The script copies only files that git tracks, so `git add` a new file first. It replaces `build/merged`. It stops if a file exists
in both repositories, except for `__init__.py` and `conftest.py`.

## CI

Every pull request runs all tests of the areas, and some tests of Noesis that only say something when every area is there. CI
uses the `main` branch of Noesis. If a change needs an unmerged branch there, start the workflow by hand with `noesis_ref`:

```bash
gh workflow run ci.yml --ref <your branch> -f noesis_ref=<branch in Noesis>
```

All files in the tests were written for them. A green run does not show that a publisher still answers;
[the live check](live-status.md) does.

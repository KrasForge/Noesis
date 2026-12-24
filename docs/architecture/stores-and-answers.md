---
type: architecture
title: "Stores, answers and corrections"
description: "How knowledge is stored, answered, changed with previews, watched and exported."
tags: ["duckdb", "answers", "transactions", "memory", "bundles"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-9f011c5ca7b5488c7c660d34
    resource: repo://src/kb/answer.py
  - id: openwiki-source-f7cd031fdaa07c59522dad9e
    resource: repo://src/kb/memory_ledger.py
  - id: openwiki-source-fe8e1241999c09a510e59968
    resource: repo://src/kb/metron.py
  - id: openwiki-source-62f62d8cbeec8b6e7dafb6e8
    resource: repo://src/kb/transactions.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Stores, answers and corrections

## Answers

`ask` and `kb_answer` return a [`noesis-answer-v1`](../../contracts/noesis-answer-v1.md) plan. Every statement lists its
supporting and its contradicting citations. The engine compares words, so read an answer with these limits in mind:

- a citation proves where a sentence stood, not that it is true;
- `contradicted` means that conflicting evidence exists. Noesis does not decide who is right;
- word overlap is a guess about relevance.

## Changing knowledge

Source documents are never edited. Statements by people or agents go through a transaction:

1. **Preview** returns what would change and an `approval_hash`. The hash covers the plan and the current state of the
   namespace.
2. **Commit** needs that hash. If anything changed since, it fails with `stale_approval`. A batch with a conflict changes nothing.
3. **Rollback** adds a compensating change. The history stays.

## Memory

The memory ledger keeps two times for each fact: when it holds in the world, and when the ledger believed it. A correction
names the entry it replaces. The old entry gets an end and is otherwise left alone, so `as_of_ms` shows what the ledger held
at any moment.

An agent's token cannot write to the owner's memory directly. The batch needs a receipt that the Praxis host signed after a
verified run, or it goes to `quarantine:<namespace>` and waits.

## Changes and maintenance

- **Subscriptions and watches** look only at committed watermarks and send an event for each change. A cursor lets a client go
  on where it stopped.
- **Maintenance** runs jobs with fenced leases, so two workers cannot finish the same job.
- **Evidence bundles** contain what is needed to check an answer without the warehouse:
  [`noesis-evidence-bundle-v1`](../../contracts/noesis-evidence-bundle-v1.md).

## Tables from Metron

With `NOESIS_METRON_ROOT`, Noesis reads the tables that [Metron](https://github.com/KrasForge/Metron) publishes. It reads the
Parquet files where they are, compares their digests with the receipt, and writes nothing there.

---
type: guide
title: "Private files"
description: "How to index your own documents, which formats work offline, and when text would leave the machine."
tags: ["private-corpus", "privacy", "formats"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-2050e7c66fd41b127d3576d2
    resource: repo://scripts/private_corpus.py
  - id: openwiki-source-8c1adef789b2bf3c07fdd74d
    resource: repo://src/integrations/typesafe_jev.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Private files

```bash
python scripts/private_corpus.py --db data/private/noesis.duckdb ingest ~/Documents/notes report.pdf
python scripts/private_corpus.py --db data/private/noesis.duckdb query "What was decided about the launch?"
```

`--config` with a file like `config/private-sources.example.json` repeats the same list of paths. The domain `private` has no
feeds; only files that you ingest belong to it.

| Input | Offline | Note |
| --- | --- | --- |
| text, Markdown, HTML, CSV | yes | |
| mail (`.eml`, `.mbox`) | yes | attachments are not read |
| DOCX, PDF, EPUB | yes | better with `python-docx`, PyMuPDF or `ebooklib`; scans need Tesseract |
| audio, video | yes | needs ffmpeg and local Whisper weights |

## What stays on the machine

Everything, by default. Text leaves it only if **both** `NOESIS_JEV_ENABLED=true` and a key (`TYPESAFE_API_KEY` or
`NOESIS_JEV_API_KEY`) are set. Then the sentences to classify, and for frames the first 12,000 characters, go to
`api.typesafe.ai`. A key alone changes nothing about this.

## Encryption

The script lets only the owner read the database file. DuckDB itself does not encrypt here, and file permissions are not
encryption. Put the folder on an encrypted disk. To delete the corpus, stop Noesis and delete the database file and its WAL file;
backups are your own task.

# Cited building rules (`spatial_civic`)

A layout checker such as Chora needs a limit it can prove: which sentence, in which text, of which day.
This export writes such sentences as a `noesis-evidence-bundle-v1`, next to the documents they come from.

```bash
python -m src.evidence_bundle.spatial_civic OUT --as-of 2026-12-21
python scripts/evidence_bundle.py verify OUT/bundles/<bundle id>.json
```

- `OUT/bundles/<bundle id>.json` has one `evidence` object for each sentence: the quote, jurisdiction,
  edition, and a `locator` with the document ID, its SHA-256 and the character span.
- `OUT/documents/<sha256>.txt` is the text that the span counts in: the headings and paragraphs of the
  source, one per line, with white space collapsed.

The sentences are in `config/spatial_civic.json`. There are two, both from the US eCFR:

| ID | Text | States |
| --- | --- | --- |
| `us.ada.walking-surface.clear-width` | 36 CFR Part 1191, Appendix D, 403.5.1 | 915 mm |
| `us.osha.exit-access.width` | 29 CFR 1910.36(g)(2) | 71.1 cm |

A sentence that is not in the text of that day exactly once stops the export. Read the changed rule, then
update the entry by hand.

The export quotes a text. It does not say that the rule applies to a building, it leaves out the
exceptions that each entry names under `caveat`, and it makes no compliance decision. Texts of other
publishers, such as DIN, ISO or NFPA, are not included: check their licence before you add one.

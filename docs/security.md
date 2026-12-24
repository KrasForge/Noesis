---
type: concept
title: "Security and review gates"
description: "Which tools and data are switched off, why, what each switch changes, and what is never allowed."
tags: ["security", "osint", "privacy", "person-research", "access"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-2d0202926eb689e2e3b3cbf5
    resource: repo://src/config/env.py
  - id: openwiki-source-5a949ec337ebf9a1dce1b646
    resource: repo://src/kb/authored_reports.py
  - id: openwiki-source-7c0a4878802c3642fb75d658
    resource: repo://src/osint/gated.py
  - id: openwiki-source-d15ee58c5a065e2ad0a999d9
    resource: repo://src/osint/investigations.py
  - id: openwiki-source-2ec7ca72ba4fa8839f27696a
    resource: repo://src/osint/movements.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Security and review gates

Investigation tools read public documents that are already stored. They do not crawl, target or unmask anybody.

## Tools behind the gate

`NOESIS_OSINT_GATED_TOOLS` is off, and these tools are then not offered at all. Switching it on is a person's signature under the
analysis below.

| Tool | Danger | Limit in the code |
| --- | --- | --- |
| `geolocate_claims` | finding a person | only places of events in texts; a question about a person is refused |
| `narrative_coordination` | accusing sources | groups are marked "warrants review"; similarity can come from one agency report |
| `reverse_image_search` | unmasking a person by photo | only stored images; results wait for confirmation; no provider is built in |
| `geolocate_image`, `chronolocate_image` | reconstructing a routine | one image, never joined with others, never confirmed automatically |
| `reference_imagery` | watching a private place | only for a place already in review; no provider is built in |
| `movement_window`, `movement_calls` | tracking the user of an aircraft or ship | also needs `NOESIS_OSINT_MOVEMENTS`; one identifier and at most 92 days |

**Never, with any setting:** face recognition or identifying a person in a picture.

A new tool of this kind needs five things first: a purpose enforced in code, a threshold calibrated on labelled data, a source for
every line, a written analysis of misuse, and a person who decides.

## Data about people

`NOESIS_PERSON_RESEARCH` is off. Individual donors, court parties, ship and aircraft owners and similar are then stored without
names or refused. Switched on, a private local warehouse may hold them as published. Even then:

- home addresses and personal register numbers stay out;
- people who opted out of a register stay out;
- a movement question by a person's name is refused;
- matches between people stay proposals for review.

Records made in this mode are marked, and writing one with the switch off is refused. **Switching it off does not delete what is
stored.** You have to delete that yourself.

## Which sources may be used

- [Movements of ships and aircraft](../evidence/security/osint-movements-access.md): bounded samples only. No signal means no
  receiver, not that nothing moved.
- [Blockchain explorers](../evidence/security/onchain-source-access.md): facts from the ledger. An address is never tied to a person.
- **Passive DNS: no provider.** None of the five that were checked clearly allows its data to be stored and cited. Certificate
  logs and RDAP are used instead.

These decisions rest on published terms as read at the time. Check the current terms before you switch a source on.

## Access

HTTP needs a token and REST a login or key; see [MCP and REST](integration/mcp-and-api.md). A report that cites market data is not
exported if nobody can say whether it may leave. Report a vulnerability as [SECURITY.md](../SECURITY.md) says.

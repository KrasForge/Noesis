---
type: concept
title: "Intake modes and research"
description: "The ten information modes as stored sessions with a time budget, and how they lead into research projects and Modulo."
tags: ["intake", "research", "modulo", "sessions"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:39:36.679Z
sources:
  - id: openwiki-source-89557b8fde748d50c781e6d7
    resource: repo://src/kb/intake_modes.py
generated: { by: "claude-code", at: "2026-12-24T00:39:36.679Z" }
---

# Intake modes and research

The knowledge-engine server keeps a session for each piece of information work. A session records the mode, the time budget, the
state and references to sources. It is a workflow ledger and not a second store of evidence.

| Mode | Default minutes | Mode | Default minutes |
| --- | --- | --- | --- |
| Awareness | 15 | Creation | 120 |
| Exploration | 90 | Externalization | 60 |
| Deep Research | 120 | Internalization | 30 |
| Decision Support | 60 | Iteration | 45 |
| Problem-Solving | 45 | Maintenance | 45 |

Awareness is limited to 15 minutes, Exploration to 60–120 and Maintenance to 30–60.

## The way of a session

1. `route_intake_mode` asks a few questions in a fixed order. Something urgent or broken comes first. You can overrule it.
2. `preflight_intake_mode` says what is missing: rights, feeds, tools. `discover_intake_modes` is only a list and no such check.
3. `start_intake_mode` creates the session. To change the mode, start a new session with the old one as `origin`.
4. `command_intake_mode` pauses, resumes, attaches a reference or completes. A reference must name a version.
5. `export_intake_mode` and `export_modulo_intake_handoff` hand the result on.

Reading needs `knowledge:intake:read` and `namespace:<name>:read`; writing needs the matching `write` scopes. The owner is checked
on every call, so HTTP needs a token file with one entry per person.

## Deep Research

`start_intake_research_topic` creates the session and a research project together: questions, scope, budget and when it is done.
`save_intake_research_bundle` stores the synthesis. Its evidence cards hold exact quotes with their positions, checked against
the stored source. A claim with high confidence needs cards from two different hosts. The session can be completed only with a
current bundle that is ready; a caller cannot simply declare it done.

"Complete" means that the recorded steps are there. Whether the result is right or useful is still a judgement by people.

# Repository operating contract

This file applies to the complete Noesis repository.

- Read `README.md`, `CONTRIBUTING.md`, and the relevant architecture or contract
  document before changing a subsystem. Decisions in
  `docs/architecture/decisions.md` remain binding until superseded.
- Run `mise run check` before declaring a core change complete. Optional-model,
  live-provider, browser, and large integration matrices remain explicit extra
  acceptance gates; do not claim they ran when only the common gate ran.
- Preserve dirty worktrees, source corpora, annotations, provenance, claims, and
  user-authored research. Do not rewrite history, push, publish, deploy, ingest
  external material, restore, or delete persistent data unless authorized.
- Never commit secrets, credentials, source-access tokens, private documents, recovery
  material, or production databases. Use synthetic fixtures and documented
  variable names.
- Treat virtual environments, caches, coverage, model caches, local warehouses,
  indexes, logs, and generated exports as generated. Irreplaceable source and
  provenance are data, not disposable build output.
- Cited answers must remain traceable to retained sources. Degraded capability
  and partial coverage stay explicit rather than being reported as success.

<!-- OPENWIKI:START -->

## OpenWiki

This repository has a generated `docs/` evidence index. It is optional just-in-time context, not required startup reading.

- Do not enumerate, preload, or search wikis at task start. Use retrieval when the user asks for it, when unfamiliar architecture or dependency behavior materially affects the task, or when source inspection leaves an important uncertainty. Stop once the question is grounded.
- When those conditions apply and OpenWiki retrieval tools are available, use `openwiki_search` for just-in-time context and `openwiki_read` for the relevant complete sections. If search returns `workspace_required`, ask which listed workspace to use and retry with its ID.
- Use `openwiki_list_workspaces` or `openwiki_list_wikis` when workspace membership itself needs to be discovered.
- If the retrieval tools are unavailable, read `docs/quickstart.md` and follow its links to the relevant pages.
- Treat source code and tests as authoritative. A brief's unknowns and review items are verification gaps, not automatic requirements.
- Prefer the narrowest quiet validation that proves the changed behavior. Preserve complete failure output.

Use the repository's documented maintenance process to refresh generated pages after source changes. Check its configuration and completed runs before relying on automatic updates. Do not hand-edit generated OpenWiki pages unless explicitly asked; prefer updating source code/docs and letting OpenWiki regenerate.

<!-- OPENWIKI:END -->

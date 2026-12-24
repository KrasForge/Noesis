# Evidence

Audits and results that the code, the tests or the answers of the tools refer to. They were in `docs/` until December 2026 and
kept their path below it: `docs/roadmaps/x.md` is now `evidence/roadmaps/x.md`.

- `*source-audit.md`: which source may be used, under which licence and within which limits. Tests compare them with the code.
- `roadmaps/domain-coverage-program.md`, `roadmaps/source-depth-program.md`: the gaps in coverage. Tests compute them and fail if
  a table is wrong.
- `architecture/`: the pack compositions, checked by tests.
- `benchmark_results.json`, `subsystems/argument-mining-benchmarks.md`: written by `scripts/benchmark_models.py`.

A path that begins with `docs/` in the code, in a source list or in a record means the file at that place in commit
[`10108ddc`](https://github.com/KrasForge/Noesis/tree/10108ddc/docs), the last one with the old documents. Published source
lists are not rewritten, because a version that is installed must not change. The movement records also keep the old path of their
access decision, because their schema and stored records contain it.

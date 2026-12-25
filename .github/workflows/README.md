# GitHub Workflows

- `engine.yml`: Lint (`ruff`), strict type check (`mypy --strict src/noesis`), and offline tests (`pytest`) for the v2.1 Noesis evidence engine on Python 3.12 and 3.13.
- `image.yml`: Builds and signs the `noesis-engine` OCI image (`deploy/engine/Dockerfile`, port `:8100`) via `KrasForge/Oikos/.github/workflows/publish-image.yml`.

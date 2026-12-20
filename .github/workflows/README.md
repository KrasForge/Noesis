# Workflow inventory

Noesis keeps only runnable workflows in this directory. Superseded manual
copies and the old `disabled/` archive were removed in September 2026; Git
history remains the archive.

## Required product checks

- `unit-tests.yml`: pull-request and push gate for the lightweight capability
  plane, including KB, argument mining, ingestion, foundation KG, and MCP
  adapter contracts.
- `argument-model-benchmarks.yml`: sampled external benchmark gate on relevant
  pull requests, plus the pretrained comparison on Monday and on demand.
- `full-test-suite.yml`: weekly and manual full-dependency test run for test
  areas that are too expensive for the pull-request lane.
- `contracts-ci.yml`: schema compatibility checks.

## Operational workflows

- `test-news-api.yml`: API-key-backed News API integration check.

It needs repository secrets. The pipeline and infrastructure workflows moved with
their code to Metron and Oikos (see `docs/development/repository-split.md`).

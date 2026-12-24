# noesis-packs

59 subject areas for [Noesis](https://github.com/KrasForge/Noesis): elections, lobbying, vulnerabilities, labour statistics,
weather and more. Each one brings its sources, its tables and its MCP tools. They were part of Noesis until December
2026 and moved here so that Noesis itself stays small. Nothing was dropped.

An area is **available** once Noesis knows this folder, and **on** once you name it.

## Switch areas on

```bash
git clone https://github.com/KrasForge/noesis-packs
export NOESIS_PACKS_DIR=$PWD/noesis-packs
export NOESIS_AREAS=+elections,lobbying     # "+" adds to what is on anyway; "all" switches everything on
cd Noesis && python -m src.areas            # what is on and what is available
```

The `market` area has an MCP server of its own, `noesis-market`. Start it with
`PYTHONPATH=/path/to/Noesis python noesis-packs/tools/market_mcp/server.py` and the same two variables.

Restart the knowledge-engine server afterwards. Only the tools of the areas that are on are offered.

## Areas

| Field | Ids |
|---|---|
| Politics and law | `elections`, `lobbying`, `legislation`, `campaign-finance`, `sanctions`, `legal`, `federal-statutes`, `fact-checks`, `platform-transparency` |
| Economy | `market`, `economic-releases`, `bafin-notices`, `labour`, `housing`, `trade`, `business`, `tax`, `wealth`, `society-income`, `social-protection`, `public-finance`, `real-estate`, `tourism`, `logistics`, `extractives`, `procurement`, `funding`, `development-finance` |
| Technology and science | `vulnerabilities`, `oss-ecosystems`, `ai-models`, `internet-infrastructure`, `patents`, `standards`, `mathematics`, `materials`, `life-sciences`, `research-entities`, `astronomy`, `astronomy-registration`, `linguistics`, `education-statistics` |
| Health and products | `clinical`, `products`, `substances` |
| Environment and world | `environment`, `weather`, `hazards`, `energy`, `waste`, `agrifood`, `fisheries`, `humanitarian`, `infrastructure`, `transit`, `demographics`, `engineering-safety` |
| Culture | `cultural`, `sports` |

## Which sources really work

The tests replay authored files, so they cannot notice that a publisher moved or changed its file.
`scripts/live_check.py` loads the real ones; [docs/live-status.md](docs/live-status.md) has the last result. **Treat every
area that is not in that table as untested.**

```bash
NOESIS_PACKS_DIR=$PWD NOESIS_AREAS=+elections,lobbying PYTHONPATH=../Noesis \
    python scripts/live_check.py --database /tmp/politics.duckdb
```

## Layout

The folders mirror Noesis, so a module keeps its import name (`src.kb.elections`).

| Path | Content |
|---|---|
| `areas/<area>/` | tables that [Metron](https://github.com/KrasForge/Metron) builds, as TOML and SQL: `metron --packs . build` |
| `areas/<area>/pack.toml` | the area for the v2.1 engine: tier, tables, statistics; `NOESIS_AREAS` switches it on there too |
| `pack-lock.toml` | the accepted version of each pack; `noesis engine lock-packs .` after a change |
| `areas.json` | the areas: tools, scopes and stores of each |
| `src/ingestion/` | connectors |
| `src/kb/` | tables, queries, matching, monitoring |
| `tools/knowledge_engine_mcp/` | MCP tools |
| `live/selections.json` | real identifiers and years for the live check |

The source lists (`config/source_packs/`), the record schemas (`contracts/`) and the bundle descriptions (`packs/`)
are in Noesis, and so are the licence audits (`evidence/`).

## Test

The tests need both repositories in one tree:

```bash
python scripts/merged_checkout.py ../Noesis build/merged
cd build/merged && python -m pytest tests/unit/domains/test_lobbying_sources.py
```

## More

[docs/quickstart.md](docs/quickstart.md) is the start of the wiki: how an area is built, how to add a source, testing.

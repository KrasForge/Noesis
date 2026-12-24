---
type: reference
title: "Which sources work"
description: "The last check against the real publishers: working sources per area, missing keys, and sources that were removed or renamed."
tags: ["live-status", "sources", "api-keys"]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:40:53.151Z
sources:
  - id: openwiki-source-b113739d9008f05bfcaca28d
    resource: repo://scripts/live_check.py
generated: { by: "claude-code", at: "2026-12-24T00:40:53.151Z" }
---

# Which sources work

Checked on 22 and 23 December 2026 with the selections in `live/selections.json`. "Works" means that the real file was fetched,
read and stored.

**280 of 340 sources work. The other 60 need a key or a setting.** `patents` is the only area without a working source.
Another 39 sources belong to Noesis itself and are not counted here.

Three of them (`ilostat-labour-indicators`, `ilo-social-protection-coverage`, `eea-wise-wfd-status`) worked on 22 December and
got no answer on the 23rd, because the servers of the ILO and the EEA refused every request.

These figures were compared with the publisher's own: the Berlin result of September 2026, the 2025 Bundestag result, the number
of registered lobbyists, Google's declared EU lobbying costs and the number of entries in the CISA list.

## By area

The number after a key says how many sources need it.

| Area | Work | Need a key or setting |
| --- | --- | --- |
| `agrifood` | 3 | `NOESIS_FAS_API_KEY` (1), `NOESIS_NASS_API_KEY` (1) |
| `ai-models` | 3 | – |
| `astronomy` | 14 | – |
| `astronomy-registration` | 3 | `NOESIS_ESA_DISCOS_TOKEN` (2) |
| `bafin-notices` | 5 | – |
| `business` | 3 | – |
| `campaign-finance` | 2 | `NOESIS_OPENFEC_API_KEY` (6) |
| `clinical` | 23 | `NOESIS_DESTATIS_GENESIS_TOKEN` (1) |
| `companies` | 2 | – |
| `cultural` | 7 | `NOESIS_DDB_API_KEY` (1), `NOESIS_EUROPEANA_API_KEY` (1) |
| `demographics` | 3 | `NOESIS_DESTATIS_GENESIS_TOKEN` (1), `NOESIS_IOM_DTM_KEY` (1) |
| `development-finance` | 1 | – |
| `education-statistics` | 4 | – |
| `elections` | 4 | – |
| `energy` | 2 | `NOESIS_EIA_API_KEY` (4), `NOESIS_EMBER_API_KEY` (3), `NOESIS_ENTSOE_SECURITY_TOKEN` (1) |
| `engineering-safety` | 9 | – |
| `environment` | 11 | `NOESIS_ENTSOE_SECURITY_TOKEN` (1), `NOESIS_IUCN_API_TOKEN` (1), `NOESIS_OPENAQ_API_KEY` (1) |
| `extractives` | 3 | – |
| `fact-checks` | 2 | `NOESIS_GOOGLE_FACTCHECK_API_KEY` (1) |
| `fisheries` | 5 | `NOESIS_GFW_API_TOKEN` (1) |
| `hazards` | 5 | `NOESIS_GLOFAS_TOKEN` (1) |
| `housing` | 5 | `NOESIS_DESTATIS_GENESIS_TOKEN` (1) |
| `humanitarian` | 5 | `NOESIS_ACLED_ACCESS_TOKEN` (1) |
| `infrastructure` | 9 | – |
| `internet-infrastructure` | 5 | – |
| `labour` | 3 | `NOESIS_BLS_KEY` (1) |
| `legal` | 17 | `NOESIS_COURTLISTENER_API_TOKEN` (2), `NOESIS_FBI_CDE_API_KEY` (1), `NOESIS_SEC_USER_AGENT` (1) |
| `legislation` | 6 | `NOESIS_CONGRESS_GOV_API_KEY` (2), `NOESIS_GOVINFO_API_KEY` (1) |
| `life-sciences` | 5 | – |
| `linguistics` | 6 | – |
| `lobbying` | 4 | – |
| `logistics` | 4 | – |
| `market` | 5 | – |
| `materials` | 4 | `NOESIS_MATERIALS_PROJECT_API_KEY` (1) |
| `mathematics` | 4 | – |
| `oss-ecosystems` | 7 | – |
| `ownership` | 3 | `NOESIS_COMPANIES_HOUSE_API_KEY` (2), `NOESIS_OPENCORPORATES_API_KEY` (1), `NOESIS_SEC_CONTACT` (2) |
| `patents` | 0 | `NOESIS_EPO_OPS_CREDENTIALS` (1) |
| `platform-transparency` | 1 | `NOESIS_LUMEN_API_TOKEN` (1), `NOESIS_META_AD_LIBRARY_TOKEN` (1) |
| `procurement` | 3 | `NOESIS_SAM_API_KEY` (1) |
| `products` | 8 | `NOESIS_EPREL_API_KEY` (3), `NOESIS_FDC_API_KEY` (1) |
| `public-finance` | 4 | – |
| `real-estate` | 6 | – |
| `research-entities` | 3 | `NOESIS_ORCID_PUBLIC_TOKEN` (1) |
| `sanctions` | 4 | – |
| `social-protection` | 3 | – |
| `society-income` | 4 | – |
| `sports` | 2 | `NOESIS_FOOTBALL_DATA_API_KEY` (3) |
| `standards` | 1 | – |
| `substances` | 1 | `NOESIS_COMPTOX_API_KEY` (1) |
| `tax` | 4 | – |
| `tourism` | 2 | – |
| `trade` | 2 | `NOESIS_COMTRADE_KEY` (1) |
| `transit` | 1 | – |
| `vulnerabilities` | 9 | – |
| `waste` | 3 | – |
| `wealth` | 4 | `NOESIS_WID_API_KEY` (1) |
| `weather` | 9 | – |

## German and EU law

Checked again on 24 December 2026: all 13 sources of German, EU and treaty law that need no key work.

- `bgbl-federal-promulgations` reads the 20 newest acts of the Federal Law Gazette and keeps those that change one of the 11
  selected laws. It needs PyMuPDF. The publisher leaves a request unanswered now and then, so it is asked again after 20 seconds.
  For each of the 11 laws, the latest change named by gesetze-im-internet.de was found.
- `ris-federal-statute-versions` returns 4 of the 11 laws: AktG, GmbHG, VwGO and VwVfG. The federal portal is a test version and
  does not have the other seven among its 5,468 laws. `gii-federal-statutes` has the current text of all 11.
- Berlin has no source, because the publisher's robots.txt excludes it.

## Renamed on 23 December 2026

The old names said something else than what the source holds.

| Old | New | Content |
| --- | --- | --- |
| `us-senate-roll-calls` | `us-house-roll-calls` | votes of the US House |
| `insurer-sfcr-allianz` | `insurer-sfcr-munich-re` | solvency reports of Munich Re |
| `infrastructure-gem-lng-terminals-us` | `infrastructure-gem-lng-terminals-de` | LNG terminals in Germany |
| `aerospace-reentries` | `gcat-reentries` | re-entries from the GCAT catalogue |
| `gb-electoral-commission-ge-results` | `uk-parliament-ge-results` | general election results of the UK Parliament |

## Removed on 23 December 2026

The readers are still in the code, so a source can come back.

| Source | Why |
| --- | --- |
| `ctgov-trial-history`, `coe-treaty-office`, `ep-mep-meetings`, `uk-consultant-lobbyists`, `us-ftc-cases`, `us-doj-atr-cases`, `echa-clp-classifications`, `echa-reach-lists` | the publisher refuses automated requests |
| `berlin-law-publications` | excluded by the publisher's robots.txt |
| `eter-institution-statistics` | needs an account |
| `open-ownership-bods`, `open-ownership-bods-dk`, `open-ownership-bods-sk`, `google-political-ads` | larger than the limit of 250 MB |
| `eu-state-aid-tam` | only a form for people, and a file of 720 MB |
| `medicines-fda-dsc` | the FDA removed the pages |
| `sackmann-atp-matches`, `sackmann-wta-matches` | the repository is gone |
| `bmecat-capatronic-mlcc`, `bmecat-voltaria-mlcc` | the suppliers were invented |
| `ciqual-composition` | the archive is closed until 4 January 2027 |
| `eea-industry-berlin`, `eea-industry-waste-transfers` | the EEA service was down in every check; it may come back |

## Check again

```bash
NOESIS_PACKS_DIR=$PWD NOESIS_AREAS=+elections,lobbying PYTHONPATH=../Noesis \
    python scripts/live_check.py --database /tmp/politics.duckdb
```

The database must be a new file. `--source ID` checks a single source. This makes real requests, so check only the areas you
need. Then update this page.

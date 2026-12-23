# Which sources work

Checked on 22 and 23 December 2026 with the selections in `live/selections.json`. "Works" means that the real file was
fetched, read and stored.

**182 of 363 sources work**, 59 need a key, 122 do not work. 55 of 58 areas have at least one working
source. Without one: `astronomy-registration`, `patents`, `platform-transparency`.

39 more sources belong to the Noesis engine and not to an area. They are not part of this check.

Checked against the publisher's own figures: the Berlin result of September 2026, the 2025 Bundestag result, the number
of registered lobbyists, Google's declared EU lobbying costs, and the number of entries in the CISA list.

## agrifood

| Source | Records | Result |
|---|---|---|
| `agri-food-portal-cereal-prices` | 23 | works |
| `eurostat-agri-crops-prices` | 14 | works |
| `faostat-qcl-pp-fbs` | – | does not work: the publisher asks for an account |
| `fas-psd-balances` | – | needs a key: `NOESIS_FAS_API_KEY` |
| `nass-quickstats-crops` | – | needs a key: `NOESIS_NASS_API_KEY` |

## ai-models

| Source | Records | Result |
|---|---|---|
| `epoch-ai` | 4 | works |
| `huggingface-hub` | 2 | works |
| `openml` | 103 | works |

## astronomy

| Source | Records | Result |
|---|---|---|
| `celestrak-satcat` | – | does not work: the publisher refuses automated requests |
| `exoplanet-archive-koi` | 1 | works |
| `exoplanet-archive-ps` | 82 | works |
| `exoplanet-archive-pscomppars` | 24 | works |
| `exoplanet-archive-removed` | – | does not work: the address or the parameters have changed |
| `exoplanet-archive-toi` | 5 | works |
| `gcat-launch-log` | 602 | works |
| `gcat-organizations` | 5 | works |
| `gcat-satellite-catalog` | 2,665 | works |
| `jpl-sbdb-solutions` | 8 | works |
| `jpl-sentry-listings` | 3 | works |
| `mpc-designation-identifier` | 4 | works |
| `mpc-mpcorb-nea` | 4 | works |
| `noaa-swpc-alerts` | 42 | works |

## astronomy-registration

| Source | Records | Result |
|---|---|---|
| `aerospace-reentries` | – | does not work: the publisher refuses automated requests |
| `esa-discos-objects` | – | needs a key: `NOESIS_ESA_DISCOS_TOKEN` |
| `esa-discos-reentries` | – | needs a key: `NOESIS_ESA_DISCOS_TOKEN` |
| `unoosa-online-index` | – | does not work: the address or the parameters have changed |
| `unoosa-registration-documents` | – | does not work: the address or the parameters have changed |

## bafin-notices

| Source | Records | Result |
|---|---|---|
| `bafin-company-database` | – | does not work: the answer is larger than the set limit |
| `bafin-managers-transactions` | – | does not work: the format has changed or differs from what the reader expects |
| `bafin-voting-rights` | – | does not work: the format has changed or differs from what the reader expects |
| `bafin-warnings-measures` | 30 | works |
| `bundesanzeiger-net-short-positions` | – | does not work: the format has changed or differs from what the reader expects |

## business

| Source | Records | Result |
|---|---|---|
| `eurostat-business-demography` | 3 | works |
| `eurostat-sts` | 4 | works |
| `us-census-cbp` | – | does not work: the format has changed or differs from what the reader expects |

## campaign-finance

| Source | Records | Result |
|---|---|---|
| `uk-ec-donations` | 246 | works |
| `uk-ec-spending` | – | does not work: the export ignores the party and period, and all entries are more than the area takes |
| `us-fec-candidates` | – | needs a key: `NOESIS_OPENFEC_API_KEY` |
| `us-fec-committees` | – | needs a key: `NOESIS_OPENFEC_API_KEY` |
| `us-fec-filings` | – | needs a key: `NOESIS_OPENFEC_API_KEY` |
| `us-fec-schedule-a` | – | needs a key: `NOESIS_OPENFEC_API_KEY` |
| `us-fec-schedule-b` | – | needs a key: `NOESIS_OPENFEC_API_KEY` |
| `us-fec-schedule-e` | – | needs a key: `NOESIS_OPENFEC_API_KEY` |

## clinical

| Source | Records | Result |
|---|---|---|
| `clinical-devices-accessgudid` | 1 | works |
| `clinical-devices-eudamed-actors` | – | does not work: the format has changed or differs from what the reader expects |
| `clinical-devices-eudamed-certificates` | – | does not work: the format has changed or differs from what the reader expects |
| `clinical-devices-eudamed-devices` | – | does not work: the format has changed or differs from what the reader expects |
| `clinical-devices-openfda-510k` | 2 | works |
| `clinical-devices-openfda-classification` | 2 | works |
| `clinical-devices-openfda-maude` | – | does not work: the answer is larger than the set limit |
| `clinical-devices-openfda-pma` | 18 | works |
| `clinical-devices-openfda-recalls` | 2 | works |
| `ctgov-question-search` | 20 | works |
| `ctgov-trial-history` | – | does not work: the publisher refuses automated requests |
| `ctis-trials` | 1 | works |
| `destatis-todesursachen-tuberkulose` | – | needs a key: `NOESIS_DESTATIS_GENESIS_TOKEN` |
| `ema-medicines` | 1 | works |
| `euctr-trials` | 1 | works |
| `eurostat-causes-of-death-tuberculosis` | 1 | works |
| `eurostat-health-care-resources` | 5 | works |
| `medicines-dailymed-spl` | 1 | works |
| `medicines-drugsfda-submissions` | – | does not work: the reader finds nothing in the answer |
| `medicines-ema-epar` | – | does not work: needs the PDF library, which this machine lacks |
| `medicines-fda-dsc` | – | does not work: the reader finds nothing in the answer |
| `oecd-health-statistics` | 2 | works |
| `openfda-products` | 1 | works |
| `rki-tuberkulose-meldedaten` | – | does not work: the address or the parameters have changed |
| `who-gho-health-capacity` | 195 | works |
| `who-gho-tuberculosis` | – | does not work: unit 'per 100 000 population per year' is not a declared surveillance unit |

## companies

| Source | Records | Result |
|---|---|---|
| `gleif-lei` | 9 | works |
| `gleif-level2` | 9 | works |

## cultural

| Source | Records | Result |
|---|---|---|
| `ddb-berlin-photographs` | – | needs a key: `NOESIS_DDB_API_KEY` |
| `dnb-catalogue-media` | 1 | works |
| `dnb-gnd-media` | 1 | works |
| `europeana-berlin-images` | – | needs a key: `NOESIS_EUROPEANA_API_KEY` |
| `loc-catalogue-media` | – | does not work: the format has changed or differs from what the reader expects |
| `loc-lcnaf-media` | 1 | works |
| `musicbrainz-media` | 1 | works |
| `openlibrary-media` | 4 | works |
| `wikidata-media` | 2 | works |

## demographics

| Source | Records | Result |
|---|---|---|
| `destatis-genesis-population-migration` | – | needs a key: `NOESIS_DESTATIS_GENESIS_TOKEN` |
| `eurostat-demography-migration` | 5 | works |
| `iom-dtm-idps` | – | needs a key: `NOESIS_IOM_DTM_KEY` |
| `statistik-bb-bezirke` | – | does not work: the format has changed or differs from what the reader expects |
| `unhcr-refugee-data-finder` | 2 | works |

## development-finance

| Source | Records | Result |
|---|---|---|
| `oecd-crs-development-finance` | 2 | works |

## education-statistics

| Source | Records | Result |
|---|---|---|
| `eter-institution-statistics` | – | does not work: the publisher moved the file to another address |
| `eurostat-rd-statistics` | 4 | works |
| `ipeds-institution-statistics` | 9 | works |
| `oecd-eag-education-indicators` | – | does not work: the publisher refuses automated requests |
| `unesco-uis-education-indicators` | 3 | works |

## elections

| Source | Records | Result |
|---|---|---|
| `de-berlin-agh-results` | 182 | works |
| `de-bundeswahlleiterin-btw-results` | 632 | works |
| `gb-electoral-commission-ge-results` | – | does not work: the address or the parameters have changed |
| `us-mit-election-lab-countypres` | – | does not work: the publisher moved the file to another address |

## energy

| Source | Records | Result |
|---|---|---|
| `energy-charts-public-power-de` | 17 | works |
| `energy-eia-capacity-plants` | – | needs a key: `NOESIS_EIA_API_KEY` |
| `energy-eia-demand-ciso` | – | needs a key: `NOESIS_EIA_API_KEY` |
| `energy-eia-fuel-type-ciso` | – | needs a key: `NOESIS_EIA_API_KEY` |
| `energy-eia-interchange-ciso` | – | needs a key: `NOESIS_EIA_API_KEY` |
| `energy-ember-capacity-deu` | – | needs a key: `NOESIS_EMBER_API_KEY` |
| `energy-ember-demand-deu` | – | needs a key: `NOESIS_EMBER_API_KEY` |
| `energy-ember-generation-deu` | – | needs a key: `NOESIS_EMBER_API_KEY` |
| `energy-entsoe-de-lu` | – | needs a key: `NOESIS_ENTSOE_SECURITY_TOKEN` |
| `energy-eurostat-balances` | 4 | works |

## engineering-safety

| Source | Records | Result |
|---|---|---|
| `bea-reports` | 1 | works |
| `bfu-reports` | – | does not work: the publisher's server gave no answer that day |
| `csb-investigations` | 2 | works |
| `easa-airworthiness-directives` | – | does not work: the format has changed or differs from what the reader expects |
| `faa-airworthiness-directives` | – | does not work: the reader finds nothing in the answer |
| `nhtsa-complaints` | 40 | works |
| `nhtsa-odi-investigations` | – | does not work: the reader finds nothing in the answer |
| `ntsb-investigations` | – | does not work: the reader finds nothing in the answer |
| `phmsa-hazardous-liquid-incidents` | – | does not work: the reader finds nothing in the answer |

## environment

| Source | Records | Result |
|---|---|---|
| `col-checklist-releases` | 2 | works |
| `dwd-berlin-alexanderplatz` | – | does not work: the answer took too long |
| `eea-industry-berlin` | – | does not work: the publisher's server gave no answer that day |
| `eea-wise-wfd-status` | – | does not work: the publisher's server gave no answer that day |
| `entsoe-de-lu` | – | needs a key: `NOESIS_ENTSOE_SECURITY_TOKEN` |
| `eu-ets-berlin` | – | does not work: the address or the parameters have changed |
| `gbif-species-occurrences` | 44 | works |
| `iucn-red-list-reference` | – | needs a key: `NOESIS_IUCN_API_TOKEN` |
| `open-meteo-archive-berlin` | 2 | works |
| `open-meteo-forecast-berlin` | 2 | works |
| `openaq-berlin-mitte` | – | needs a key: `NOESIS_OPENAQ_API_KEY` |
| `pegelonline-stations-levels` | 29 | works |
| `smard-de` | 2 | works |
| `uba-berlin` | – | does not work: the publisher moved the file to another address |
| `usgs-water-data` | 8 | works |

## extractives

| Source | Records | Result |
|---|---|---|
| `bgs-world-mineral-statistics` | – | does not work: the address or the parameters have changed |
| `eiti-summary-data` | – | does not work: the format has changed or differs from what the reader expects |
| `usgs-mineral-commodity-summaries` | 58 | works |

## fact-checks

| Source | Records | Result |
|---|---|---|
| `news-fact-checks-datacommons` | 162 | works |
| `news-fact-checks-google` | – | needs a key: `NOESIS_GOOGLE_FACTCHECK_API_KEY` |
| `news-fact-checks-ifcn` | – | does not work: the format has changed or differs from what the reader expects |

## fisheries

| Source | Records | Result |
|---|---|---|
| `combined-iuu-vessel-list` | – | does not work: the format has changed or differs from what the reader expects |
| `fao-fishstat-capture` | 20 | works |
| `gfw-vessels-effort` | – | needs a key: `NOESIS_GFW_API_TOKEN` |
| `iccat-vessel-lists` | – | does not work: the format has changed or differs from what the reader expects |
| `iotc-vessel-lists` | – | does not work: the reader finds nothing in the answer |
| `wcpfc-vessel-lists` | – | does not work: the reader finds nothing in the answer |

## hazards

| Source | Records | Result |
|---|---|---|
| `effis-burnt-areas` | – | does not work: the publisher's server gave no answer that day |
| `emsc-earthquakes` | 4 | works |
| `gdacs-events` | 72 | works |
| `glofas-notifications` | – | needs a key: `NOESIS_GLOFAS_TOKEN` |
| `nhc-advisories` | 8 | works |
| `usgs-earthquakes` | 4 | works |

## housing

| Source | Records | Result |
|---|---|---|
| `berlin-bebauungsplaene` | 2,852 | works |
| `berlin-boris-bodenrichtwerte` | 1,623 | works |
| `berlin-mietspiegel` | – | does not work: the publisher moved the file to another address |
| `berlin-wohnlagen` | 1,000 | works |
| `destatis-genesis-bautaetigkeit` | – | needs a key: `NOESIS_DESTATIS_GENESIS_TOKEN` |
| `statistik-bb-bautaetigkeit` | – | does not work: the format has changed or differs from what the reader expects |

## humanitarian

| Source | Records | Result |
|---|---|---|
| `acled-events` | – | needs a key: `NOESIS_ACLED_ACCESS_TOKEN` |
| `hdx-sdn-datasets` | 25 | works |
| `reliefweb-disasters-sdn` | – | does not work: the publisher refuses automated requests |
| `reliefweb-reports-sdn` | – | does not work: the address or the parameters have changed |
| `ucdp-candidate-sdn` | – | does not work: the publisher asks for an account |
| `ucdp-ged-sdn` | – | does not work: the publisher asks for an account |

## infrastructure

| Source | Records | Result |
|---|---|---|
| `infrastructure-eia-gas-pipelines-gulf` | 200 | works |
| `infrastructure-eia-lng-terminals-gulf` | – | does not work: the address or the parameters have changed |
| `infrastructure-eia-power-plants-socal` | 200 | works |
| `infrastructure-entsog-de-points` | – | does not work: the address or the parameters have changed |
| `infrastructure-gem-coal-plants-de` | – | does not work: the address or the parameters have changed |
| `infrastructure-gem-gas-pipelines-de` | – | does not work: the address or the parameters have changed |
| `infrastructure-gem-lng-terminals-us` | – | does not work: the address or the parameters have changed |
| `infrastructure-gppd-deu` | 200 | works |
| `infrastructure-osm-lusatia` | 200 | works |

## internet-infrastructure

| Source | Records | Result |
|---|---|---|
| `crtsh-certificates` | – | does not work: the site was down on 22 and 23 December |
| `ct-log-list` | 90 | works |
| `peeringdb-network` | 10 | works |
| `rdap-registrations` | 3 | works |
| `ripestat-routing` | 6 | works |

## labour

| Source | Records | Result |
|---|---|---|
| `bls-public-data-api` | – | needs a key: `NOESIS_BLS_KEY` |
| `eurostat-lfs-labour` | 5 | works |
| `ilostat-labour-indicators` | 6 | works |
| `oecd-labour-statistics` | 4 | works |

## legal

| Source | Records | Result |
|---|---|---|
| `berlin-law-publications` | – | does not work: Start tag expected, '<' not found, line 1, column 1 (<string>, line 1) |
| `bgbl-federal-promulgations` | – | does not work: the reader finds nothing in the answer |
| `cellar-c362-14-deu` | 4 | works |
| `cellar-dual-use-2021-821` | 12 | works |
| `cellar-gdpr-deu` | 4 | works |
| `cellar-gdpr-eng` | 4 | works |
| `cellar-product-safety-acts-eng` | 6 | works |
| `cellar-sanctions-acts-eng` | 7 | works |
| `coe-treaty-office` | – | does not work: the publisher refuses automated requests |
| `courtlistener-dockets` | – | needs a key: `NOESIS_COURTLISTENER_API_TOKEN` |
| `courtlistener-opinions` | – | needs a key: `NOESIS_COURTLISTENER_API_TOKEN` |
| `edpb-art60-final-decisions` | – | does not work: the register no longer has a page per decision |
| `epa-echo-enforcement-cases` | – | does not work: the answer took too long |
| `eu-cellar-agreements` | – | does not work: the publisher's server gave no answer that day |
| `eurostat-crime-iccs` | – | does not work: the address or the parameters have changed |
| `fbi-cde-summarized` | – | needs a key: `NOESIS_FBI_CDE_API_KEY` |
| `fca-final-notices` | – | does not work: needs the PDF library, which this machine lacks |
| `gii-federal-statutes` | 11 | works |
| `police-uk-street-crime` | 1 | works |
| `rii-federal-decisions` | 6 | works |
| `ris-federal-statute-versions` | – | does not work: the reader finds nothing in the answer |
| `sec-enforcement-releases` | – | does not work: the SEC asks for a name and contact address first (`NOESIS_SEC_USER_AGENT`) |
| `untc-treaty-status` | – | does not work: the format has changed or differs from what the reader expects |

## legislation

| Source | Records | Result |
|---|---|---|
| `uk-commons-divisions` | 1 | works |
| `uk-hansard-debates` | 1 | works |
| `uk-lords-divisions` | 1 | works |
| `uk-parliament-bills` | 3 | works |
| `us-congress-gov-bills` | – | needs a key: `NOESIS_CONGRESS_GOV_API_KEY` |
| `us-congress-gov-house-votes` | – | needs a key: `NOESIS_CONGRESS_GOV_API_KEY` |
| `us-govinfo-bills` | – | needs a key: `NOESIS_GOVINFO_API_KEY` |
| `us-govinfo-billstatus` | 1 | works |
| `us-senate-roll-calls` | – | does not work: the publisher refuses automated requests |

## life-sciences

| Source | Records | Result |
|---|---|---|
| `chembl-lifesci-bioactivity` | 3 | works |
| `ncbi-gene-lifesci` | 3 | works |
| `ncbi-taxonomy-lifesci` | 4 | works |
| `rcsb-pdb-lifesci-structures` | 3 | works |
| `uniprot-lifesci-proteins` | 2 | works |

## linguistics

| Source | Records | Result |
|---|---|---|
| `cldr-json` | 8 | works |
| `glottolog-cldf` | 13 | works |
| `kaikki-wiktextract` | 53 | works |
| `sil-iso639-3` | 3 | works |
| `wals-cldf` | 13 | works |
| `wikidata-lexemes` | 42 | works |

## lobbying

| Source | Records | Result |
|---|---|---|
| `de-lobbyregister` | 7,067 | works |
| `ec-meetings` | 19,704 | works |
| `ep-mep-meetings` | – | does not work: the publisher refuses automated requests |
| `eu-transparency-register` | 18,286 | works |
| `uk-consultant-lobbyists` | – | does not work: the publisher refuses automated requests |
| `us-senate-lda` | 19 | works |

## logistics

| Source | Records | Result |
|---|---|---|
| `bls-ppi-deep-sea-freight` | 1 | works |
| `eurostat-maritime-transport` | 5 | works |
| `unctadstat-maritime-series` | – | does not work: the address or the parameters have changed |
| `unece-unlocode-ports` | – | does not work: the publisher refuses automated requests |

## market

| Source | Records | Result |
|---|---|---|
| `eiopa-insurance-statistics` | – | does not work: the publisher's server gave no answer that day |
| `florida-oir-catastrophe-claims` | – | does not work: the publisher moved the file to another address |
| `insurer-sfcr-allianz` | – | does not work: the address or the parameters have changed |
| `naic-market-share-reports` | – | does not work: the address or the parameters have changed |
| `noaa-ncei-billion-dollar-disasters` | 4 | works |

## materials

| Source | Records | Result |
|---|---|---|
| `cod-titanium-oxide-structures` | 39 | works |
| `jarvis-dft-3d-snapshot` | – | does not work: the format has changed or differs from what the reader expects |
| `materials-project-ti-al-oxides` | – | needs a key: `NOESIS_MATERIALS_PROJECT_API_KEY` |
| `nist-webbook-titanium-oxide` | 1 | works |
| `oqmd-ti-al-oxides` | 50 | works |

## mathematics

| Source | Records | Result |
|---|---|---|
| `afp-zeckendorf` | 1 | works |
| `mathlib4-fib` | 2 | works |
| `oeis-sequences` | 2 | works |
| `zbmath-open` | – | does not work: the publisher's server gave no answer that day |

## oss-ecosystems

| Source | Records | Result |
|---|---|---|
| `crates-io` | 152 | works |
| `deps-dev-npm` | 10 | works |
| `maven-central` | – | does not work: the search server did not answer on 23 December |
| `npm-registry` | 70 | works |
| `pypi-json` | 218 | works |
| `software-heritage` | – | does not work: needs a repository link from another source first |
| `spdx-license-list` | 1 | works |

## ownership

| Source | Records | Result |
|---|---|---|
| `companies-house` | – | needs a key: `NOESIS_COMPANIES_HOUSE_API_KEY` |
| `companies-house-roe` | – | needs a key: `NOESIS_COMPANIES_HOUSE_API_KEY` |
| `ec-competition-cases` | – | does not work: the format has changed or differs from what the reader expects |
| `eu-state-aid-tam` | – | does not work: the address or the parameters have changed |
| `icij-offshore-leaks` | – | does not work: acquire it with the bulk runner (icij-offshore-leaks) and project it with project_bulk_sub |
| `open-ownership-bods` | – | does not work: the format has changed or differs from what the reader expects |
| `open-ownership-bods-dk` | – | does not work: the format has changed or differs from what the reader expects |
| `open-ownership-bods-sk` | – | does not work: the format has changed or differs from what the reader expects |
| `opencorporates-companies` | – | needs a key: `NOESIS_OPENCORPORATES_API_KEY` |
| `sec-edgar-holdings` | – | needs a key: `NOESIS_SEC_CONTACT` |
| `sec-edgar-ownership` | – | needs a key: `NOESIS_SEC_CONTACT` |
| `uk-cma-cases` | 8 | works |
| `us-doj-atr-cases` | – | does not work: the format has changed or differs from what the reader expects |
| `us-ftc-cases` | – | does not work: the address or the parameters have changed |

## patents

| Source | Records | Result |
|---|---|---|
| `epo-ops-patents` | – | needs a key: `NOESIS_EPO_OPS_CREDENTIALS` |

## platform-transparency

| Source | Records | Result |
|---|---|---|
| `dsa-sor-dumps` | – | does not work: the publisher refuses automated requests |
| `google-political-ads` | – | does not work: the file (316 MB) is larger than the engine's 250 MB limit |
| `lumen-notices` | – | needs a key: `NOESIS_LUMEN_API_TOKEN` |
| `meta-ad-library-political` | – | needs a key: `NOESIS_META_AD_LIBRARY_TOKEN` |

## procurement

| Source | Records | Result |
|---|---|---|
| `sam-opportunities` | – | needs a key: `NOESIS_SAM_API_KEY` |
| `ted-notices` | 250 | works |
| `uk-contracts-finder-ocds` | 500 | works |
| `uk-fts-ocds` | 11 | works |

## products

| Source | Records | Result |
|---|---|---|
| `bmecat-capatronic-mlcc` | – | does not work: the supplier is invented |
| `bmecat-voltaria-mlcc` | – | does not work: the supplier is invented |
| `ciqual-composition` | – | does not work: the reader finds nothing in the answer |
| `cpsc-recalls` | 2 | works |
| `eprel-displays` | – | needs a key: `NOESIS_EPREL_API_KEY` |
| `eprel-refrigerating-appliances` | – | needs a key: `NOESIS_EPREL_API_KEY` |
| `eprel-washing-machines` | – | needs a key: `NOESIS_EPREL_API_KEY` |
| `fdc-foods` | – | needs a key: `NOESIS_FDC_API_KEY` |
| `icecat-displays` | 1 | works |
| `icecat-refrigerating-appliances` | – | does not work: the address or the parameters have changed |
| `icecat-washing-machines` | – | does not work: the reader finds nothing in the answer |
| `nhtsa-recalls` | 1 | works |
| `off-food-products` | 2 | works |
| `rasff-notifications` | – | does not work: the reader finds nothing in the answer |
| `safety-gate-alerts` | – | does not work: the format has changed or differs from what the reader expects |

## public-finance

| Source | Records | Result |
|---|---|---|
| `berlin-haushalt` | – | does not work: the address or the parameters have changed |
| `bundeshaushalt-open-data` | – | does not work: the address or the parameters have changed |
| `eu-financial-transparency-system` | – | does not work: the answer is larger than the set limit |
| `eurostat-government-finance` | 1 | works |

## real-estate

| Source | Records | Result |
|---|---|---|
| `dvf-geolocalisees` | 778 | works |
| `eurostat-house-price-index` | 28 | works |
| `hmlr-price-paid-data` | 26 | works |
| `hmlr-uk-hpi` | 132 | works |
| `inspire-cp-france` | – | does not work: the address or the parameters have changed |
| `inspire-cp-nordrhein-westfalen` | – | does not work: the address or the parameters have changed |

## research-entities

| Source | Records | Result |
|---|---|---|
| `research-entities-cordis` | 1 | works |
| `research-entities-datacite` | 2 | works |
| `research-entities-orcid` | – | needs a key: `NOESIS_ORCID_PUBLIC_TOKEN` |
| `research-entities-ror` | 4 | works |

## sanctions

| Source | Records | Result |
|---|---|---|
| `eu-sanctions-consolidated` | 8,009 | works |
| `ofac-sls` | 19,635 | works |
| `uk-sanctions-list` | 6,478 | works |
| `un-sc-consolidated` | 1,008 | works |

## social-protection

| Source | Records | Result |
|---|---|---|
| `eurostat-esspros` | 10 | works |
| `ilo-social-protection-coverage` | – | does not work: the format has changed or differs from what the reader expects |
| `oecd-socx` | 2 | works |

## society-income

| Source | Records | Result |
|---|---|---|
| `eurostat-silc-income-poverty` | 3 | works |
| `oecd-idd-income-distribution` | 2 | works |
| `pip-country-estimates` | 8 | works |
| `pip-regional-aggregates` | 2 | works |

## sports

| Source | Records | Result |
|---|---|---|
| `football-data-pl-matches` | – | needs a key: `NOESIS_FOOTBALL_DATA_API_KEY` |
| `football-data-pl-standings` | – | needs a key: `NOESIS_FOOTBALL_DATA_API_KEY` |
| `football-data-pl-teams` | – | needs a key: `NOESIS_FOOTBALL_DATA_API_KEY` |
| `openfootball-en1` | – | does not work: cannot convert dictionary update sequence element #0 to a sequence |
| `sackmann-atp-matches` | – | does not work: the repository is gone |
| `sackmann-wta-matches` | – | does not work: the repository is gone |
| `statsbomb-open-data` | 596 | works |

## standards

| Source | Records | Result |
|---|---|---|
| `iso-open-data` | 50 | works |

## substances

| Source | Records | Result |
|---|---|---|
| `comptox-toxval` | – | needs a key: `NOESIS_COMPTOX_API_KEY` |
| `echa-clp-classifications` | – | does not work: the publisher refuses automated requests |
| `echa-reach-lists` | – | does not work: the publisher refuses automated requests |
| `pubchem-compounds` | 822 | works |

## tax

| Source | Records | Result |
|---|---|---|
| `eutax-billionaire-etr` | – | does not work: the publisher moved the file to another address |
| `eutax-offshore-wealth` | – | does not work: the publisher moved the file to another address |
| `oecd-cts-cbcr` | 6 | works |
| `oecd-cts-rates` | 3 | works |

## tourism

| Source | Records | Result |
|---|---|---|
| `eurostat-tourism-capacity` | 2 | works |
| `eurostat-tourism-occupancy` | 7 | works |

## trade

| Source | Records | Result |
|---|---|---|
| `eurostat-comext-trade-flows` | 4 | works |
| `un-comtrade-trade-flows` | – | needs a key: `NOESIS_COMTRADE_KEY` |
| `wits-classification-concordances` | 2 | works |

## transit

| Source | Records | Result |
|---|---|---|
| `vbb-gtfs` | 1 | works |

## vulnerabilities

| Source | Records | Result |
|---|---|---|
| `cisa-kev` | 1,863 | works |
| `cve-services` | 2 | works |
| `cwe-downloads` | 985 | works |
| `first-epss` | 2 | works |
| `github-advisory-database` | 1 | works |
| `nvd-cpe-dictionary` | 62 | works |
| `nvd-cve-api` | 2 | works |
| `nvd-cve-history` | 96 | works |
| `osv-api` | 1 | works |

## waste

| Source | Records | Result |
|---|---|---|
| `eea-industry-waste-transfers` | – | does not work: the publisher's server gave no answer that day |
| `eurostat-circular-economy` | 4 | works |
| `eurostat-waste` | 10 | works |
| `oecd-municipal-waste` | 2 | works |

## wealth

| Source | Records | Result |
|---|---|---|
| `bundesbank-phf-aggregates` | – | does not work: needs the PDF library, which this machine lacks |
| `ecb-distributional-wealth-accounts` | – | does not work: the format has changed or differs from what the reader expects |
| `ecb-hfcs-statistical-tables` | – | does not work: needs the PDF library, which this machine lacks |
| `fed-distributional-financial-accounts` | 5 | works |
| `wid-wealth-distribution` | – | needs a key: `NOESIS_WID_API_KEY` |

## weather

| Source | Records | Result |
|---|---|---|
| `aviationweather-metar-taf` | 17 | works |
| `dwd-10min-air-temperature` | – | does not work: the answer took too long |
| `dwd-cap-warnings` | – | does not work: the format has changed or differs from what the reader expects |
| `dwd-hourly-air-temperature` | – | does not work: the answer took too long |
| `dwd-hourly-precipitation` | – | does not work: the answer took too long |
| `dwd-mosmix-l` | – | does not work: the format has changed or differs from what the reader expects |
| `nws-alerts` | 8 | works |
| `nws-gridpoint-forecast` | 1 | works |
| `open-meteo-icon-d2` | 1 | works |

# Which sources work

Result of `scripts/live_check.py` on 20 December 2026, with the selections in `live/selections.json`. "Works" means that
the real file was fetched, read and stored. Areas that are not listed have not been tried.

Checked against the publisher's own figures: the Berlin result of September 2026, the 2025 Bundestag result, the number
of registered lobbyists, Google's declared EU lobbying costs, and the number of entries in the CISA list.

## Politics

| Source | Records | Result |
|---|---|---|
| `de-berlin-agh-results` | 182 | works |
| `de-bundeswahlleiterin-btw-results` | 632 | works |
| `de-lobbyregister` | 7,064 | works |
| `ec-meetings` | 19,702 | works |
| `ep-mep-meetings` | – | does not work: Parliament blocks automated requests |
| `eu-transparency-register` | 18,265 | works |
| `gb-electoral-commission-ge-results` | – | does not work: the file has moved |
| `uk-commons-divisions` | 1 | works |
| `uk-consultant-lobbyists` | – | does not work: blocks automated requests |
| `uk-hansard-debates` | – | does not work: the list names an invented debate |
| `uk-lords-divisions` | 1 | works |
| `uk-parliament-bills` | 3 | works |
| `us-congress-gov-bills` | – | needs a key (`NOESIS_CONGRESS_GOV_API_KEY`) |
| `us-congress-gov-house-votes` | – | needs a key (`NOESIS_CONGRESS_GOV_API_KEY`) |
| `us-govinfo-bills` | – | needs a key (`NOESIS_GOVINFO_API_KEY`) |
| `us-govinfo-billstatus` | – | does not work: the list names an invented bill |
| `us-mit-election-lab-countypres` | – | does not work: the address is wrong |
| `us-senate-lda` | – | does not work: the server closed this address |
| `us-senate-roll-calls` | – | does not work: the Senate blocks automated requests |

## Law: Germany and the European Union

Checked on 23 December 2026. None of these needs a key.

| Source | Records | Result |
|---|---|---|
| `gii-federal-statutes` | 11 | works: BGB, HGB, GmbHG, AktG, WpHG, KWG, VwVfG, GG, ZPO, InsO and VwGO in full |
| `rii-federal-decisions` | 6 | works: one recent decision each of six federal courts; a download that also has pictures is refused |
| `cellar-gdpr-deu`, `cellar-gdpr-eng` | 8 | works: consolidated GDPR with its text |
| `cellar-c362-14-deu` | 4 | works: ruling with its text |
| `cellar-sanctions-acts-eng` | 7 | works |
| `cellar-product-safety-acts-eng` | 6 | works: Regulations 178/2002 and 2023/988 with their text |
| `cellar-dual-use-2021-821` | 12 | works: dual-use list, its amendment and the consolidated version with their text |
| `edpb-art60-final-decisions` | 2 | works |
| `bgbl-federal-promulgations` | – | does not work: the gazette publishes PDF, and the connector expects XML |
| `ris-federal-statute-versions` | – | does not work: the portal, still a test version, changed its answers |
| `berlin-law-publications` | – | does not work: the list names invented documents |
| `eu-cellar-agreements` | – | does not work: the list names an agreement that Cellar does not have |

Sections of BGB, GG, KWG, ZPO and InsO were compared with the pages of gesetze-im-internet.de.

## Technology: vulnerabilities

| Source | Records | Result |
|---|---|---|
| `cisa-kev` | 1,861 | works |
| `cve-services` | 2 | works |
| `cwe-downloads` | 985 | works |
| `first-epss` | 2 | works |
| `github-advisory-database` | 1 | works |
| `nvd-cpe-dictionary` | 62 | works |
| `nvd-cve-api` | 2 | works |
| `nvd-cve-history` | 96 | works |
| `osv-api` | 1 | works |

## Economy: labour and housing

| Source | Records | Result |
|---|---|---|
| `bls-public-data-api` | – | needs a key (`NOESIS_BLS_KEY`) |
| `eurostat-lfs-labour` | 5 | works |
| `ilostat-labour-indicators` | 6 | works |
| `oecd-labour-statistics` | 4 | works |
| `berlin-bebauungsplaene` | 2,852 | works |
| `berlin-boris-bodenrichtwerte` | 1,623 | works |
| `berlin-mietspiegel` | – | does not work: published as PDF only; needs a table made by hand |
| `berlin-wohnlagen` | – | does not work: the layer was renamed and now has addresses instead of blocks |
| `destatis-genesis-bautaetigkeit` | – | needs a key (`NOESIS_DESTATIS_GENESIS_TOKEN`) |
| `statistik-bb-bautaetigkeit` | – | does not work: the address no longer returns the table |

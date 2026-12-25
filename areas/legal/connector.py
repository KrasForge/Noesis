"""The regulations, asked for by kind and year: for all of them at once the service has no time."""

import csv
import datetime
import io
import time
import urllib.error
import urllib.parse
import urllib.request

KINDS = {"REG": "regulation", "REG_IMPL": "implementing regulation", "REG_DEL": "delegated regulation"}
QUERY = """prefix cdm: <http://publications.europa.eu/ontology/cdm#>
prefix xsd: <http://www.w3.org/2001/XMLSchema#>
select distinct ?celex ?date ?force where {{
  ?w cdm:work_has_resource-type <http://publications.europa.eu/resource/authority/resource-type/{kind}> ;
     cdm:resource_legal_id_celex ?celex ; cdm:work_date_document ?date .
  optional {{ ?w cdm:resource_legal_in-force ?force }}
  filter(?date >= "{year}-01-01"^^xsd:date && ?date <= "{year}-12-31"^^xsd:date)
}}"""
MOST = 10000  # rows in one answer


def ask(address, query):
    form = urllib.parse.urlencode({"query": query, "format": "text/csv"}).encode()
    for wait in (5, 20, None):
        try:
            with urllib.request.urlopen(urllib.request.Request(address, form), timeout=60) as response:
                return list(csv.DictReader(io.StringIO(response.read().decode("utf-8"))))
        except (urllib.error.URLError, TimeoutError):
            if wait is None:
                raise
            time.sleep(wait)


def fetch(settings, target):
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(["celex", "kind", "dated", "in_force"])
        for year in range(2020, datetime.date.today().year + 1):
            for kind, name in KINDS.items():
                found = ask(settings["address"], QUERY.format(kind=kind, year=year))
                if len(found) >= MOST:
                    raise ValueError(f"{name} {year}: the answer may be cut off at {MOST} rows")
                for row in found:
                    force = {"1": "true", "true": "true", "0": "false", "false": "false"}.get(row["force"])
                    out.writerow([row["celex"], name, row["date"][:10], force])

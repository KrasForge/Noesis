"""All pages of the UNHCR interface as one table."""

import csv
import json
import urllib.request

FIELDS = {"country_id": "coa_id", "year": "year", "country": "coa_name", "iso_code": "coa_iso", "refugees": "refugees",
          "asylum_seekers": "asylum_seekers", "internally_displaced": "idps", "returned_refugees": "returned_refugees",
          "returned_displaced": "returned_idps", "stateless": "stateless", "others": "ooc"}


def fetch(settings, target):
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(FIELDS)
        page = pages = 1
        while page <= pages:
            request = urllib.request.Request(f"{settings['address']}&page={page}", headers={"User-Agent": "metron"})
            with urllib.request.urlopen(request, timeout=60) as response:
                answer = json.load(response)
            pages = int(answer["maxPages"])
            for item in answer["items"]:
                out.writerow([None if item[name] == "-" else item[name] for name in FIELDS.values()])
            page += 1

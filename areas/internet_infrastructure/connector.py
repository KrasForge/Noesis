"""The exchanges as a table. The addresses and telephone numbers of their staff are left out."""

import csv
import json
import urllib.request

FIELDS = {"exchange_id": "id", "name": "name", "city": "city", "country": "country", "continent": "region_continent",
          "networks": "net_count", "facilities": "fac_count", "website": "website", "updated_at": "updated"}


def fetch(settings, target):
    request = urllib.request.Request(settings["address"], headers={"User-Agent": "metron"})
    with urllib.request.urlopen(request, timeout=100) as response:
        found = json.load(response)["data"]
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(FIELDS)
        out.writerows([item.get(name) for name in FIELDS.values()] for item in found)

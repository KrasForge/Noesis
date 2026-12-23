"""One row for each release of each product."""

import csv
import json
import urllib.request


def fetch(settings, target):
    request = urllib.request.Request(settings["address"], headers={"User-Agent": "metron"})
    with urllib.request.urlopen(request, timeout=100) as response:
        found = json.load(response)
    if found["total"] != len(found["result"]):
        raise ValueError(f"{found['total']} products announced, {len(found['result'])} received")
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(["product", "release", "label", "category", "released_on", "lts", "maintained", "ends_on", "latest",
                      "latest_on"])
        for product in found["result"]:
            for release in product["releases"]:
                latest = release.get("latest") or {}
                out.writerow([product["name"], release["name"], product["label"], product["category"],
                              release.get("releaseDate"), release.get("isLts"), release.get("isMaintained"),
                              release.get("eolFrom"), latest.get("name"), latest.get("date")])

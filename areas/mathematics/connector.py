"""The list of names, unpacked and as a table."""

import csv
import gzip
import urllib.request


def fetch(settings, target):
    request = urllib.request.Request(settings["address"], headers={"User-Agent": "metron"})
    with (urllib.request.urlopen(request, timeout=100) as response, gzip.open(response, "rt", encoding="utf-8") as lines,
          open(target, "w", encoding="utf-8", newline="") as stream):
        out = csv.writer(stream)
        out.writerow(["sequence", "name"])
        for line in lines:
            if not line.startswith("#"):
                out.writerow(line.rstrip("\n").split(" ", 1))

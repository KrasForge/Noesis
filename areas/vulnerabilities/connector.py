"""Unpack the EPSS file, and write the model and the day of its first line into each row."""

import csv
import gzip
import io
import urllib.request


def fetch(settings, target):
    with urllib.request.urlopen(settings["address"], timeout=60) as response:
        lines = io.StringIO(gzip.decompress(response.read()).decode())
    said = dict(part.split(":", 1) for part in lines.readline().strip().lstrip("#").split(","))
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(["cve", "epss", "percentile", "score_date", "model_version"])
        for row in csv.DictReader(lines):
            out.writerow([row["cve"], row["epss"], row["percentile"], said["score_date"][:10], said["model_version"]])

"""Make the lakehouse beside this file with Metron itself. Run it with a Python that has metron:

    python make.py METRON_CHECKOUT EMPTY_DIRECTORY

The rows are a small part of the ECB Real Time Database ("Source: ECB statistics."), the sample Metron tests with.
The first snapshot holds what was released until June 2022, the second everything.
"""

import csv
import shutil
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from metron.catalog import Catalog
from metron.contract import load
from metron.refinery import build

checkout, work = map(Path, sys.argv[1:])
work.mkdir(parents=True, exist_ok=True)
sample = list(csv.reader(open(checkout / "tests/packs/samples/ecb_rtd.csv", encoding="utf-8", newline="")))
start, end = (sample[0].index(name) for name in ("VALID_FROM", "VALID_TO"))
early = [row for row in sample[1:] if (row[start] or row[end]) < "2022-06"]
asset = load(checkout / "assets/macro_vintages")
for rows, when in ((early, datetime(2022, 6, 1, tzinfo=UTC)), (sample[1:], datetime(2026, 12, 22, tzinfo=UTC))):
    with open(work / "raw.csv", "w", encoding="utf-8", newline="") as stream:
        csv.writer(stream).writerows([sample[0], *rows])
    build(replace(asset, directory=work, min_rows=1, max_growth_ratio=9.0,
                  source={"format": "csv", "path": "raw.csv"}), Catalog(work / "lakehouse"), now=when)
target = Path(__file__).parent / "lakehouse"
shutil.rmtree(target, ignore_errors=True)
shutil.copytree(work / "lakehouse" / asset.id, target / asset.id, ignore=shutil.ignore_patterns(".lock"))

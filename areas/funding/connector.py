"""project.csv out of the archive of CORDIS, without the long texts.

The file puts every field in quotes and does not double those at the start of a text, so it is no proper CSV. It has one
project on each line, and `";"` between two fields.
"""

import csv
import io
import urllib.request
import zipfile

LEFT_OUT = {"objective", "keywords"}


def fetch(settings, target):
    with urllib.request.urlopen(settings["address"], timeout=100) as response:
        archive = zipfile.ZipFile(io.BytesIO(response.read()))
    with (io.TextIOWrapper(archive.open("project.csv"), encoding="utf-8-sig", newline="\n") as lines,
          open(target, "w", encoding="utf-8", newline="") as stream):
        out = csv.writer(stream, delimiter=";")
        header = None
        for number, line in enumerate(lines, 1):
            fields = line.rstrip("\r\n")[1:-1].split('";"')
            header = header or fields
            if len(fields) != len(header):
                raise ValueError(f"line {number} has {len(fields)} fields, the header has {len(header)}")
            out.writerow([field for name, field in zip(header, fields, strict=True) if name not in LEFT_OUT])

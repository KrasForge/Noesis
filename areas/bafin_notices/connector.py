"""The file of BaFin as a proper table.

Two things are in the way. The file names a company only on the first of its lines; the lines below it have only another
permission. And a field is in quotes only if it holds a semicolon, while a quote inside a name stands as it is.
"""

import csv
import re
import urllib.request

FIELD = re.compile(r'"((?:[^"]|"")*)"(?=;|\r?\n|$)|([^;\r\n]*)')
COMPANY = 10  # columns that name the company


def lines(text):
    place, fields = 0, []
    while place < len(text):
        found = FIELD.match(text, place)
        fields.append(found[2] if found[1] is None else found[1].replace('""', '"'))
        place = found.end()
        if text[place:place + 1] != ";":
            yield fields
            fields = []
            place += 2 if text[place:place + 2] == "\r\n" else 1
        else:
            place += 1


def fetch(settings, target):
    with urllib.request.urlopen(settings["address"], timeout=100) as response:
        found = lines(response.read().decode("utf-8-sig"))
    header, company = next(found), None
    permission = header.index("ERLAUBNISSE/ZULASSUNG/TÄTIGKEITEN")
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(header)
        for number, fields in enumerate(found, 1):
            if len(fields) != len(header):
                raise ValueError(f"record {number} has {len(fields)} fields, the header has {len(header)}")
            if any(fields[:COMPANY]):
                company = fields[:permission]
            elif company is None:
                raise ValueError("the first record names no company")
            else:
                fields[:permission] = [own or above for own, above in zip(fields, company, strict=False)]
            out.writerow(fields)

"""The register as a table, read from 120 MB of XML. The names and numbers of persons are left out."""

import csv
import io
import re
import urllib.request
import xml.etree.ElementTree as xml

NOT_ALLOWED = re.compile(rb"&#x(?:[0-8bBcCeEfF]|1[0-9a-fA-F]);")  # control characters that XML has no place for


def text(entry, *paths):
    for path in paths:
        if (found := entry.findtext(path)) and found.strip():
            return " ".join(found.split())
    return None


def fetch(settings, target):
    request = urllib.request.Request(settings["address"], headers={"User-Agent": "metron"})
    told, written = None, 0
    with urllib.request.urlopen(request, timeout=100) as response:
        document = NOT_ALLOWED.sub(b" ", response.read())
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(["register_id", "name", "acronym", "category", "country", "registered_on", "updated_on", "website",
                      "members_fte", "cost_from", "cost_to"])
        for _, element in xml.iterparse(io.BytesIO(document)):
            if element.tag == "numberOfIR":
                told = int(element.text)
            if element.tag != "interestRepresentative":
                continue
            low = text(element, "financialData/closedYear/costs/range/min")
            high = text(element, "financialData/closedYear/costs/range/max")
            out.writerow([text(element, "identificationCode"), text(element, "name/originalName"), text(element, "acronym"),
                          text(element, "registrationCategory"), text(element, "headOffice/country"),
                          (text(element, "registrationDate") or "")[:10], (text(element, "lastUpdateDate") or "")[:10],
                          text(element, "webSiteURL"), text(element, "members/membersFTE"), low, high])
            written += 1
            element.clear()
    if told != written:
        raise ValueError(f"the register names {told} organisations, the file has {written}")

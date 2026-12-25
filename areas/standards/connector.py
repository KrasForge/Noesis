"""The index of the RFC Editor, from XML."""

import csv
import datetime
import urllib.request
import xml.etree.ElementTree as xml

SPACE = "{https://www.rfc-editor.org/rfc-index}"


def fetch(settings, target):
    with urllib.request.urlopen(settings["address"], timeout=100) as response:
        root = xml.fromstring(response.read())

    def many(entry, path):
        return "; ".join(found.text for found in entry.findall(path.replace("/", "/" + SPACE).join([SPACE, ""])) if found.text)

    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(["rfc", "title", "published_on", "status", "stream", "authors", "pages", "obsoleted_by", "updated_by",
                      "doi"])
        for entry in root.iter(SPACE + "rfc-entry"):
            month = datetime.datetime.strptime(many(entry, "date/month") + many(entry, "date/year"), "%B%Y")
            out.writerow([many(entry, "doc-id"), many(entry, "title"), month.date(), many(entry, "current-status"),
                          many(entry, "stream"), many(entry, "author/name"), many(entry, "page-count"),
                          many(entry, "obsoleted-by/doc-id"), many(entry, "updated-by/doc-id"), many(entry, "doi")])

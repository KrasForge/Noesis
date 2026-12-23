"""The table of contents of gesetze-im-internet.de, from XML."""

import csv
import urllib.request
import xml.etree.ElementTree as xml


def fetch(settings, target):
    with urllib.request.urlopen(settings["address"], timeout=60) as response:
        root = xml.fromstring(response.read())
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(["law", "title", "address"])
        for item in root.iter("item"):
            address = item.findtext("link").replace("http://", "https://")
            out.writerow([address.split("/")[-2], " ".join(item.findtext("title").split()), address])

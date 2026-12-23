"""The file of the USGS in UTF-8. It is written in the code page of Windows."""

import urllib.request


def fetch(settings, target):
    with urllib.request.urlopen(settings["address"], timeout=100) as response:
        text = response.read().decode("cp1252")
    with open(target, "w", encoding="utf-8", newline="") as stream:
        stream.write(text)

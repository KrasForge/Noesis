"""TSCAINV_*.csv out of the archive of the EPA."""

import io
import urllib.request
import zipfile


def fetch(settings, target):
    request = urllib.request.Request(settings["address"], headers={"User-Agent": "metron"})
    with urllib.request.urlopen(request, timeout=100) as response:
        archive = zipfile.ZipFile(io.BytesIO(response.read()))
    names = [name for name in archive.namelist() if name.startswith("TSCAINV")]
    if len(names) != 1:
        raise ValueError(f"one inventory expected, found {names}")
    raw = archive.read(names[0])
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1252")
    with open(target, "w", encoding="utf-8", newline="") as stream:
        stream.write(text)

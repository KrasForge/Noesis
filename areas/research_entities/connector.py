"""The table in the newest release of ROR on Zenodo."""

import io
import json
import shutil
import urllib.request
import zipfile


def get(address):
    return urllib.request.urlopen(urllib.request.Request(address, headers={"User-Agent": "metron"}), timeout=200)


def fetch(settings, target):
    with get(settings["address"]) as response:
        release = json.load(response)["hits"]["hits"][0]
    with get(release["files"][0]["links"]["self"]) as response:
        archive = zipfile.ZipFile(io.BytesIO(response.read()))
    names = [name for name in archive.namelist() if name.endswith(".csv")]
    if len(names) != 1:
        raise ValueError(f"one table expected in {release['metadata']['title']}, found {names}")
    with archive.open(names[0]) as source, open(target, "wb") as stream:
        shutil.copyfileobj(source, stream)

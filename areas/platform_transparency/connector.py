"""Extract minimised DSA Transparency Database statement-of-reasons CSV rows from a daily ZIP dump.

Free-text fields that may carry personal data (``decision_facts``, ``illegal_content_explanation``,
``incompatible_content_explanation``, ``source_identity``, ``puid``) are dropped before writing ``target``.
"""

import csv
import io
import re
import urllib.request
import zipfile

KEEP_COLUMNS = (
    "uuid",
    "platform_uid",
    "platform_name",
    "category",
    "decision_ground",
    "decision_visibility",
    "decision_account",
    "account_type",
    "content_type",
    "content_language",
    "territorial_scope",
    "source_type",
    "automated_detection",
    "automated_decision",
    "content_date",
    "application_date",
    "created_at",
)
DUMP_LINK = re.compile(r'https://[^\s"\']+sor-[^\s"\']+-light\.zip')


def _iter_csv_bytes(payload: bytes):
    if not payload.startswith(b"PK"):
        yield payload
        return
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        for name in sorted(archive.namelist()):
            lower = name.lower()
            if lower.endswith(".csv"):
                yield archive.read(name)
            elif lower.endswith(".zip"):
                with zipfile.ZipFile(io.BytesIO(archive.read(name))) as nested:
                    for inner in sorted(nested.namelist()):
                        if inner.lower().endswith(".csv"):
                            yield nested.read(inner)


def _download(address: str, timeout: float) -> bytes:
    request = urllib.request.Request(address, headers={"User-Agent": "metron"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read()
    if not address.lower().endswith((".zip", ".csv")) and not payload.startswith(b"PK"):
        match = DUMP_LINK.search(payload.decode("utf-8", errors="replace"))
        if not match:
            raise ValueError(f"no light DSA dump link found at {address}")
        dump_req = urllib.request.Request(match.group(0), headers={"User-Agent": "metron"})
        with urllib.request.urlopen(dump_req, timeout=timeout) as dump_resp:
            payload = dump_resp.read()
    return payload


def fetch(settings, target):
    timeout = float(settings.get("timeout_s", 200))
    payload = _download(settings["address"], timeout)
    with open(target, "w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=KEEP_COLUMNS)
        writer.writeheader()
        for member in _iter_csv_bytes(payload):
            reader = csv.DictReader(io.StringIO(member.decode("utf-8-sig")))
            for row in reader:
                writer.writerow({column: row.get(column, "") for column in KEEP_COLUMNS})

"""The cell texts of one sheet of an Office Open XML workbook (standard library and defusedxml only).

Values are the stored ones: numbers and dates stay the text Excel saved, formulas give their saved result. The
archive is untrusted: entities are refused and unpacked sizes are bounded."""

from __future__ import annotations

import io
import re
import zipfile

import defusedxml.ElementTree as ET
from defusedxml.common import DefusedXmlException

MAX_PART_BYTES = 60_000_000
MAX_CELLS = 2_000_000
_MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"


class SheetError(ValueError):
    """The bytes are not a readable workbook with the named sheet."""


def _part(book: zipfile.ZipFile, name: str):
    try:
        if book.getinfo(name).file_size > MAX_PART_BYTES:
            raise SheetError(f"{name} is larger than the reader accepts")
        return ET.fromstring(book.read(name), forbid_entities=True, forbid_external=True)
    except KeyError as exc:
        raise SheetError(f"the workbook has no {name}") from exc
    except (ET.ParseError, DefusedXmlException, zipfile.BadZipFile, RuntimeError) as exc:
        raise SheetError(f"{name} is not readable") from exc


def _shared(node) -> str:
    # Phonetic guides (rPh) are not part of the cell's text.
    return "".join(t.text or "" for child in node if child.tag != f"{_MAIN}rPh" for t in child.iter(f"{_MAIN}t"))


def sheet_rows(raw: bytes, sheet: str) -> list[list[str]]:
    """Every row of ``sheet`` in order; rows and cells the file leaves out are empty."""
    try:
        book = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc:
        raise SheetError("the file is not a workbook") from exc
    with book:
        workbook = _part(book, "xl/workbook.xml")
        wanted = [s.get(_REL) for s in workbook.iter(f"{_MAIN}sheet") if s.get("name") == sheet]
        targets = {r.get("Id"): r.get("Target") for r in _part(book, "xl/_rels/workbook.xml.rels")}
        if not wanted or not targets.get(wanted[0]):
            raise SheetError(f"the workbook has no sheet {sheet!r}")
        target = str(targets[wanted[0]])
        shared = []
        if "xl/sharedStrings.xml" in book.namelist():
            shared = [_shared(item) for item in _part(book, "xl/sharedStrings.xml")]
        data = _part(book, target.lstrip("/") if target.startswith("/") else f"xl/{target}")
    rows: list[list[str]] = []
    cells = 0
    for row in data.iter(f"{_MAIN}row"):
        number = int(row.get("r") or len(rows) + 1)
        if number - len(rows) > MAX_CELLS or number <= len(rows):
            raise SheetError("the sheet's rows are out of order")
        rows.extend([] for _ in range(number - len(rows)))
        line = rows[-1]
        for cell in row.iter(f"{_MAIN}c"):
            letters = re.match(r"[A-Z]{1,3}", cell.get("r") or "")
            at = len(line)
            if letters:
                at = 0
                for letter in letters.group():
                    at = at * 26 + ord(letter) - 64
                at -= 1
            line.extend("" for _ in range(at + 1 - len(line)))
            cells = cells + 1
            if cells > MAX_CELLS:
                raise SheetError("the sheet has more cells than the reader accepts")
            value = cell.findtext(f"{_MAIN}v") or ""
            if cell.get("t") == "s":
                try:
                    value = shared[int(value)]
                except (ValueError, IndexError) as exc:
                    raise SheetError("a cell names no shared text") from exc
            elif cell.get("t") == "inlineStr":
                value = "".join(_shared(node) for node in cell.iter(f"{_MAIN}is"))
            line[at] = value
    return rows

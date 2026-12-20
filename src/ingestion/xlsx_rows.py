"""Cell values of one sheet of an XLSX workbook, as text, with the standard library and defusedxml only."""

from __future__ import annotations

import io
import posixpath
import re
import zipfile
from collections.abc import Iterator

MAX_PART_BYTES = 200_000_000
_R_ID = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"


class WorkbookError(ValueError):
    """Not a workbook, or not one with the sheet that was asked for."""


def _part(book: zipfile.ZipFile, name: str):
    import defusedxml.ElementTree as ET

    try:
        info = book.getinfo(name)
    except KeyError as error:
        raise WorkbookError(f"workbook has no part {name}") from error
    if info.file_size > MAX_PART_BYTES:
        raise WorkbookError(f"workbook part {name} is too large")
    return ET.fromstring(book.read(info), forbid_entities=True, forbid_external=True)


def _all(node, tag: str) -> Iterator:
    return (child for child in node.iter() if child.tag.rsplit("}", 1)[-1] == tag)


def _joined(node) -> str:
    return "".join(text.text or "" for text in _all(node, "t"))


def _column(reference: str) -> int:
    number = 0
    for letter in re.match(r"[A-Z]+", reference).group():
        number = number * 26 + ord(letter) - 64
    return number - 1


def open_workbook(raw: bytes) -> zipfile.ZipFile:
    try:
        return zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as error:
        raise WorkbookError("file is not an XLSX workbook") from error


def rows(book: zipfile.ZipFile, sheet: str) -> list[list[str]]:
    """Every row of ``sheet``; an empty cell is an empty string and a number is the text the file holds."""
    relations = {r.get("Id"): r.get("Target") for r in _all(_part(book, "xl/_rels/workbook.xml.rels"), "Relationship")}
    targets = {s.get("name"): relations.get(s.get(_R_ID)) for s in _all(_part(book, "xl/workbook.xml"), "sheet")}
    if not targets.get(sheet):
        raise WorkbookError(f"workbook has no sheet {sheet!r}")
    strings = []
    if "xl/sharedStrings.xml" in book.namelist():
        strings = [_joined(item) for item in _all(_part(book, "xl/sharedStrings.xml"), "si")]
    found = []
    for row in _all(_part(book, posixpath.normpath(posixpath.join("/xl", targets[sheet])).lstrip("/")), "row"):
        cells: list[str] = []
        for cell in _all(row, "c"):
            at = _column(cell.get("r")) if cell.get("r") else len(cells)
            cells += [""] * (at + 1 - len(cells))
            value = next(_all(cell, "v"), None)
            if cell.get("t") == "inlineStr":
                cells[at] = _joined(cell)
            elif value is not None:
                cells[at] = strings[int(value.text)] if cell.get("t") == "s" else value.text or ""
        found.append(cells)
    return found

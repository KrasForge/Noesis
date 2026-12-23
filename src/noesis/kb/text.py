"""Text as it is stored and cited (NOESIS-INV-01).

Offsets count Unicode characters of the *normalised* text: NFC, ``\\n`` line ends, no byte order mark. The digest of a
document is the SHA-256 of that text in UTF-8, so whoever has the text can check a quote without this program.
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

from ..errors import NoesisError

DIMENSIONS = 256
MAX_SPAN = 800
_ABBREVIATION = re.compile(
    r"(?:\b(?:Mr|Mrs|Ms|Dr|Prof|St|No|Nr|Inc|Corp|Ltd|Co|vs|bzw|ca|Abs|Art|Jan|Feb|Aug|Sept?|Oct|Okt|Nov|Dec|Dez)"
    r"|\b[A-Za-z]|\be\.g|\bi\.e|\bz\.B|\bU\.S|\bU\.K)\.$"
)
_BREAK = re.compile(r"[.!?…]+[\"'”’»)\]]*(?=\s+[\"'“‘«(\[]?[\w])|\n\s*\n|\n(?=\s*(?:[-*•#]|\d+[.)])\s)")
_WORD = re.compile(r"[^\W_]+(?:['’][^\W\d_]+)?")


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalise(raw: str | bytes) -> str:
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        text.encode("utf-8")
    except UnicodeError as error:
        raise NoesisError("invalid_utf8", "the document is not UTF-8 text") from error
    text = unicodedata.normalize("NFC", text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n"))
    if "\x00" in text:
        raise NoesisError("invalid_utf8", "the document has NUL characters; it is not text")
    if not text.strip():
        raise NoesisError("empty_document", "the document has no text")
    return text


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    text: str


def sentences(text: str) -> Iterator[Span]:
    """Sentences, headings and list items, with their offsets. A very long one is cut between words."""
    start = 0
    for match in _BREAK.finditer(text):
        ends = text[match.start()] in ".!?…"
        if ends and _ABBREVIATION.search(text, start, match.start() + 1):
            continue
        if ends and text[match.start() - 1 : match.start()].isdigit() and _lower_after(text, match.end()):
            continue
        yield from _cut(text, start, match.end() if ends else match.start())
        start = match.end()
    yield from _cut(text, start, len(text))


def _lower_after(text: str, at: int) -> bool:
    return text[at : at + 20].lstrip()[:1].islower()


def _cut(text: str, start: int, end: int) -> Iterator[Span]:
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    while end - start > MAX_SPAN:
        at = text.rfind(" ", start + MAX_SPAN // 2, start + MAX_SPAN)
        at = at if at > 0 else start + MAX_SPAN
        yield Span(start, at, text[start:at])
        start = at + (text[at] == " ")
    if start < end:
        yield Span(start, end, text[start:end])


def words(text: str) -> list[str]:
    return [word.replace("’", "'") for word in _WORD.findall(text.casefold())]


def embed(text: str) -> list[float]:
    """A vector of hashed words and letter groups. It needs no model and finds spelling variants, not synonyms."""
    vector = [0.0] * DIMENSIONS
    for word in words(text):
        padded = f"^{word}$"
        for part in {word, *(padded[i : i + 4] for i in range(max(1, len(padded) - 3)))}:
            code = zlib.crc32(part.encode("utf-8"))
            vector[code % DIMENSIONS] += 1.0 if code & 0x10000 else -1.0
    length = math.sqrt(sum(value * value for value in vector))
    return [value / length for value in vector] if length else vector

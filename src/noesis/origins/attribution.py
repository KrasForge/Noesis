"""Whom a text names as its source: news agencies, press releases, and "first published at"."""

from __future__ import annotations

import re

from . import canonical

AGENCIES = {
    "reuters": "reuters",
    "ap": "associated press",
    "associated press": "associated press",
    "afp": "afp",
    "agence france-presse": "afp",
    "dpa": "dpa",
    "apa": "apa",
    "bloomberg": "bloomberg",
    "xinhua": "xinhua",
    "ansa": "ansa",
    "efe": "efe",
    "tass": "tass",
    "interfax": "interfax",
    "kyodo": "kyodo",
    "pti": "pti",
    "upi": "upi",
}
_AGENCY = "|".join(sorted((re.escape(name) for name in AGENCIES), key=len, reverse=True))
_NAME = r"(?P<org>[A-ZÄÖÜ][\w&.\-]*(?: (?:[A-ZÄÖÜ&][\w&.\-]*|of|for|and|the|für|der))*)"
_RELEASE = r"(?:press release|news release|media release|statement|announcement|Pressemitteilung|Mitteilung)"
_DATELINE = (
    re.compile(rf"\((?i:(?P<agency>{_AGENCY}))\)\s*[-–—:]"),
    re.compile(rf"(?:^|[\s–—-])(?i:(?P<agency>{_AGENCY}))\s*[-–—]\s"),
    re.compile(
        rf"(?i:source|quelle|reporting by|with material from|mit Material von)\s*:?\s+(?i:(?P<agency>{_AGENCY}))\b"
    ),
)
_REPORTED = re.compile(
    rf"(?i:according to|reported by|told|laut|as reported by|berichtet)\s+(?:the )?(?i:(?P<agency>{_AGENCY}))\b"
)
# However the sentence goes on: a text that mentions the release of someone counts as based on it.
_ORG = (
    re.compile(rf"(?i:{_RELEASE})\s+(?i:from|by|of|issued by|der|von|des)\s+(?:the )?{_NAME}"),
    re.compile(rf"{_NAME}(?:'s|’s)\s+(?:\w+ )?(?i:{_RELEASE})"),
    re.compile(
        rf"\b{_NAME}\s+(?i:said|says|announced|stated|wrote|confirmed|explained)\s+(?:\w+ )?(?i:in|via|through)\s+(?i:an?|the|its)\s+(?:\w+ )?(?i:{_RELEASE})"
    ),
    re.compile(
        rf"(?i:in an?\s+(?:\w+ )?{_RELEASE}),?\s+(?:the )?{_NAME}\s+(?i:said|says|announced|stated|wrote|confirmed)"
    ),
)
_FIRST = re.compile(
    r"(?i:(?:first|originally)\s+(?:published|appeared|posted|reported)|erstmals erschienen|zuerst erschienen|"
    r"(?:source|via|quelle|original)\s*:)[^\n]{0,80}?(?P<url>https?://[^\s<>\"')\]]+)"
)


def names(body: str) -> set[str]:
    """Organisations the text says its news comes from."""
    head, tail = body[:600], body[-400:]
    found = {
        AGENCIES[m["agency"].casefold()] for rule in _DATELINE for part in (head, tail) for m in rule.finditer(part)
    }
    found |= {AGENCIES[m["agency"].casefold()] for m in _REPORTED.finditer(body)}
    found |= {canonical.organisation(m["org"].rstrip(".")) for rule in _ORG for m in rule.finditer(body)}
    return found - {""}


def links(body: str) -> set[str]:
    """Addresses the text says it was first published at."""
    return {m["url"].rstrip(".,;") for m in _FIRST.finditer(body)}

"""One spelling for an address, DOI, or organisation so that copies and affiliates are seen as one."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit

_TRACKING = re.compile(r"(utm_.*|fbclid|gclid|mc_[ce]id|igshid|ref|ref_src|cmpid|ocid|amp|outputType)", re.IGNORECASE)
_DOI_PREFIX = re.compile(r"^(?:https?://(?:dx\.)?doi\.org/|doi:\s*)", re.IGNORECASE)
_DOI_PATTERN = re.compile(r"(?i)\b(?:https?://(?:dx\.)?doi\.org/|doi:\s*)?(10\.\d{4,9}/[^\s<>\"'\]\)]+)")
_ANONYMOUS_TOKENS = frozenset({"", "unknown", "anonymous", "anon", "unattributed", "none", "n a", "na", "unspecified"})


def url(address: str) -> str:
    """Without scheme, ``www.``, AMP variants, tracking parameters, fragment and trailing slash."""
    text = address.strip()
    try:
        parts = urlsplit(text if "://" in text else f"//{text}")
        host_part, port = (
            (parts.hostname or "").removeprefix("www.").removeprefix("amp.").removeprefix("m."),
            parts.port,
        )
    except ValueError:
        return text
    path = re.sub(r"/(amp|index\.html?)/?$", "", re.sub(r"/{2,}", "/", parts.path)).rstrip("/")
    query = urlencode(sorted((k, v) for k, v in parse_qsl(parts.query) if not _TRACKING.fullmatch(k)))
    return f"{host_part}{f':{port}' if port and port not in (80, 443) else ''}{path}{f'?{query}' if query else ''}"


def host(address: str) -> str:
    """Canonical lowercase hostname without port, ``www.``, ``amp.``, or ``m.``."""
    return url(address).partition("/")[0].partition(":")[0].casefold()


def doi(value: str) -> str | None:
    """Normalize a DOI string or doi.org URL to canonical lowercase ``10.xxxx/...``."""
    cleaned = _DOI_PREFIX.sub("", value.strip()).rstrip(".,;)]}")
    if re.fullmatch(r"10\.\d{4,9}/\S+", cleaned):
        return cleaned.casefold()
    return None


def extract_dois(text: str) -> set[str]:
    """Extract normalized DOIs mentioned in a URL, identifier, title, or document body."""
    found: set[str] = set()
    for match in _DOI_PATTERN.finditer(text):
        normalized = doi(match.group(1))
        if normalized is not None:
            found.add(normalized)
    return found


def organisation(name: str) -> str:
    """A name without its legal form: ``Acme Corp.`` and ``ACME`` are one."""
    words = re.findall(r"[^\W_]+", name.casefold())
    legal = {"inc", "corp", "corporation", "ltd", "llc", "plc", "co", "company", "gmbh", "ag", "se", "sa", "kg", "the"}
    return " ".join([word for word in words if word not in legal] or words)


def is_anonymous_publisher(name: str | None) -> bool:
    """True if ``name`` is absent or denotes an anonymous/unattributed source."""
    if name is None or not name.strip():
        return True
    return organisation(name) in _ANONYMOUS_TOKENS

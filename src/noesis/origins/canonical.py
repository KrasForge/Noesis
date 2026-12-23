"""One spelling for an address, so that copies of a page are seen as one."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit

_TRACKING = re.compile(r"(utm_.*|fbclid|gclid|mc_[ce]id|igshid|ref|ref_src|cmpid|ocid|amp|outputType)", re.IGNORECASE)


def url(address: str) -> str:
    """Without scheme, ``www.``, AMP variants, tracking parameters, fragment and trailing slash."""
    text = address.strip()
    try:
        parts = urlsplit(text if "://" in text else f"//{text}")
        host, port = (parts.hostname or "").removeprefix("www.").removeprefix("amp.").removeprefix("m."), parts.port
    except ValueError:
        return text
    path = re.sub(r"/(amp|index\.html?)/?$", "", re.sub(r"/{2,}", "/", parts.path)).rstrip("/")
    query = urlencode(sorted((k, v) for k, v in parse_qsl(parts.query) if not _TRACKING.fullmatch(k)))
    return f"{host}{f':{port}' if port and port not in (80, 443) else ''}{path}{f'?{query}' if query else ''}"


def organisation(name: str) -> str:
    """A name without its legal form: ``Acme Corp.`` and ``ACME`` are one."""
    words = re.findall(r"[^\W_]+", name.casefold())
    legal = {"inc", "corp", "corporation", "ltd", "llc", "plc", "co", "company", "gmbh", "ag", "se", "sa", "kg", "the"}
    return " ".join([word for word in words if word not in legal] or words)

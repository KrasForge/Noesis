"""Files whose publisher answers with a signed link on a storage host.

The runtime refuses a redirect to another host. The US and UN sanctions lists are published that way, so their sources
name the storage hosts they may be sent to. Every other rule stays: HTTPS, public addresses, one byte limit, and no
redirect from the storage host to a third one. The link itself is a credential and is not returned."""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection
from typing import Any


class _Stop(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _location(url: str, headers: dict[str, str], timeout: float) -> str | None:
    """Where ``url`` redirects to, without reading or following anything."""
    from src.ingestion.source_pack_runtime import USER_AGENT

    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers})
    try:
        with urllib.request.build_opener(_Stop()).open(request, timeout=timeout):
            return None
    except urllib.error.HTTPError as answer:
        with answer:
            target = answer.headers.get("Location") if answer.code in {301, 302, 303, 307, 308} else None
        return urllib.parse.urljoin(url, target) if target else None
    except OSError:
        return None  # the ordinary request reports what is wrong


def transport(hosts: Collection[str], max_bytes: int, *, fetch: Callable[..., Any] | None = None,
              locate: Callable[..., str | None] = _location) -> Callable[..., dict[str, Any]]:
    """The runtime's transport, which may also be sent to one of ``hosts``."""
    from src.ingestion.source_pack_runtime import HTTPSPageAdapter, _validate_redirect

    fetch = fetch or HTTPSPageAdapter._request

    def request(*, url: str, params: Any, headers: Any, timeout: float) -> dict[str, Any]:
        target = locate(url, dict(headers), timeout) if hosts and not params else None
        if target is None or (urllib.parse.urlsplit(target).hostname or "").casefold() not in hosts:
            return dict(fetch(url=url, params=params, headers=headers, timeout=timeout, max_bytes=max_bytes))
        _validate_redirect(target, target)
        answer = dict(fetch(url=target, params={}, headers=headers, timeout=timeout, max_bytes=max_bytes))
        return {**answer, "final_url": url}

    return request

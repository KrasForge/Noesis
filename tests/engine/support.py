"""An empty warehouse, and documents for it."""

from __future__ import annotations

from pathlib import Path
from typing import Any


from noesis.kb.store import Document
from noesis.service import Service
from noesis.settings import Settings

CLAIM = "Acme acquired Beta in 2024."


def world(tmp_path: Path, **settings: Any) -> Service:
    nothing = tmp_path / "nothing"
    return Service(Settings(tmp_path / "home", nothing, nothing, nothing, memory="512MB", threads=2, **settings))


def article(number: int, text: str, **more: Any) -> Document:
    """A story of a paper of its own."""
    return Document(**{"text": text, "source_key": f"paper{number}", "title": f"Story {number}", "publisher": f"Paper {number}",
                       "url": f"https://paper{number}.example/story", "valid_at": "2024-06-01"} | more)


REPORTS = ("The takeover is done. Acme acquired Beta in 2024. Our reporter saw the signed contract in the land registry.",
           "Staff were told on Monday morning. In 2024 Acme acquired Beta. Two members of the works council confirmed it to us.")


def two_reports(service: Service) -> list[Any]:
    return [service.warehouse.ingest(article(n, text)) for n, text in enumerate(REPORTS, 1)]

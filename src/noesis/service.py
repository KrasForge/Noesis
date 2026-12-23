"""What Noesis can do, in one place."""

from __future__ import annotations

import json
from functools import cached_property
from typing import Any

from .control import Control
from .errors import NoesisError
from .kb.search import search
from .kb.store import Document, Warehouse
from .settings import Settings
from .times import AsOf

MAX_LIMIT = 200


def _limit(value: int, most: int = MAX_LIMIT) -> int:
    if not 1 <= value <= most:
        raise NoesisError("invalid_query", f"limit is 1 to {most}")
    return value


class Service:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    @cached_property
    def warehouse(self) -> Warehouse:
        return Warehouse(self.settings.warehouse, self.settings.memory, self.settings.threads)

    @cached_property
    def control(self) -> Control:
        return Control(self.settings.control)

    def close(self) -> None:
        for name in ("warehouse", "control"):
            if name in self.__dict__:
                getattr(self, name).close()

    # Evidence

    def search_evidence(
        self,
        query: str,
        area: str | None = None,
        limit: int = 10,
        valid_at: str | None = None,
        recorded_at: str | None = None,
    ) -> dict[str, Any]:
        as_of = AsOf.of(valid_at, recorded_at)
        hits = search(self.warehouse, query, as_of, area=area, limit=_limit(limit))
        return {"query": query, "as_of": as_of.as_dict(), "hits": [hit.as_dict() for hit in hits]}

    # Matching, reviews and monitors

    def list_review_queue(
        self,
        area: str | None = None,
        kind: str | None = None,
        status: str | None = "open",
        limit: int = 20,
        after: int | None = None,
    ) -> dict[str, Any]:
        """The queue; or with ``after`` every change since that event, for an inbox that keeps up with it."""
        if after is not None:
            return self.control.review_events(after, _limit(limit))
        return self.control.reviews(
            area=area, kind=kind, status=None if status == "all" else status, limit=_limit(limit)
        )

    def resolve_review_item(
        self, item_id: str, decision: str, note: str | None = None, actor: str = "local"
    ) -> dict[str, Any]:
        return self.control.resolve(item_id, decision, actor, note)

    # Work in the background

    def drain(self) -> int:
        """Take documents from the queue. One that is wrong is marked failed, with the reason."""
        done = 0
        while waiting := self.control.waiting():
            jobs: list[tuple[int, Any]] = []
            for row in waiting:
                try:
                    given = json.loads(row["document"])
                    at = given.pop("recorded_at", None)
                    jobs.append(
                        (
                            row["sequence"],
                            self.warehouse.ingest_later(
                                Document(**given | {"upstream": tuple(given.get("upstream", ()))}), recorded_at=at
                            ),
                        )
                    )
                except (NoesisError, TypeError, ValueError) as error:
                    self.control.ingested(row["sequence"], "failed", str(error))
            for sequence, job in jobs:
                try:
                    self.control.ingested(sequence, "done", job.result().pub_id)
                    done += 1
                except NoesisError as error:
                    self.control.ingested(sequence, "failed", str(error))
        return done

"""What every area's monitor does the same way.

A monitor is an ordinary subscription (:class:`src.kb.subscriptions.SubscriptionStore`). An area says what is watched
(``create``), what the current items are (``snapshot``) and what a change means (``notices``). This class finds the
watermark, has the subscription store compare, and returns the notices.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any, ClassVar, NamedTuple


class Event(NamedTuple):
    """One change that the subscription store found."""

    event_id: str
    event_type: str
    key: str
    before: str | None
    after: str | None


class Snapshot(NamedTuple):
    """``result`` is compared with the last one. ``context`` is not: it only goes on to ``notices``."""

    result: dict[str, Any]
    withheld: int = 0
    context: Any = None


class AreaMonitor:
    KIND: ClassVar[str]  # of the subscription's query: "labour-monitor"
    TITLE: ClassVar[str]  # with its article: "a labour monitor"
    ERROR: ClassVar[type[Exception]]  # takes a code and a message
    READ_SCOPE: ClassVar[str]
    WITHHELD: ClassVar[str | None] = None  # name in the answer for the number of items held back
    NOTE: ClassVar[str | None] = None
    authorize: ClassVar[Callable[..., Any]]  # the area's own function, as a staticmethod

    def __init__(self, conn: Any, store: Any, *, initialize: bool = True) -> None:
        from src.kb.subscriptions import SubscriptionStore

        self.conn = conn
        self.store = store
        self.now = store.now
        self.subscriptions = SubscriptionStore(conn, initialize=initialize)

    # What an area provides

    def snapshot(self, subscription: Mapping[str, Any], scopes: set[str]) -> Snapshot:
        """All items as they are now, and how many were held back."""
        raise NotImplementedError

    def notices(
        self, event: Event, subscription: Mapping[str, Any], scopes: set[str], context: Any
    ) -> list[dict[str, Any]]:
        raise NotImplementedError

    # What is the same for all

    def _subscription(self, subscription_id: str, principal_id: str, scopes: set[str]) -> dict[str, Any]:
        subscription = self.subscriptions.inspect(subscription_id, principal_id=principal_id, scopes=scopes)
        if subscription["query"].get("kind") != self.KIND:
            raise self.ERROR("monitor_not_found", f"subscription is not {self.TITLE}")
        return subscription

    def current_watermark(self, namespace: str) -> int:
        """The latest one that was committed. An area that commits its own overrides this."""
        row = self.conn.execute(
            "SELECT max(watermark) FROM knowledge_subscription_watermarks WHERE namespace=?", [namespace]
        ).fetchone()
        if row is None or row[0] is None:
            raise self.ERROR(
                "watermark_uncommitted",
                "no committed watermark yet; source-pack runs and the maintenance orchestrator commit them",
            )
        return int(row[0])

    def run(
        self, subscription_id: str, watermark: int | None = None, *, principal_id: str, scopes: Iterable[str]
    ) -> dict[str, Any]:
        scopes = set(scopes)
        subscription = self._subscription(subscription_id, principal_id, scopes)
        namespace = subscription["namespace"]
        self.authorize(namespace, scopes, self.READ_SCOPE)
        watermark = self.current_watermark(namespace) if watermark is None else int(watermark)
        found = self.snapshot(subscription, scopes)
        evaluated = self.subscriptions.evaluate(
            subscription_id,
            watermark,
            found.result,
            principal_id=principal_id,
            scopes=scopes,
            observed_at_ms=self.now(),
        )
        notifications: list[dict[str, Any]] = []
        for event_id in evaluated.get("event_ids", []):
            row = self.conn.execute(
                "SELECT event_type, object_key, before_json, after_json FROM knowledge_subscription_events "
                "WHERE event_id=?",
                [event_id],
            ).fetchone()
            notifications.extend(self.notices(Event(event_id, *row), subscription, scopes, found.context))
        return {
            "subscription_id": subscription_id,
            "status": evaluated["status"],
            "watermark": watermark,
            "notifications": notifications,
            **({self.WITHHELD: found.withheld} if self.WITHHELD else {}),
            "delivery": subscription["delivery"],
            **({"note": self.NOTE} if self.NOTE else {}),
        }

    def poll(
        self, subscription_id: str, *, principal_id: str, scopes: Iterable[str], cursor: str = ""
    ) -> dict[str, Any]:
        scopes = set(scopes)
        subscription = self._subscription(subscription_id, principal_id, scopes)
        self.authorize(subscription["namespace"], scopes, self.READ_SCOPE)
        return self.subscriptions.poll(subscription_id, principal_id=principal_id, scopes=scopes, cursor=cursor)


__all__ = ["AreaMonitor", "Event", "Snapshot"]

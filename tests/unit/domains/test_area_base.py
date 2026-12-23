"""The shared part of monitors and of matching decisions, with an area made up for the test."""

from __future__ import annotations

import json

import duckdb
import pytest

from src.kb.area_monitor import AreaMonitor, Snapshot
from src.kb.area_review import SharedMatches, decided, must_be_decided, reason_to_undo

WHO = {"principal_id": "reader", "scopes": {"knowledge:read", "knowledge:write", "namespace:demo", "operator"}}


class DemoError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class Store:
    now = staticmethod(lambda: 1_000)


def allow(namespace, scopes, required):
    if required not in scopes:
        raise DemoError("unauthorized", required)


class DemoMonitor(AreaMonitor):
    KIND, TITLE, ERROR, READ_SCOPE = "demo-monitor", "a demo monitor", DemoError, "knowledge:read"
    WITHHELD = "held_back"
    authorize = staticmethod(allow)
    items: list = []

    def snapshot(self, subscription, scopes):
        return Snapshot({"items": self.items, "coverage": {"complete": True}}, withheld=2, context="beside the items")

    def notices(self, event, subscription, scopes, context):
        return [{"type": event.event_type, "item": json.loads(event.after or "null"), "context": context}]


def subscribe(monitor, kind="demo-monitor"):
    return monitor.subscriptions.create(
        {
            "namespace": "demo", "domain": "economic", "query": {"operation": "search", "kind": kind},
            "filters": {}, "cadence": {"trigger": "watermark"}, "delivery": {"kind": "poll"},
        },
        kind, **WHO,
    )["subscription_id"]


@pytest.fixture
def monitor():
    return DemoMonitor(duckdb.connect(), Store())


def test_a_change_is_reported_once(monitor):
    subscription = subscribe(monitor)
    monitor.subscriptions.commit_watermark("demo", 1, kind="ingestion", detail={})
    monitor.items = []
    monitor.run(subscription, **WHO)
    monitor.subscriptions.commit_watermark("demo", 2, kind="ingestion", detail={})
    monitor.items = [{"id": "a", "value": 1}]
    found = monitor.run(subscription, **WHO)
    assert found["watermark"] == 2 and found["held_back"] == 2 and "note" not in found
    assert [(n["type"], n["item"]["id"], n["context"]) for n in found["notifications"]] == [
        ("added", "a", "beside the items")]
    assert monitor.run(subscription, 2, **WHO)["watermark"] == 2
    events = monitor.poll(subscription, **WHO)["events"]
    assert len([e for e in events if e["event_type"] == "added"]) == 1


def test_what_is_refused(monitor):
    subscription, other = subscribe(monitor), subscribe(monitor, "other-monitor")
    for call, code in (
        (lambda: monitor.run(subscription, **WHO), "watermark_uncommitted"),
        (lambda: monitor.run(other, 1, **WHO), "monitor_not_found"),
        (lambda: monitor.poll(other, **WHO), "monitor_not_found"),
    ):
        with pytest.raises(DemoError) as error:
            call()
        assert error.value.code == code


def test_a_decision_needs_a_reason():
    assert decided(DemoError, "accept", " same id ") == ("accepted", "same id")
    assert decided(DemoError, "reject", "other id") == ("rejected", "other id")
    assert reason_to_undo(DemoError, " wrong ") == "wrong"
    must_be_decided(DemoError, "accepted", "match")
    for call, code in (
        (lambda: decided(DemoError, "accept", " "), "invalid_decision"),
        (lambda: decided(DemoError, "maybe", "why"), "invalid_decision"),
        (lambda: reason_to_undo(DemoError, None), "invalid_decision"),
        (lambda: must_be_decided(DemoError, "proposed", "match"), "invalid_state"),
    ):
        with pytest.raises(DemoError) as error:
            call()
        assert error.value.code == code


def test_an_area_lists_only_its_own_pairs():
    class Service:
        def candidates(self, namespace, *, scopes, record_key):
            return [{"left_key": a, "right_key": b} for a, b in (("demo:1", "x:1"), ("x:1", "demo:2"), ("x:1", "x:2"))]

    class Demo(SharedMatches):
        PREFIX, service = "demo:", Service()
        view = staticmethod(lambda one: one["right_key"])

    assert Demo().candidates("demo", scopes=set()) == ["x:1", "demo:2"]

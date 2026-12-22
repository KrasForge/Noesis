"""The outbox delivers to JetStream: stored means delivered, a failure is retried by the outbox."""

import json
import sys
import types

import duckdb
import pytest

from src.kb.subscription_delivery_worker import SubscriptionDeliveryWorker
from src.kb.subscriptions import SubscriptionError, SubscriptionStore

SCOPES = {"knowledge:subscriptions:read", "knowledge:subscriptions:write",
          "knowledge:subscriptions:deliver", "namespace:research:read"}
AUTH = {"principal_id": "alice", "scopes": SCOPES}
ENV = {"NOESIS_NATS_URL": "nats://nats.test:4222"}


class FakeNats(types.ModuleType):
    def __init__(self):
        super().__init__("nats")
        self.sent, self.connections, self.down, self.streams = [], 0, False, {}

    async def connect(self, url, **options):
        if self.down:
            raise ConnectionRefusedError("no server")
        assert options["allow_reconnect"] is False
        self.connections += 1
        fake = self

        class Client:
            is_connected = True

            def jetstream(self, timeout):
                return self

            async def stream_info(self, name):
                if name not in fake.streams:
                    raise type("NotFoundError", (Exception,), {"code": 404})()

            async def add_stream(self, name, subjects, max_age):
                fake.streams[name] = subjects

            async def publish(self, subject, body, *, stream, headers):
                fake.sent.append((subject, json.loads(body), stream, headers["Nats-Msg-Id"]))

            async def close(self):
                pass
        return Client()


def config(**destination):
    return {"enabled": True, "principal_id": "alice", "scopes": sorted(SCOPES), "destinations": [
        {"kind": "queue", "ref": "suite", "url_env": "NOESIS_NATS_URL", "subject": "noesis.watches.changed",
         "stream": "NOESIS", "timeout_s": 2, **destination}]}


def event(store, key):
    subscription = store.create({"namespace": "research", "query": {"operation": "search", "text": key},
                                 "delivery": {"kind": "queue", "destination_ref": "suite"}}, key, **AUTH)
    store.evaluate(subscription["subscription_id"], 1, {"items": [{"id": key}], "coverage": {"complete": True}}, **AUTH)


def test_events_reach_the_stream_once_and_an_outage_only_delays_them(monkeypatch):
    fake = FakeNats()
    monkeypatch.setitem(sys.modules, "nats", fake)
    conn = duckdb.connect(":memory:")
    store = SubscriptionStore(conn)
    store.commit_watermark("research", 1)
    event(store, "one")
    clock = [10**13]
    worker = SubscriptionDeliveryWorker(conn, config(), environ=ENV, now=lambda: clock[0])
    fake.down = True
    assert worker.tick("w")["retrying"] == 1 and not fake.sent
    fake.down = False
    clock[0] += 3_600_000
    event(store, "two")
    assert worker.tick("w")["delivered"] == 2
    assert worker.tick("w")["attempted"] == 0
    assert fake.connections == 1 and fake.streams == {"NOESIS": ["noesis.watches.changed"]}
    for subject, payload, stream, message_id in fake.sent:
        assert (subject, stream) == ("noesis.watches.changed", "NOESIS")
        assert message_id == payload["event_id"]


def test_configuration_is_checked_before_anything_is_claimed(monkeypatch):
    monkeypatch.setitem(sys.modules, "nats", FakeNats())
    conn = duckdb.connect(":memory:")
    with pytest.raises(SubscriptionError):
        SubscriptionDeliveryWorker(conn, config(subject=None), environ=ENV)
    with pytest.raises(ValueError):
        SubscriptionDeliveryWorker(conn, config(subject="noesis.>"), environ=ENV)
    with pytest.raises(SubscriptionError):
        SubscriptionDeliveryWorker(conn, config(), environ={})
    monkeypatch.setitem(sys.modules, "nats", None)
    with pytest.raises(RuntimeError, match="nats-py"):
        SubscriptionDeliveryWorker(conn, config(), environ=ENV)

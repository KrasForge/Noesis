"""NATS JetStream as a destination of the subscription outbox (delivery kind ``queue``).

``nats-py`` is optional: it is imported when a destination is configured. A delivery counts only when
the stream has stored it, and the event ID is the message ID, so a repeated send after a crash is
dropped by the server within its deduplication window.
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
from typing import Any

_SUBJECT = re.compile(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*")

STREAM_MAX_AGE_S = 30 * 24 * 3600


class NatsTransport:
    """Callable like the webhook transport. One connection, on an event loop in a thread of its own,
    because the delivery worker is synchronous."""

    def __init__(self, url: str, subject: str, *, stream: str | None = None, timeout: float = 10):
        try:
            import nats
        except ImportError as exc:
            raise RuntimeError("a NATS destination needs the nats-py package") from exc
        if not _SUBJECT.fullmatch(subject) or not 0 < timeout <= 20:
            raise ValueError("a literal subject and a timeout in (0,20] seconds are required")
        self._nats, self.url, self.subject, self.stream, self.timeout = nats, url, subject, stream, timeout
        self._client: Any = None
        self._loop = asyncio.new_event_loop()
        threading.Thread(target=self._loop.run_forever, name="noesis-nats", daemon=True).start()

    def __call__(self, payload: Any, *, idempotency_key: str) -> None:
        sending = asyncio.run_coroutine_threadsafe(self._send(json.dumps(payload).encode(), idempotency_key), self._loop)
        try:
            sending.result(self.timeout * 2)
        except TimeoutError:
            sending.cancel()
            raise RuntimeError("NATS did not answer in time") from None

    async def _send(self, body: bytes, message_id: str) -> None:
        if self._client is None or not self._client.is_connected:
            if self._client is not None:
                await self._client.close()
            # The outbox retries with backoff, so a dead server must fail here and not be waited for.
            self._client = await self._nats.connect(
                self.url, connect_timeout=self.timeout, allow_reconnect=False, name="noesis-outbox")
            await self._ensure_stream(self._client.jetstream(timeout=self.timeout))
        await self._client.jetstream(timeout=self.timeout).publish(
            self.subject, body, stream=self.stream, headers={"Nats-Msg-Id": message_id, "Content-Type": "application/json"})

    async def _ensure_stream(self, jetstream: Any) -> None:
        """Create the configured stream if the server has none of that name. An existing one is left as it is."""
        if self.stream is None:
            return
        try:
            await jetstream.stream_info(self.stream)
        except Exception as exc:
            if getattr(exc, "code", None) != 404:
                raise
            await jetstream.add_stream(name=self.stream, subjects=[self.subject], max_age=STREAM_MAX_AGE_S)

    def close(self) -> None:
        if self._client is not None:
            asyncio.run_coroutine_threadsafe(self._client.close(), self._loop).result(self.timeout)
        self._loop.call_soon_threadsafe(self._loop.stop)

"""What people and jobs still have to do: ``control_state.sqlite`` in WAL mode (NOESIS-202, 208).

One queue of reviews and one list of watches for all areas. Each change of a review is also an event with a number, so
that an inbox like Modulo's asks for "everything after 41" and misses nothing.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

from ..errors import NoesisError
from ..kb.text import sha256
from ..times import now
from .intake import (
    EXPORT_CONTRACT,
    EXPORT_VERIFICATION_CONTRACT,
    INTAKE_TABLES,
    MODE_SLUGS,
    MODES,
    IntakeAuthorizationError,
    IntakeLedger,
    ModeSpec,
    command_intake_mode,
    export_intake_mode,
    export_modulo_intake_handoff,
    inspect_intake_mode,
    list_intake_modes,
    migrate_intake_schema,
    normalize_mode,
    preflight_intake_mode,
    route_intake_mode,
    start_intake_mode,
    validate_exit_artifact,
    verify_intake_mode_export,
)

__all__ = [
    "Control",
    "DECISIONS",
    "EXPORT_CONTRACT",
    "EXPORT_VERIFICATION_CONTRACT",
    "INTAKE_TABLES",
    "IntakeAuthorizationError",
    "IntakeLedger",
    "MODES",
    "MODE_SLUGS",
    "ModeSpec",
    "TABLES",
    "command_intake_mode",
    "export_intake_mode",
    "export_modulo_intake_handoff",
    "inspect_intake_mode",
    "list_intake_modes",
    "migrate_intake_schema",
    "normalize_mode",
    "preflight_intake_mode",
    "route_intake_mode",
    "start_intake_mode",
    "validate_exit_artifact",
    "verify_intake_mode_export",
]

TABLES = """
CREATE TABLE IF NOT EXISTS review_items (id TEXT PRIMARY KEY, kind TEXT NOT NULL, area TEXT, subject TEXT NOT NULL,
  payload TEXT NOT NULL, priority REAL NOT NULL, status TEXT NOT NULL CHECK (status IN ('open','accepted','rejected','deferred','superseded')),
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, decided_by TEXT, note TEXT, UNIQUE (kind, area, subject));
CREATE INDEX IF NOT EXISTS review_open ON review_items (status, priority DESC, created_at);
CREATE TABLE IF NOT EXISTS review_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, item_id TEXT NOT NULL, at TEXT NOT NULL,
  status TEXT NOT NULL, actor TEXT NOT NULL, note TEXT);
CREATE TABLE IF NOT EXISTS watches (id TEXT PRIMARY KEY, kind TEXT NOT NULL, area TEXT, spec TEXT NOT NULL, owner TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active','paused','deleted')), state TEXT NOT NULL, created_at TEXT NOT NULL, checked_at TEXT);
CREATE TABLE IF NOT EXISTS watch_alerts (sequence INTEGER PRIMARY KEY AUTOINCREMENT, watch_id TEXT NOT NULL, area TEXT,
  kind TEXT NOT NULL, at TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ingest_queue (sequence INTEGER PRIMARY KEY AUTOINCREMENT, document TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('waiting','done','failed')), queued_at TEXT NOT NULL, result TEXT);
CREATE INDEX IF NOT EXISTS ingest_waiting ON ingest_queue (status, sequence);
CREATE TABLE IF NOT EXISTS cursors (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS review_events_stay BEFORE UPDATE ON review_events BEGIN SELECT RAISE(ABORT, 'events never change'); END;
CREATE TRIGGER IF NOT EXISTS review_events_remain BEFORE DELETE ON review_events BEGIN SELECT RAISE(ABORT, 'events never change'); END;
"""
DECISIONS = ("accepted", "rejected", "deferred")
WAIT_SECONDS = 30.0


class Control:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._local = threading.local()
        self._all: list[sqlite3.Connection] = []
        self._lock = threading.Lock()  # one writer of this process at a time; others wait in SQLite
        self._closed = False
        self._db().executescript(TABLES)
        migrate_intake_schema(self._db())

    @property
    def intake(self) -> IntakeLedger:
        return IntakeLedger(self)

    def _db(self) -> sqlite3.Connection:
        """A connection for each thread. Readers never wait in WAL mode."""
        found: sqlite3.Connection | None = getattr(self._local, "db", None)
        if self._closed:
            raise NoesisError("closed", "the control database is closed")
        if found is None:
            found = sqlite3.connect(self.path, timeout=WAIT_SECONDS, isolation_level=None, check_same_thread=False)
            found.row_factory = sqlite3.Row
            found.execute("PRAGMA journal_mode = WAL")
            found.execute("PRAGMA synchronous = NORMAL")
            self._local.db = found
            self._all.append(found)
        return found

    def close(self) -> None:
        with self._lock:
            self._closed = True
            for db in self._all:
                db.close()

    @contextlib.contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        db = self._db()
        with self._lock:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    def rows(self, sql: str, values: Iterable[Any] = ()) -> list[dict[str, Any]]:
        return [dict(row) for row in self._db().execute(sql, tuple(values)).fetchall()]

    def healthy(self) -> bool:
        return bool(self._db().execute("PRAGMA integrity_check").fetchone()[0] == "ok")

    # Reviews

    def propose(
        self,
        kind: str,
        area: str | None,
        items: Mapping[str, tuple[float, Mapping[str, Any]]],
        *,
        complete: str | None = None,
    ) -> dict[str, int]:
        """Put pairs or claims before a person: {subject: (priority, payload)}.

        A subject that was decided stays decided. ``complete`` says these are all there are whose subject starts with it: open
        ones that are missing are closed as superseded, and one that comes back is opened again.
        """
        added = reopened = closed = 0
        with self.write() as db:
            at = now()
            there = {
                row["subject"]: row
                for row in db.execute(
                    "SELECT id, subject, status, payload FROM review_items WHERE kind = ? AND area IS ?", (kind, area)
                )
            }
            for subject, (priority, payload) in items.items():
                body, before = json.dumps(payload, sort_keys=True, ensure_ascii=False), there.get(subject)
                if before is None:
                    name = sha256(json.dumps([kind, area, subject]))[:24]
                    db.execute(
                        "INSERT INTO review_items VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, NULL, NULL)",
                        (name, kind, area, subject, body, priority, at, at),
                    )
                    self._event(db, name, at, "open", "noesis", None)
                    added += 1
                elif before["status"] == "superseded":
                    db.execute(
                        "UPDATE review_items SET status = 'open', payload = ?, priority = ?, updated_at = ? WHERE id = ?",
                        (body, priority, at, before["id"]),
                    )
                    self._event(db, before["id"], at, "open", "noesis", "it is there again")
                    reopened += 1
                elif before["status"] == "open" and before["payload"] != body:
                    db.execute(
                        "UPDATE review_items SET payload = ?, priority = ?, updated_at = ? WHERE id = ?",
                        (body, priority, at, before["id"]),
                    )
            for subject, before in there.items() if complete is not None else ():
                if (
                    subject.startswith(complete or "")
                    and subject not in items
                    and before["status"] in ("open", "deferred")
                ):
                    db.execute(
                        "UPDATE review_items SET status = 'superseded', updated_at = ? WHERE id = ?", (at, before["id"])
                    )
                    self._event(db, before["id"], at, "superseded", "noesis", "the newest data no longer ask this")
                    closed += 1
        return {"added": added, "reopened": reopened, "superseded": closed}

    @staticmethod
    def _event(db: sqlite3.Connection, item: str, at: str, status: str, actor: str, note: str | None) -> None:
        db.execute(
            "INSERT INTO review_events (item_id, at, status, actor, note) VALUES (?, ?, ?, ?, ?)",
            (item, at, status, actor, note),
        )

    @staticmethod
    def _item(row: dict[str, Any]) -> dict[str, Any]:
        return row | {"payload": json.loads(row["payload"])}

    def reviews(
        self, *, area: str | None = None, kind: str | None = None, status: str | None = "open", limit: int = 20
    ) -> dict[str, Any]:
        where, values = ["true"], list[Any]()
        for name, value in (("area", area), ("kind", kind), ("status", status)):
            if value is not None:
                where.append(f"{name} = ?")
                values.append(value)
        condition = " AND ".join(where)
        rows = self.rows(
            f"SELECT * FROM review_items WHERE {condition} ORDER BY priority DESC, created_at, id LIMIT ?",
            [*values, limit],
        )
        total = self.rows(f"SELECT count(*) AS n FROM review_items WHERE {condition}", values)[0]["n"]
        return {"items": [self._item(row) for row in rows], "total": total}

    def review_events(self, after: int, limit: int = 100) -> dict[str, Any]:
        rows = self.rows(
            "SELECT e.sequence, e.at, e.status, e.actor, e.note, e.item_id, i.kind, i.area, i.subject, i.payload "
            "FROM review_events e JOIN review_items i ON i.id = e.item_id WHERE e.sequence > ? "
            "ORDER BY e.sequence LIMIT ?",
            (after, limit),
        )
        return {"events": [self._item(row) for row in rows], "cursor": rows[-1]["sequence"] if rows else after}

    def resolve(self, item: str, decision: str, actor: str, note: str | None = None) -> dict[str, Any]:
        """Decide an item. The same decision again changes nothing; another one is refused, so that nobody is overruled
        without noticing."""
        if decision not in DECISIONS:
            raise NoesisError("invalid_decision", f"a decision is one of {', '.join(DECISIONS)}")
        with self.write() as db:
            row = db.execute("SELECT * FROM review_items WHERE id = ?", (item,)).fetchone()
            if row is None:
                raise NoesisError("unknown_review", f"there is no review item {item!r}")
            if row["status"] != decision:
                if row["status"] not in ("open", "deferred"):
                    raise NoesisError(
                        "already_decided",
                        f"{item} is {row['status']} already"
                        + (f", by {row['decided_by']}" if row["decided_by"] else ""),
                    )
                at = now()
                db.execute(
                    "UPDATE review_items SET status = ?, decided_by = ?, note = ?, updated_at = ? WHERE id = ?",
                    (decision, actor, note, at, item),
                )
                self._event(db, item, at, decision, actor, note)
        return self._item(self.rows("SELECT * FROM review_items WHERE id = ?", (item,))[0])

    # Watches

    def add_watch(self, kind: str, area: str | None, spec: Mapping[str, Any], owner: str) -> dict[str, Any]:
        body = json.dumps(spec, sort_keys=True, ensure_ascii=False)
        name = sha256(json.dumps([kind, area, body, owner]))[:24]
        with self.write() as db:
            db.execute(
                "INSERT INTO watches VALUES (?, ?, ?, ?, ?, 'active', '{}', ?, NULL) "
                "ON CONFLICT (id) DO UPDATE SET status = 'active'",
                (name, kind, area, body, owner, now()),
            )
        return self.watch(name)

    @staticmethod
    def _watch(row: dict[str, Any]) -> dict[str, Any]:
        return row | {"spec": json.loads(row["spec"]), "state": json.loads(row["state"])}

    def watch(self, name: str) -> dict[str, Any]:
        rows = self.rows("SELECT * FROM watches WHERE id = ? AND status <> 'deleted'", (name,))
        if not rows:
            raise NoesisError("unknown_monitor", f"there is no monitor {name!r}")
        return self._watch(rows[0])

    def watches(self, area: str | None = None, *, active: bool = False) -> list[dict[str, Any]]:
        rows = self.rows(
            "SELECT * FROM watches WHERE status IN ('active', ?) AND (? IS NULL OR area = ?) ORDER BY created_at, id",
            ("active" if active else "paused", area, area),
        )
        return [self._watch(row) for row in rows]

    def set_watch(self, name: str, status: str) -> None:
        self.watch(name)
        with self.write() as db:
            db.execute("UPDATE watches SET status = ? WHERE id = ?", (status, name))

    def checked(
        self, watch: str, area: str | None, state: Mapping[str, Any], alerts: Iterable[tuple[str, Mapping[str, Any]]]
    ) -> int:
        """Keep the state a watch found and its alerts, both or neither."""
        count = 0
        with self.write() as db:
            at = now()
            db.execute(
                "UPDATE watches SET state = ?, checked_at = ? WHERE id = ?",
                (json.dumps(state, sort_keys=True), at, watch),
            )
            for kind, detail in alerts:
                db.execute(
                    "INSERT INTO watch_alerts (watch_id, area, kind, at, detail) VALUES (?, ?, ?, ?, ?)",
                    (watch, area, kind, at, json.dumps(detail, ensure_ascii=False)),
                )
                count += 1
        return count

    def alerts(
        self, *, after: int = 0, area: str | None = None, watch: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        rows = self.rows(
            "SELECT * FROM watch_alerts WHERE sequence > ? AND (? IS NULL OR area = ?) AND (? IS NULL OR watch_id = ?) "
            "ORDER BY sequence LIMIT ?",
            (after, area, area, watch, watch, limit),
        )
        return {
            "alerts": [row | {"detail": json.loads(row["detail"])} for row in rows],
            "cursor": rows[-1]["sequence"] if rows else after,
        }

    # The queue for documents that come while another process has the warehouse, and small values to remember

    def enqueue(self, document: Mapping[str, Any]) -> int:
        with self.write() as db:
            return int(
                db.execute(
                    "INSERT INTO ingest_queue (document, status, queued_at) VALUES (?, 'waiting', ?)",
                    (json.dumps(document, ensure_ascii=False), now()),
                ).lastrowid
                or 0
            )

    def waiting(self, limit: int = 32) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT sequence, document FROM ingest_queue WHERE status = 'waiting' ORDER BY sequence LIMIT ?", (limit,)
        )

    def ingested(self, sequence: int, status: str, result: str) -> None:
        """The text is in the warehouse now, so the queue does not keep it. A failed document stays."""
        with self.write() as db:
            db.execute(
                "UPDATE ingest_queue SET status = ?, result = ?, document = CASE WHEN ? = 'done' THEN '{}' ELSE document END "
                "WHERE sequence = ?",
                (status, result, status, sequence),
            )

    def cursor(self, name: str) -> str | None:
        rows = self.rows("SELECT value FROM cursors WHERE name = ?", (name,))
        return str(rows[0]["value"]) if rows else None

    def set_cursor(self, name: str, value: str) -> None:
        with self.write() as db:
            db.execute(
                "INSERT INTO cursors VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                (name, value),
            )

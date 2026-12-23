"""The warehouse: one DuckDB file with one writer (NOESIS-202).

A thread owns every write. It takes what is waiting, up to ``BATCH`` jobs, runs them in one transaction, and answers
each caller. If a batch fails it is rolled back and its jobs run one by one, so a bad document hurts nobody else.
Readers use cursors of the same connection: they see the last commit and never wait for the writer.

Nothing is changed or deleted. A changed document is a new *revision* of its source; a withdrawn one is a revision that
says so. Each has ``valid_at`` (since when the world has it) and ``recorded_at`` (since when this warehouse has it).
"""

from __future__ import annotations

import contextlib
import json
import queue
import threading
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import Future
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, TypeVar

import duckdb
import pyarrow as pa

from ..errors import NoesisError
from ..origins import attribution, canonical
from ..times import AsOf, now, parse
from ..verifier.statement import kind, stems
from . import text as texts

T = TypeVar("T")
#: Lists go to DuckDB as JSON text. For each element of a Python list its binding looks for pandas, numpy and others
#: again, which takes a hundred times as long as the search and keeps all other threads waiting.
LISTED = "(SELECT unnest(CAST({} AS VARCHAR[])))"
BATCH = 32
MAX_CHARS = 5_000_000
TABLES = (
    """CREATE TABLE IF NOT EXISTS documents (doc_sha256 TEXT PRIMARY KEY, body TEXT NOT NULL, chars BIGINT NOT NULL,
       bytes BIGINT NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS spans (span_id BIGINT NOT NULL, doc_sha256 TEXT NOT NULL, start_char BIGINT NOT NULL,
       end_char BIGINT NOT NULL, quote_sha256 TEXT NOT NULL, words INTEGER NOT NULL, claim_kind TEXT,
       vector FLOAT[{texts.DIMENSIONS}] NOT NULL)""",
    "CREATE TABLE IF NOT EXISTS postings (term TEXT NOT NULL, span_id BIGINT NOT NULL, tf INTEGER NOT NULL)",
    """CREATE TABLE IF NOT EXISTS publications (pub_id TEXT PRIMARY KEY, source_key TEXT NOT NULL, revision INTEGER NOT NULL,
       doc_sha256 TEXT NOT NULL, area TEXT, title TEXT, url TEXT, canonical_url TEXT, publisher TEXT, upstream TEXT NOT NULL,
       valid_at TEXT NOT NULL, recorded_at TEXT NOT NULL, withdrawn BOOLEAN NOT NULL)""",
    """CREATE OR REPLACE VIEW claims AS SELECT span_id, doc_sha256, start_char, end_char, quote_sha256, claim_kind
       FROM spans WHERE claim_kind IS NOT NULL""",
)
#: The newest revision of each source that could be known at (valid_at, recorded_at), if it was not withdrawn.
VISIBLE = """visible AS (SELECT * FROM (SELECT * FROM publications WHERE valid_at <= $valid AND recorded_at <= $recorded
  QUALIFY row_number() OVER (PARTITION BY source_key ORDER BY recorded_at DESC, revision DESC) = 1) WHERE NOT withdrawn)"""


@dataclass(frozen=True)
class Document:
    text: str
    source_key: str
    title: str | None = None
    url: str | None = None
    publisher: str | None = None
    area: str | None = None
    valid_at: str | None = None
    upstream: tuple[str, ...] = ()  # addresses it says it was taken from


@dataclass(frozen=True)
class Publication:
    """One revision of one source."""

    pub_id: str
    source_key: str
    revision: int
    doc_sha256: str
    area: str | None
    title: str | None
    url: str | None
    canonical_url: str | None
    publisher: str | None
    upstream: tuple[str, ...]
    valid_at: str
    recorded_at: str
    withdrawn: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self) | {"upstream": list(self.upstream)}

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Publication:
        return cls(**{**value, "upstream": tuple(value["upstream"])})


_FIELDS = tuple(Publication.__dataclass_fields__)


def publication(row: Sequence[Any]) -> Publication:
    value = dict(zip(_FIELDS, row, strict=True))
    return Publication.from_dict(value | {"upstream": json.loads(value["upstream"])})


@dataclass
class _Job:
    work: Callable[[duckdb.DuckDBPyConnection], Any]
    future: Future[Any] = field(default_factory=Future)


class _Places:
    """A semaphore that serves in the order of arrival. With the one of Python, a thread that comes back at once is
    faster than one that has to wake up first, and somebody can wait for minutes."""

    def __init__(self, count: int) -> None:
        self._free = count
        self._guard = threading.Lock()
        self._waiting: deque[threading.Lock] = deque()

    def __enter__(self) -> None:
        gate = threading.Lock()
        with self._guard:
            if self._free:
                self._free -= 1
                return
            gate.acquire()
            self._waiting.append(gate)
        gate.acquire()  # until __exit__ of another thread hands its place over

    def __exit__(self, *_: object) -> None:
        with self._guard:
            if self._waiting:
                self._waiting.popleft().release()
            else:
                self._free += 1


class Warehouse:
    def __init__(self, path: Path, memory: str = "2GB", threads: int = 3) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._db = duckdb.connect(str(path), config={"memory_limit": memory, "threads": str(threads)})
        except duckdb.IOException as error:
            if "lock" in str(error).lower():
                raise NoesisError("warehouse_in_use", f"another process has {path} open") from error
            raise NoesisError("warehouse_unreadable", str(error)) from error
        for statement in TABLES:
            self._db.execute(statement)
        self._lock = threading.Lock()
        self._places = _Places(max(2, threads))
        self._jobs: queue.Queue[_Job | None] = queue.Queue(maxsize=1024)
        self._closed = False
        self._writer = threading.Thread(target=self._run, name="noesis-writer", daemon=True)
        self._writer.start()

    def __enter__(self) -> Warehouse:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Finish what is waiting, then close the file."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._jobs.put(None)
        self._writer.join()
        self._db.close()

    # Reading

    @contextlib.contextmanager
    def read(self) -> Iterator[duckdb.DuckDBPyConnection]:
        """A cursor for one query. More queries at once than threads only take time from each other and from the writer,
        so the others wait for a place. A thread that holds one must not ask for another."""
        with self._places:
            with self._lock:
                if self._closed:
                    raise NoesisError("closed", "the warehouse is closed")
                cursor = self._db.cursor()
            try:
                yield cursor
            finally:
                cursor.close()

    def body(self, doc_sha256: str) -> str:
        with self.read() as db:
            row = db.execute("SELECT body FROM documents WHERE doc_sha256 = ?", [doc_sha256]).fetchone()
        if row is None:
            raise NoesisError("unknown_document", f"there is no document {doc_sha256}")
        return str(row[0])

    def publications(self, where: str, values: dict[str, Any], as_of: AsOf) -> list[Publication]:
        """Those visible at ``as_of`` that meet ``where``, a condition of this program and never of a caller."""
        with self.read() as db:
            rows = db.execute(
                f"WITH {VISIBLE} SELECT {', '.join(_FIELDS)} FROM visible WHERE {where} ORDER BY recorded_at, pub_id",
                {"valid": as_of.valid_at, "recorded": as_of.recorded_at, **values},
            ).fetchall()
        return [publication(row) for row in rows]

    def publication(self, pub_id: str) -> Publication:
        with self.read() as db:
            row = db.execute(f"SELECT {', '.join(_FIELDS)} FROM publications WHERE pub_id = ?", [pub_id]).fetchone()
        if row is None:
            raise NoesisError("unknown_publication", f"there is no publication {pub_id}")
        return publication(row)

    def counts(self) -> dict[str, int]:
        with self.read() as db:
            return {
                name: int((db.execute(f"SELECT count(*) FROM {name}").fetchone() or (0,))[0])
                for name in ("documents", "publications", "spans", "claims")
            }

    # Writing

    def submit(self, work: Callable[[duckdb.DuckDBPyConnection], T]) -> Future[T]:
        job = _Job(work)
        with self._lock:
            if self._closed:
                raise NoesisError("closed", "the warehouse is closed")
        self._jobs.put(job)
        return job.future

    def _run(self) -> None:
        last = False
        while not last:
            batch = [self._jobs.get()]
            with contextlib.suppress(queue.Empty):
                while len(batch) < BATCH and batch[-1] is not None:
                    batch.append(self._jobs.get_nowait())
            last = batch[-1] is None
            jobs = [job for job in batch if job is not None]
            if jobs and not self._together(jobs):
                for job in jobs:
                    self._together([job], alone=True)
        while True:  # whoever slipped in while the warehouse was closing
            try:
                late = self._jobs.get_nowait()
            except queue.Empty:
                return
            if late is not None:
                late.future.set_exception(NoesisError("closed", "the warehouse is closed"))

    def _together(self, jobs: list[_Job], *, alone: bool = False) -> bool:
        try:
            self._db.execute("BEGIN")
            results = [job.work(self._db) for job in jobs]
            self._db.execute("COMMIT")
        except BaseException as error:  # noqa: BLE001 - it belongs to the caller, and the writer must live on
            with contextlib.suppress(duckdb.Error):
                self._db.execute("ROLLBACK")
            if alone:
                jobs[0].future.set_exception(error)
            return False
        for job, result in zip(jobs, results, strict=True):
            job.future.set_result(result)
        return True

    def ingest(self, document: Document, *, recorded_at: str | None = None) -> Publication:
        return self.ingest_later(document, recorded_at=recorded_at).result()

    def ingest_later(self, document: Document, *, recorded_at: str | None = None) -> Future[Publication]:
        """Store a document. The same content again changes nothing.

        ``recorded_at`` is for moving an old archive in with its own times. It can neither lie in the future nor before
        what is already recorded of the same source.
        """
        if not document.source_key.strip():
            raise NoesisError("invalid_document", "a document needs a source_key")
        if len(document.text) > MAX_CHARS:
            raise NoesisError("document_too_large", f"a document has at most {MAX_CHARS} characters")
        body = texts.normalise(document.text)
        digest = texts.sha256(body)
        known = parse(recorded_at) if recorded_at else None
        if known and known > now():
            raise NoesisError("invalid_time", "recorded_at lies in the future")
        spans = _prepare(digest, body)
        upstream = tuple(sorted({canonical.url(one) for one in (*document.upstream, *attribution.links(body))}))
        address = canonical.url(document.url) if document.url else None

        def work(db: duckdb.DuckDBPyConnection) -> Publication:
            at = known or now()
            before = _latest(db, document.source_key)
            new = Publication(
                "",
                document.source_key,
                before.revision + 1 if before else 1,
                digest,
                document.area,
                document.title,
                document.url,
                address,
                document.publisher,
                tuple(one for one in upstream if one != address),
                parse(document.valid_at)
                if document.valid_at
                else before.valid_at
                if before and before.doc_sha256 == digest
                else at,
                at,
            )
            if before and replace(before, pub_id="", revision=0, recorded_at="") == replace(
                new, revision=0, recorded_at=""
            ):
                return before
            _store(db, digest, body, spans)
            return _publish(db, new, before)

        return self.submit(work)

    def withdraw(self, source_key: str) -> Publication:
        """The source took it back. Questions about earlier times still see it."""

        def work(db: duckdb.DuckDBPyConnection) -> Publication:
            before = _latest(db, source_key)
            if before is None:
                raise NoesisError("unknown_source", f"there is no source {source_key!r}")
            at = now()
            return (
                before
                if before.withdrawn
                else _publish(
                    db,
                    replace(before, revision=before.revision + 1, valid_at=at, recorded_at=at, withdrawn=True),
                    before,
                )
            )

        return self.submit(work).result()


def _latest(db: duckdb.DuckDBPyConnection, source_key: str) -> Publication | None:
    row = db.execute(
        f"SELECT {', '.join(_FIELDS)} FROM publications WHERE source_key = ? ORDER BY revision DESC LIMIT 1",
        [source_key],
    ).fetchone()
    return publication(row) if row else None


def _publish(db: duckdb.DuckDBPyConnection, new: Publication, before: Publication | None) -> Publication:
    if before and new.recorded_at < before.recorded_at:
        raise NoesisError("invalid_time", f"{new.source_key}: a newer revision is recorded already")
    new = replace(new, pub_id=texts.sha256(json.dumps([new.source_key, new.revision, new.doc_sha256]))[:32])
    values = new.as_dict() | {"upstream": json.dumps(new.as_dict()["upstream"])}
    db.execute(
        f"INSERT INTO publications ({', '.join(_FIELDS)}) VALUES ({', '.join('?' * len(_FIELDS))})",
        [values[name] for name in _FIELDS],
    )
    return new


@dataclass(frozen=True)
class _Prepared:
    spans: list[texts.Span]
    kinds: list[str | None]
    vectors: list[list[float]]
    terms: list[dict[str, int]]


def _prepare(digest: str, body: str) -> _Prepared:
    """What takes long is done in the thread of the caller, not in the writer."""
    spans = list(texts.sentences(body))
    counted = []
    for span in spans:
        terms: dict[str, int] = {}
        for stem in stems(span.text):
            terms[stem] = terms.get(stem, 0) + 1
        counted.append(terms)
    return _Prepared(spans, [kind(span.text) for span in spans], [texts.embed(span.text) for span in spans], counted)


def _store(db: duckdb.DuckDBPyConnection, digest: str, body: str, prepared: _Prepared) -> None:
    if db.execute("SELECT 1 FROM documents WHERE doc_sha256 = ?", [digest]).fetchone():
        return
    db.execute("INSERT INTO documents VALUES (?, ?, ?, ?)", [digest, body, len(body), len(body.encode())])
    first = int((db.execute("SELECT coalesce(max(span_id), 0) + 1 FROM spans").fetchone() or (1,))[0])
    numbers = range(first, first + len(prepared.spans))
    rows = pa.table(
        {
            "span_id": pa.array(numbers, pa.int64()),
            "doc_sha256": pa.array([digest] * len(numbers), pa.string()),
            "start_char": pa.array([s.start for s in prepared.spans], pa.int64()),
            "end_char": pa.array([s.end for s in prepared.spans], pa.int64()),
            "quote_sha256": pa.array([texts.sha256(s.text) for s in prepared.spans], pa.string()),
            "words": pa.array([sum(t.values()) for t in prepared.terms], pa.int32()),
            "claim_kind": pa.array(prepared.kinds, pa.string()),
            "vector": pa.array(prepared.vectors, pa.list_(pa.float32(), texts.DIMENSIONS)),
        }
    )
    flat = [
        (term, number, tf) for number, terms in zip(numbers, prepared.terms, strict=True) for term, tf in terms.items()
    ]
    postings = pa.table(
        {
            "term": pa.array([f[0] for f in flat], pa.string()),
            "span_id": pa.array([f[1] for f in flat], pa.int64()),
            "tf": pa.array([f[2] for f in flat], pa.int32()),
        }
    )
    for name, table in (("spans", rows), ("postings", postings)):
        db.register("incoming", table)
        db.execute(f"INSERT INTO {name} SELECT * FROM incoming")
        db.unregister("incoming")

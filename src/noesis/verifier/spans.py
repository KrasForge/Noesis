"""Whether a citation says what its document says, at exactly the place it names (NOESIS-INV-01, 04)."""

from __future__ import annotations

from typing import Any

from ..errors import NoesisError
from ..kb.store import Publication
from ..kb.text import sha256
from ..times import AsOf


def check_span(body: str, doc_sha256: str, start: int, end: int, quote_sha256: str) -> str:
    """The quote. Raises if the document, the offsets or the quote are not the ones cited."""
    if sha256(body) != doc_sha256:
        raise NoesisError("document_digest_mismatch", "the text is not the document that is cited")
    if isinstance(start, bool) or isinstance(end, bool) or not 0 <= start < end <= len(body):
        raise NoesisError("span_out_of_range", f"[{start}, {end}) is not inside a document of {len(body)} characters")
    quote = body[start:end]
    if sha256(quote) != quote_sha256:
        raise NoesisError("quote_digest_mismatch", f"the text at [{start}, {end}) is not the one that was cited")
    return quote


def check_time(as_of: AsOf, valid_at: str, recorded_at: str) -> None:
    if not as_of.sees(valid_at, recorded_at):
        raise NoesisError(
            "not_known_as_of", f"valid {valid_at}, recorded {recorded_at}: later than the question asks about"
        )


def cite(one: Publication, start: int, end: int, quote: str, stance: str | None, judged_by: str) -> dict[str, Any]:
    return {
        "pub_id": one.pub_id,
        "doc_sha256": one.doc_sha256,
        "start_char": start,
        "end_char": end,
        "quote": quote,
        "quote_sha256": sha256(quote),
        "stance": stance,
        "judged_by": judged_by,
        "source_key": one.source_key,
        "revision": one.revision,
        "title": one.title,
        "url": one.url,
        "publisher": one.publisher,
        "valid_at": one.valid_at,
        "recorded_at": one.recorded_at,
    }

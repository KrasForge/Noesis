"""From a claim to SUPPORTED, REFUTED or ABSTAIN (NOESIS-INV-02).

``conclude`` does it, from nothing but the evidence it is given. ``verify`` collects that evidence from the warehouse and
the tables; ``bundle.verify`` calls ``conclude`` again on what a bundle has in it and expects the same answer.

There is a verdict only if evidence of at least ``min_origins`` independent origins says the same, and none says otherwise.
Sources that disagree are listed, and the answer is ABSTAIN. A published figure is a source of its own: for it the interval
decides, and ``min_origins`` does not apply.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..errors import NoesisError
from ..federation import Federation
from ..kb.search import Hit, search
from ..kb.store import _FIELDS, LISTED, VISIBLE, Publication, Warehouse, publication
from ..kb.text import sha256
from ..origins import OriginRegistry, graph
from ..packs import Pack
from ..times import AsOf
from . import quantity as quantities
from . import statement
from .spans import check_span, check_time, cite

SCHEMA = "noesis.answer-v1"
MAX_CLAIM, MAX_CANDIDATES, UNDECIDED = 1000, 3000, 3


@dataclass(frozen=True)
class Evidence:
    """An answer, and all that is needed to come to it again."""

    answer: dict[str, Any]
    publications: tuple[Publication, ...]
    lineage: tuple[Publication, ...]
    bodies: dict[str, str]


def conclude(
    claim: str,
    as_of: AsOf,
    area: str | None,
    min_origins: int,
    citations: Sequence[dict[str, Any]],
    publications: Mapping[str, Publication],
    lineage: Sequence[Publication],
    bodies: Mapping[str, str],
    table: dict[str, Any] | None = None,
    gaps: Iterable[str] = (),
    registry: OriginRegistry | None = None,
) -> dict[str, Any]:
    """Check every citation, count origins, decide."""
    missing = list(gaps)
    verdict: quantities.Verdict
    sides: dict[str, graph.Origins] = {}
    for one in citations:
        source = publications.get(one["pub_id"])
        if source is None or source.doc_sha256 not in bodies:
            raise NoesisError("unknown_publication", f"the source of {one['pub_id']} is not there")
        check_time(as_of, source.valid_at, source.recorded_at)
        said = check_span(
            bodies[source.doc_sha256], one["doc_sha256"], one["start_char"], one["end_char"], one["quote_sha256"]
        )
        if one != cite(source, one["start_char"], one["end_char"], said, one["stance"], one["judged_by"]):
            raise NoesisError("citation_mismatch", f"the citation of {one['pub_id']} is not what its source says")
        judged = statement.assess(claim, said)
        if one["judged_by"] == statement.METHOD and judged != one["stance"] or judged and judged != one["stance"]:
            raise NoesisError("stance_mismatch", f"the sentence of {one['pub_id']} does not say that")
    for stance in ("supports", "refutes"):
        cited = [one for one in citations if one["stance"] == stance]
        quotes: dict[str, list[str]] = {}
        for one in cited:
            quotes.setdefault(one["pub_id"], []).append(one["quote"])
        sides[stance] = graph.trace([publications[key] for key in quotes], bodies, quotes, lineage, registry=registry)
    yes, no = sides["supports"].effective, sides["refutes"].effective
    retracted_all = [*sides["supports"].retracted, *sides["refutes"].retracted]
    if table is not None:
        verdict, reason = quantities.judge(table["figure"], table["comparison"], table["value"])
        if verdict == "ABSTAIN":
            missing.append(reason)
    elif missing:
        verdict, reason = "ABSTAIN", missing[0]
    elif yes and no:
        verdict, reason = "ABSTAIN", f"the sources disagree: {yes} independent origins for it, {no} against"
        missing.append("a source that settles the contradiction")
    elif max(yes, no) >= min_origins:
        verdict = "SUPPORTED" if yes else "REFUTED"
        reason = f"{max(yes, no)} independent origins say {'so' if yes else 'otherwise'}, {min_origins} are needed"
    elif retracted_all:
        verdict = "ABSTAIN"
        retracted_ids = ", ".join(sorted({str(item["identifier"]) for item in retracted_all}))
        reason = (
            f"retracted_origin: {len(retracted_all)} cited source(s) retracted ({retracted_ids}); "
            f"{max(yes, no)} non-retracted independent origins remain, {min_origins} are needed"
        )
        missing.append("retracted_origin")
    else:
        verdict = "ABSTAIN"
        reason = (
            f"{max(yes, no)} independent origins, {min_origins} are needed"
            if yes or no
            else "no source states or denies it"
        )
        missing.append(f"{min_origins - max(yes, no)} more independent origins")
    answer: dict[str, Any] = {
        "schema": SCHEMA,
        "claim": claim,
        "verdict": verdict,
        "reason": reason,
        "as_of": as_of.as_dict(),
        "area": area,
        "min_independent_origins": min_origins,
        "effective_origins": max(yes, no) if table is None else 1,
        "citations": [one for one in citations if one["stance"]],
        "table": table,
        "origins": {stance: found.as_dict() for stance, found in sides.items()},
        "ledger": {
            "contradictions": [
                one["pub_id"] for one in citations if one["stance"] == ("refutes" if yes else "supports")
            ]
            if yes and no
            else [],
            "missing": missing,
            "undecided": [one for one in citations if not one["stance"]],
        },
    }
    return answer | {"answer_id": identify(answer)}


def identify(value: Mapping[str, Any]) -> str:
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")))


def _candidates(warehouse: Warehouse, claim: str, as_of: AsOf) -> tuple[list[Hit], bool]:
    """Every sentence with at least half of the claim's words, not just the best ones: a contradiction must not be missed."""
    order = sorted(set(statement._read(claim).order))
    sql = f"""WITH {VISIBLE},
      hits AS (SELECT span_id, count(*) AS matched FROM postings WHERE term IN {LISTED.format("$terms::JSON")} GROUP BY span_id
               HAVING count(*) >= $least)
      SELECT {", ".join(f"v.{name}" for name in _FIELDS)}, s.start_char, s.end_char,
             substring(d.body, s.start_char + 1, s.end_char - s.start_char), s.quote_sha256, 0.0, h.matched
      FROM hits h JOIN spans s USING (span_id) JOIN visible v ON v.doc_sha256 = s.doc_sha256
      JOIN documents d ON d.doc_sha256 = s.doc_sha256
      ORDER BY h.matched DESC, v.recorded_at, v.pub_id, s.start_char LIMIT {MAX_CANDIDATES + 1}"""
    with warehouse.read() as db:
        rows = db.execute(
            sql,
            {
                "valid": as_of.valid_at,
                "recorded": as_of.recorded_at,
                "terms": json.dumps(order),
                "least": math.ceil(len(order) / 2),
            },
        ).fetchall()
    wide = len(_FIELDS)
    return [Hit(publication(row[:wide]), *row[wide:]) for row in rows[:MAX_CANDIDATES]], len(rows) > MAX_CANDIDATES


def _lineage(warehouse: Warehouse, cited: Iterable[Publication], as_of: AsOf) -> list[Publication]:
    """Follow "first published at" to publications that nobody cited, so that A <- X -> B is seen as one origin."""
    known = {one.pub_id: one for one in cited}
    found: list[Publication] = []
    asked: set[str] = set()
    for _ in range(8):
        wanted = {address for one in known.values() for address in one.upstream} - asked
        if not wanted:
            break
        asked |= wanted
        for one in warehouse.publications(
            f"canonical_url IN {LISTED.format('$addresses::JSON')}", {"addresses": json.dumps(sorted(wanted))}, as_of
        ):
            if one.pub_id not in known:
                known[one.pub_id] = one
                found.append(one)
    return found


def verify(
    warehouse: Warehouse,
    claim: str,
    as_of: AsOf,
    *,
    area: str | None = None,
    min_origins: int = 2,
    evidence: Sequence[Mapping[str, Any]] = (),
    caller: str = "caller",
    registry: OriginRegistry | None = None,
) -> Evidence:
    """Check a claim against all documents that were known at ``as_of``."""
    claim = _claim(claim)
    if not statement._read(claim).order:
        raise NoesisError("invalid_claim", "the claim has no words that could be checked")
    hits, more = _candidates(warehouse, claim, as_of)
    citations: list[dict[str, Any]] = []
    publications: dict[str, Publication] = {}
    undecided: list[Hit] = []
    for hit in hits:
        stance = statement.assess(claim, hit.quote)
        if stance is None:
            undecided.append(hit)
            continue
        publications[hit.publication.pub_id] = hit.publication
        citations.append(cite(hit.publication, hit.start, hit.end, hit.quote, stance, statement.METHOD))
    there = {(one["pub_id"], one["start_char"], one["end_char"]) for one in citations}
    for given in evidence:
        source, one = _given(warehouse, claim, given, as_of, caller)
        if (one["pub_id"], one["start_char"], one["end_char"]) not in there:
            publications[source.pub_id] = source
            citations.append(one)
            there.add((one["pub_id"], one["start_char"], one["end_char"]))
    if not citations and not undecided:
        undecided = search(warehouse, claim, as_of, limit=UNDECIDED)
    for hit in undecided:
        if sum(not one["stance"] for one in citations) == UNDECIDED:
            break
        if (hit.publication.pub_id, hit.start, hit.end) not in there:
            publications[hit.publication.pub_id] = hit.publication
            citations.append(cite(hit.publication, hit.start, hit.end, hit.quote, None, statement.METHOD))
    lineage = _lineage(warehouse, publications.values(), as_of)
    bodies = {one.doc_sha256: warehouse.body(one.doc_sha256) for one in (*publications.values(), *lineage)}
    gaps = [f"more than {MAX_CANDIDATES} sentences fit; make the claim more specific"] if more else []
    answer = conclude(
        claim,
        as_of,
        area,
        min_origins,
        citations,
        publications,
        lineage,
        bodies,
        gaps=gaps,
        registry=registry,
    )
    return Evidence(answer, tuple(publications.values()), tuple(lineage), bodies)


def _claim(claim: str) -> str:
    claim = " ".join(claim.split())
    if not 3 <= len(claim) <= MAX_CLAIM:
        raise NoesisError("invalid_claim", f"a claim is one sentence of up to {MAX_CLAIM} characters")
    return claim


def _given(
    warehouse: Warehouse, claim: str, given: Mapping[str, Any], as_of: AsOf, caller: str
) -> tuple[Publication, dict[str, Any]]:
    """A sentence that the caller says is about the claim. Place, digest and time are checked; the stance is the caller's."""
    if set(given) != {"pub_id", "start_char", "end_char", "quote_sha256", "stance"} or given["stance"] not in (
        "supports",
        "refutes",
    ):
        raise NoesisError(
            "invalid_evidence",
            "evidence has pub_id, start_char, end_char, quote_sha256, and stance: supports or refutes",
        )
    source = warehouse.publication(str(given["pub_id"]))
    check_time(as_of, source.valid_at, source.recorded_at)
    if not warehouse.publications("pub_id = $pub", {"pub": source.pub_id}, as_of):
        raise NoesisError("superseded_evidence", f"{source.pub_id} was replaced by a newer revision, or withdrawn")
    said = check_span(
        warehouse.body(source.doc_sha256),
        source.doc_sha256,
        given["start_char"],
        given["end_char"],
        given["quote_sha256"],
    )
    judged = statement.assess(claim, said)
    if judged and judged != given["stance"]:
        raise NoesisError("stance_mismatch", f"the sentence plainly {judged} the claim")
    if statement.coverage(claim, said) < 0.5:
        raise NoesisError("unrelated_evidence", "the sentence has less than half of the words of the claim")
    by = statement.METHOD if judged else f"caller:{caller}"
    return source, cite(source, given["start_char"], given["end_char"], said, given["stance"], by)


def verify_figure(federation: Federation, pack: Pack, claim: str, as_of: AsOf, quantity: Mapping[str, Any]) -> Evidence:
    """Check a number against a published table. ``quantity`` names the row and says what is claimed about it."""
    claim = _claim(claim)
    if not {"dataset", "where", "value"} <= set(quantity) or set(quantity) - {
        "dataset",
        "where",
        "value",
        "comparison",
        "snapshot_id",
    }:
        raise NoesisError(
            "invalid_quantity", "quantity has dataset, where, value, and maybe comparison and snapshot_id"
        )
    if not isinstance(quantity["where"], Mapping):
        raise NoesisError("invalid_quantity", "where is {column: value} and names one row")
    value, comparison = str(quantity["value"]), str(quantity.get("comparison", "equals"))
    quantities.stated(value)
    if not re.search(rf"(?<![\d.,]){re.escape(value.lstrip('+-'))}(?![\d]|[.,]\d)", claim):
        raise NoesisError(
            "claim_mismatch", f"the claim does not mention {value}; the verdict would be about something else"
        )
    table = federation.table(pack, str(quantity["dataset"]), as_of, quantity.get("snapshot_id"))
    found = federation.figure(table, quantity["where"], as_of)
    checked = {
        "where": dict(quantity["where"]),
        "comparison": comparison,
        "value": value,
        "figure": found["figure"],
        "row": found["row"],
        "citation": found["citation"],
        "statistics": _plain(table.dataset.statistics),
    }
    return Evidence(conclude(claim, as_of, pack.area, pack.min_origins or 1, [], {}, [], {}, table=checked), (), (), {})


def _plain(value: Any) -> Any:
    return json.loads(json.dumps(value))

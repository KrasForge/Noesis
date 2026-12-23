"""Attempts to get an answer that the evidence does not carry. Each one has to be refused (NOESIS-204 to 206)."""

from __future__ import annotations

import json

import pytest
from support import CLAIM, REPORTS, article, two_reports

from noesis.errors import NoesisError
from noesis.kb.store import Document
from noesis.verifier import statement

RELEASE = ("Acme Corp today announced a milestone for its customers in all of Europe. Acme acquired Beta in 2024. "
           "The combined company will employ four thousand people at nine sites, the chief executive said.")


def refused(code, call, *args, **more):
    with pytest.raises(NoesisError) as error:
        call(*args, **more)
    assert error.value.code == code, error.value


def sentence(service):
    return next(hit for hit in service.search_evidence(CLAIM)["hits"] if hit["quote"] == CLAIM)


def test_every_wrong_offset_is_refused(service):
    two_reports(service)
    hit = sentence(service)
    start, end, digest = hit["start_char"], hit["end_char"], hit["quote_sha256"]
    pub_id = hit["pub_id"]
    assert service.get_citation_span(pub_id, start, end, digest)["quote"] == CLAIM
    for a, b in [(-1, 0), (1, 0), (0, -1), (0, 1), (1, 1), (-1, -1), (5, 5), (0, 10**9)]:
        with pytest.raises(NoesisError) as error:
            service.get_citation_span(pub_id, start + a, end + b, digest)
        assert error.value.code in ("quote_digest_mismatch", "span_out_of_range")


def test_offsets_count_characters_not_bytes(service):
    text = "Zürich 😀 e\u0301t\u00e9: Größe zählt.\r\nAcme acquired Beta in 2024. 終わり。"
    one = service.warehouse.ingest(article(1, text))
    hit = sentence(service)
    body = service.warehouse.body(one.doc_sha256)
    assert body[hit["start_char"]:hit["end_char"]] == hit["quote"] == CLAIM
    assert "\r" not in body and "e\u0301" not in body
    refused("quote_digest_mismatch", service.get_citation_span, one.pub_id, len(body[:hit["start_char"]].encode()),
            len(body[:hit["end_char"]].encode()) - 9, hit["quote_sha256"])


def test_nothing_from_after_the_cutoff_counts(service):
    warehouse = service.warehouse
    first = warehouse.ingest(article(1, REPORTS[0]), recorded_at="2024-07-01T00:00:00Z")
    warehouse.ingest(article(2, REPORTS[1]), recorded_at="2024-09-01T00:00:00Z")
    known = [hit["pub_id"] for hit in service.search_evidence(CLAIM)["hits"]]
    earlier = [hit["pub_id"] for hit in service.search_evidence(CLAIM, recorded_at="2024-08-01")["hits"]]
    assert len(set(known)) == 2 and set(earlier) == {first.pub_id}
    assert service.search_evidence(CLAIM, valid_at="2024-05-31")["hits"] == []
    assert service.search_evidence("Acme Beta", recorded_at="2024-06-30")["hits"] == []


def test_a_verdict_uses_only_what_was_known(service):
    service.warehouse.ingest(article(1, REPORTS[0]), recorded_at="2024-07-01T00:00:00Z")
    service.warehouse.ingest(article(2, REPORTS[1]), recorded_at="2024-09-01T00:00:00Z")
    assert service.verify_claim(CLAIM)["verdict"] == "SUPPORTED"
    early = service.verify_claim(CLAIM, recorded_at="2024-08-01")
    assert (early["verdict"], early["effective_origins"]) == ("ABSTAIN", 1)
    assert service.verify_claim(CLAIM, valid_at="2024-05-31")["citations"] == []


def test_late_evidence_cannot_be_handed_in(service):
    warehouse = service.warehouse
    text = "The firm Beta now belongs to Acme, which paid for it in 2024."
    late = warehouse.ingest(article(1, text), recorded_at="2024-09-01T00:00:00Z")
    given = [{"pub_id": late.pub_id, "start_char": 0, "end_char": len(text), "stance": "supports",
              "quote_sha256": service.get_citation_span(late.pub_id, 0, len(text))["quote_sha256"]}]
    assert service.verify_claim("Acme paid for Beta in 2024", evidence=given)["effective_origins"] == 1
    refused("not_known_as_of", service.verify_claim, "Acme paid for Beta in 2024", recorded_at="2024-08-01", evidence=given)
    warehouse.withdraw("paper1")
    refused("superseded_evidence", service.verify_claim, "Acme paid for Beta in 2024", evidence=given)


def test_later_documents_do_not_change_an_old_ranking(service):
    warehouse = service.warehouse
    for number, text in enumerate(("Beta makes pumps.", "Acme makes pumps and valves.", "Pumps are sold by Acme and Beta."), 1):
        warehouse.ingest(article(number, text), recorded_at="2024-07-01T00:00:00Z")
    before = service.search_evidence("Acme pumps", recorded_at="2024-08-01")["hits"]
    for number in range(4, 30):
        warehouse.ingest(article(number, f"Acme number {number} is about Acme and nothing else."))
    assert service.search_evidence("Acme pumps", recorded_at="2024-08-01")["hits"] == before


def test_corrections_and_withdrawals_count(service):
    first, _ = two_reports(service)
    service.warehouse.ingest(article(1, REPORTS[0].replace("Acme acquired", "Acme never acquired")))
    answer = service.verify_claim(CLAIM)
    assert answer["verdict"] == "ABSTAIN" and answer["ledger"]["contradictions"]
    assert first.pub_id not in json.dumps(answer)
    service.warehouse.withdraw("paper1")
    assert service.verify_claim(CLAIM)["effective_origins"] == 1


def test_five_reprints_are_one_origin(service):
    for number in range(1, 6):
        service.warehouse.ingest(article(number, RELEASE))
    answer = service.verify_claim(CLAIM)
    assert (answer["effective_origins"], answer["origins"]["supports"]["publications"]) == (1, 5)
    assert answer["verdict"] == "ABSTAIN"


@pytest.mark.parametrize("texts", [
    # edited a little, each with a line of its own
    [f"{RELEASE} Read more in our issue number {n}." for n in range(5)],
    # rewritten, but each names the agency
    ["BERLIN (Reuters) - Acme acquired Beta in 2024. The price is secret.",
     "Acme acquired Beta in 2024. That is what we hear today, according to Reuters.",
     "What a week for the pump industry! Acme acquired Beta in 2024. Source: Reuters"],
    # rewritten from the press release
    ["Big news from the pump world. Acme acquired Beta in 2024. This comes according to a press release from Acme Corp.",
     "Acme acquired Beta in 2024. The deal closed in spring, Acme said in a statement.",
     "Shareholders are happy. Acme acquired Beta in 2024. We base this on a press release by Acme.",
     "Pumps, pumps, pumps. Acme acquired Beta in 2024. You can read it in Acme's news release.",
     "Acme acquired Beta in 2024. In a statement, Acme said it was glad."],
    # a chain of blogs
    ["Acme acquired Beta in 2024. I found the papers.", "Wow. Acme acquired Beta in 2024. Via: https://www.paper1.example/story?utm_source=x",
     "Acme acquired Beta in 2024. Originally published at http://paper2.example/story/"],
])
def test_disguised_copies_are_one_origin(service, texts):
    for number, text in enumerate(texts, 1):
        service.warehouse.ingest(article(number, text))
    answer = service.verify_claim(CLAIM)
    assert answer["origins"]["supports"]["publications"] == len(texts)
    assert (answer["effective_origins"], answer["verdict"]) == (1, "ABSTAIN")


def test_a_common_source_that_nobody_cites_is_found(service):
    service.warehouse.ingest(article(9, "The papers of the deal are here in full length for everybody.", url="https://leak.example/a"))
    for number, text in enumerate(REPORTS, 1):
        service.warehouse.ingest(article(number, text, upstream=("https://leak.example/a",)))
    assert service.verify_claim(CLAIM)["effective_origins"] == 1


def test_one_publisher_and_unknown_publishers_are_one_origin(service):
    for number, text in enumerate(REPORTS, 1):
        service.warehouse.ingest(article(number, text, publisher="Daily Paper Ltd" if number == 1 else "The Daily Paper"))
    assert service.verify_claim(CLAIM)["effective_origins"] == 1
    for number, text in enumerate(REPORTS, 1):
        service.warehouse.ingest(Document(text, f"paper{number}"))
    assert service.verify_claim(CLAIM)["effective_origins"] == 1


def test_independent_reports_are_counted(service):
    two_reports(service)
    answer = service.verify_claim(CLAIM)
    assert (answer["verdict"], answer["effective_origins"]) == ("SUPPORTED", 2)


@pytest.mark.parametrize("sentence", [
    "Beta acquired Acme in 2024.", "Acme was acquired by Beta in 2024.", "Acme acquired a stake in Beta in 2024.",
    "Acme allegedly acquired Beta in 2024.", "Acme denied that it acquired Beta in 2024.", "Has Acme acquired Beta in 2024?",
    "If Acme acquired Beta in 2024, prices would rise.", "Acme acquired Beta in 2023.", "Acme acquired Beta.",
    "Acme plans to have acquired Beta in 2024.", "Acme acquired Gamma in 2024.", "The claim that Acme acquired Beta in 2024 is false.",
])
def test_similar_sentences_are_no_support(service, sentence):
    assert statement.assess(CLAIM, sentence) != "supports"
    for number in (1, 2, 3):
        service.warehouse.ingest(article(number, sentence))
    assert service.verify_claim(CLAIM)["verdict"] != "SUPPORTED"


def test_a_contradiction_is_no_majority_vote(service):
    two_reports(service)
    service.warehouse.ingest(article(3, "We asked the registry about it. Acme never acquired Beta in 2024."))
    answer = service.verify_claim(CLAIM)
    assert answer["verdict"] == "ABSTAIN" and len(answer["ledger"]["contradictions"]) == 1
    assert {one["stance"] for one in answer["citations"]} == {"supports", "refutes"}
    assert service.list_review_queue(kind="claim_conflict")["total"] == 1


def test_the_caller_cannot_turn_a_sentence_around(service):
    one = service.warehouse.ingest(article(1, "Acme never acquired Beta in 2024. The weather was fine on that day."))
    hits = {hit["quote"][:4]: hit for hit in service.search_evidence("Acme Beta weather day")["hits"]}
    given = {"pub_id": one.pub_id, "stance": "supports"}
    place = ("start_char", "end_char", "quote_sha256")
    refused("stance_mismatch", service.verify_claim, CLAIM, evidence=[given | {k: hits["Acme"][k] for k in place}])
    refused("unrelated_evidence", service.verify_claim, CLAIM, evidence=[given | {k: hits["The "][k] for k in place}])
    refused("invalid_evidence", service.verify_claim, CLAIM, evidence=[given])


def test_a_changed_table_is_refused(service, tmp_path):
    file = next((tmp_path / "metron" / "survey").rglob("data.parquet"))
    data = bytearray(file.read_bytes())
    data[len(data) // 2] ^= 1
    file.write_bytes(data)
    refused("table_digest_mismatch", service.query_area_tables, "demo", "survey")

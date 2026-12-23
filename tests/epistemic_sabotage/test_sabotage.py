"""Attempts to get an answer that the evidence does not carry. Each one has to be refused (NOESIS-204 to 206)."""

from __future__ import annotations


import pytest
from support import CLAIM, REPORTS, article, two_reports

from noesis.errors import NoesisError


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


def test_later_documents_do_not_change_an_old_ranking(service):
    warehouse = service.warehouse
    for number, text in enumerate(("Beta makes pumps.", "Acme makes pumps and valves.", "Pumps are sold by Acme and Beta."), 1):
        warehouse.ingest(article(number, text), recorded_at="2024-07-01T00:00:00Z")
    before = service.search_evidence("Acme pumps", recorded_at="2024-08-01")["hits"]
    for number in range(4, 30):
        warehouse.ingest(article(number, f"Acme number {number} is about Acme and nothing else."))
    assert service.search_evidence("Acme pumps", recorded_at="2024-08-01")["hits"] == before


def test_a_changed_table_is_refused(service, tmp_path):
    file = next((tmp_path / "metron" / "survey").rglob("data.parquet"))
    data = bytearray(file.read_bytes())
    data[len(data) // 2] ^= 1
    file.write_bytes(data)
    refused("table_digest_mismatch", service.query_area_tables, "demo", "survey")

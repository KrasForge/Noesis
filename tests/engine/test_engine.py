"""What the engine does when nobody tries to trick it."""

from __future__ import annotations


import pytest
from support import REPORTS, article, two_reports, world

from noesis.control import Control
from noesis.errors import NoesisError
from noesis.kb.store import Document, Warehouse
from noesis.kb.text import sentences
from noesis.origins import canonical
from noesis.verifier import statement


def refused(code, call, *args, **more):
    with pytest.raises(NoesisError) as error:
        call(*args, **more)
    assert error.value.code == code, error.value


def test_sentences_have_exact_offsets():
    text = "Dr. Smith paid 3.5 million. It was a lot!  Was it?\n\n# Heading\n- first item\n- second item. " + "word " * 400
    found = list(sentences(text))
    assert all(text[one.start:one.end] == one.text and one.text.strip() == one.text for one in found)
    assert [one.text for one in found[:6]] == ["Dr. Smith paid 3.5 million.", "It was a lot!", "Was it?", "# Heading",
                                               "- first item", "- second item."]
    assert "".join(text.split()) == "".join("".join(one.text.split()) for one in found)


@pytest.mark.parametrize(("claim", "sentence", "stance"), [
    ("Prices rose by 3 percent.", "Prices rose by 3% in the whole country.", "supports"),
    ("Prices rose by 3 percent.", "Prices rose by 4%.", "refutes"),
    ("Prices rose by 3 percent.", "Prices rose by 3 million euros.", None),
    ("Prices rose.", "Prices fell.", "refutes"),
    ("Prices rose.", "Prices did not rise.", None),
    ("Prices rose.", "Prices did not fall.", None),
    ("The court approved the merger.", "The court rejected the merger.", "refutes"),
    ("The bridge is safe.", "The bridge is not safe.", "refutes"),
    ("The bridge is not safe.", "The bridge is not safe.", "supports"),
    ("Revenue was 1.5 billion dollars.", "Revenue was $1,500,000,000 last year.", "supports"),
    ("Die Preise stiegen um 3,5 Prozent.", "Die Preise stiegen um 3,5 % im Mai.", "supports"),
    ("The deal was not cheap.", "The deal was cheap.", "refutes"),
])
def test_assess(claim, sentence, stance):
    assert statement.assess(claim, sentence) == stance


def test_addresses():
    same = {canonical.url(one) for one in ("https://www.Paper.example/a/", "http://paper.example/a?utm_source=x#top",
                                           "https://amp.paper.example/a/amp", "paper.example/a")}
    assert same == {"paper.example/a"}
    assert canonical.url("https://paper.example/a?id=2") != canonical.url("https://paper.example/a?id=3")
    assert canonical.organisation("ACME Corp.") == canonical.organisation("Acme")


def test_the_same_document_again_changes_nothing(service):
    first = service.warehouse.ingest(article(1, REPORTS[0]))
    assert service.warehouse.ingest(article(1, REPORTS[0])) == first
    assert service.warehouse.ingest(article(1, REPORTS[1])).revision == 2
    assert service.warehouse.ingest(article(1, REPORTS[0])).revision == 3
    assert service.warehouse.counts()["documents"] == 2


def test_a_bad_job_in_a_batch_hurts_nobody_else(service):
    def bad(db):
        db.execute("CREATE TABLE half (x INTEGER)")
        raise NoesisError("bad", "on purpose")

    jobs = [service.warehouse.submit(bad) if n % 3 == 0 else service.warehouse.ingest_later(article(n, REPORTS[0])) for n in range(30)]
    failed = [job for job in jobs if job.exception()]
    assert len(failed) == 10 and service.warehouse.counts()["publications"] == 20
    with service.warehouse.read() as db:
        assert not db.execute("SELECT 1 FROM duckdb_tables() WHERE table_name = 'half'").fetchall()


def test_everything_is_there_after_a_restart(tmp_path):
    first = world(tmp_path)
    two_reports(first)
    found = first.search_evidence("Acme", valid_at="2024-07-01")["hits"]
    first.close()
    with Warehouse(tmp_path / "home/local_warehouse.duckdb", "256MB", 1) as again:
        assert again.counts()["publications"] == 2
    second = type(first)(first.settings)
    assert second.search_evidence("Acme", valid_at="2024-07-01")["hits"] == found != []
    second.close()


def test_input_that_is_no_document(service):
    refused("empty_document", service.warehouse.ingest, article(1, " \n "))
    refused("invalid_utf8", service.warehouse.ingest, article(1, "a\x00b"))
    refused("invalid_time", service.warehouse.ingest, article(1, "Text.", valid_at="yesterday"))
    refused("invalid_time", service.warehouse.ingest, article(1, "Text."), recorded_at="2999-01-01")
    refused("invalid_document", service.warehouse.ingest, Document("Text.", " "))


def test_events_are_never_changed(tmp_path):
    import sqlite3

    control = Control(tmp_path / "control.sqlite")
    control.propose("claim_conflict", None, {"x": (1.0, {})})
    with pytest.raises(sqlite3.IntegrityError), control.write() as db:
        db.execute("DELETE FROM review_events")
    control.close()

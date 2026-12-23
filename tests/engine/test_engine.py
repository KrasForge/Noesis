"""What the engine does when nobody tries to trick it."""

from __future__ import annotations

import shutil
from dataclasses import replace

import duckdb
import pytest
from support import REPORTS, SURVEY, article, publish, two_reports, world

from noesis.control import Control
from noesis.errors import NoesisError
from noesis.federation import cold
from noesis.kb.store import Document, Warehouse
from noesis.kb.text import sentences
from noesis.origins import canonical
from noesis.packs import LOCK, lock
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


def test_a_paraphrase_can_be_handed_in_and_is_marked(service):
    text = "Since 2024 the pump maker Beta has belonged to its larger rival Acme."
    one = service.warehouse.ingest(article(1, text))
    span = service.get_citation_span(one.pub_id, 0, len(text))
    given = [{"pub_id": one.pub_id, "start_char": 0, "end_char": len(text), "quote_sha256": span["quote_sha256"], "stance": "supports"}]
    assert service.verify_claim("Beta belongs to Acme since 2024")["ledger"]["undecided"]
    answer = service.verify_claim("Beta belongs to Acme since 2024", evidence=given, caller="modulo")
    assert answer["citations"][0]["judged_by"] == "caller:modulo" and answer["effective_origins"] == 1


def test_a_broken_pack_is_set_aside_alone(service, tmp_path):
    assert {one["area"]: one["status"] for one in service.list_areas()["areas"]} == {"demo": "active", "fisheries": "frozen"}
    broken = tmp_path / "packs/areas/broken"
    broken.mkdir()
    for text in ("this is = = not TOML", 'pack_api = "v1"', "\x00", 'pack_api = "v9"\narea = "broken"', "a = " + "[" * 5000):
        (broken / "pack.toml").write_text(text)
        assert {one["area"]: one["status"] for one in service.list_areas()["areas"]} == {
            "broken": "quarantined", "demo": "active", "fisheries": "frozen"}
        refused("quarantined_area", service.describe_area_schema, "broken")
        assert service.query_area_tables("demo", "survey")["total"] == 3
        assert service.query_area_tables("fisheries", "vessels")["total"] == 7
    shutil.copy(tmp_path / "packs/areas/demo/pack.toml", broken / "pack.toml")
    text = (broken / "pack.toml").read_text().replace('area = "demo"', 'area = "broken"')
    (broken / "pack.toml").write_text(text)
    assert service.list_areas("quarantined")["count"] == 0  # repaired without a restart


def test_an_area_is_off_until_it_is_named(tmp_path):
    made = world(tmp_path, areas="+demo,ownership")
    states = made.list_areas()
    assert {one["area"]: one["status"] for one in states["areas"]} == {"demo": "active", "fisheries": "available"}
    assert states["wanted_without_pack"] == ["ownership"]
    assert made.query_area_tables("demo", "survey")["total"] == 3
    refused("area_off", made.query_area_tables, "fisheries", "vessels")
    made.close()
    none = type(made)(replace(made.settings, areas=""))
    assert {one["status"] for one in none.list_areas()["areas"]} == {"available"}
    none.close()


def test_only_the_locked_version_is_served(service, tmp_path):
    root = tmp_path / "packs"
    (root / LOCK).write_text(lock(root))
    assert service.list_areas("quarantined")["count"] == 0
    file = root / "areas/demo/pack.toml"
    file.write_text(file.read_text().replace("min_independent_origins = 2", "min_independent_origins = 1"))
    refused("quarantined_area", service.query_area_tables, "demo", "survey")
    assert service.query_area_tables("fisheries", "vessels")["total"] == 7
    (root / "pack-lock.toml").write_text("broken")
    assert service.list_areas("quarantined")["count"] == 2


def test_a_pack_cannot_reach_out_of_its_directory(service, tmp_path):
    (tmp_path / "secret.toml").write_text("x = 1")
    pack = tmp_path / "packs/areas/linked"
    pack.mkdir()
    (pack / "pack.toml").symlink_to(tmp_path / "secret.toml")
    (tmp_path / "packs/cold/demo").mkdir()
    states = {one["area"]: one for one in service.list_areas()["areas"]}
    assert "out of the packs" in states["linked"]["problem"] and "both in" in states["demo"]["problem"]


def test_query(service):
    found = service.query_area_tables("demo", "survey", ["share"], [{"column": "region", "op": "eq", "value": "north"}], ["-share"], 1)
    assert (found["rows"], found["total"], found["truncated"]) == ([[43.2]], 2, True)
    assert service.query_area_tables("demo", "survey", valid_at="2024-06-30")["total"] == 1
    refused("not_known_as_of", service.query_area_tables, "demo", "survey", recorded_at="2024-12-31")
    for column in ("nope", 'share" FROM t0; --', "share, 1"):
        refused("unknown_column", service.query_area_tables, "demo", "survey", [column])
    refused("invalid_query", service.query_area_tables, "demo", "survey", (), [{"column": "region", "op": "OR 1=1", "value": 1}])
    injected = [{"column": "region", "op": "eq", "value": "' OR '1'='1"}]
    assert service.query_area_tables("demo", "survey", (), injected)["total"] == 0


def test_vintages(service, tmp_path):
    rows = [{"column": "period", "op": "eq", "value": "2024-Q1"}]
    assert service.query_area_tables("demo", "vintages", ["growth"], rows, recorded_at="2024-06-30")["rows"] == [[1.0]]
    changed = service.diff_vintage("2024-06-30", "2024-09-01", "demo", "vintages")
    assert changed["counts"] == {"added": 1, "removed": 0, "changed": 1}
    assert changed["changes"][1]["fields"] == {"growth": {"from": 1.0, "to": 1.4}}
    first = service.query_area_tables("demo", "survey")["citation"]["snapshot_id"]
    publish(tmp_path / "metron", "survey", f"SELECT * FROM ({SURVEY}) WHERE region = 'north'", "2025-03-01T00:00:00")
    assert service.query_area_tables("demo", "survey")["total"] == 2
    assert service.query_area_tables("demo", "survey", snapshot_id=first)["total"] == 3
    assert service.query_area_tables("demo", "survey", recorded_at="2025-02-01")["citation"]["snapshot_id"] == first
    assert service.diff_vintage("2025-02-01", None, "demo", "survey")["counts"]["removed"] == 1


def test_document_vintages(service):
    service.warehouse.ingest(article(1, "One.\nTwo."), recorded_at="2024-07-01")
    service.warehouse.ingest(article(1, "One.\nThree."), recorded_at="2024-08-01")
    found = service.diff_vintage("2024-07-15", "2024-08-15", source_key="paper1")
    assert found["change"] == "changed" and {"-Two.", "+Three."} <= set(found["diff"])


def test_freezing_keeps_every_row_and_happens_once(tmp_path):
    with duckdb.connect(str(tmp_path / "a.duckdb")) as db:
        db.execute("CREATE TABLE full_one AS SELECT i, i % 3 = 0 AS b, [i] AS l, NULL::DATE AS d FROM range(5000) t(i)")
        db.execute("INSERT INTO full_one SELECT * FROM full_one LIMIT 10")
        db.execute("CREATE TABLE empty_one (a INTEGER, b TEXT)")
    made = cold.export(tmp_path / "a.duckdb", "old", ["full_one", "empty_one"], tmp_path / "cold")
    assert {name: (one["rows"], one["source_rows"]) for name, one in made["tables"].items()} == {
        "full_one.parquet": (5010, 5010), "empty_one.parquet": (0, 0)}
    refused("already_frozen", cold.export, tmp_path / "a.duckdb", "old", ["full_one"], tmp_path / "cold")
    refused("export_failed", cold.export, tmp_path / "a.duckdb", "other", ["missing"], tmp_path / "cold")
    assert [path.name for path in (tmp_path / "cold").iterdir()] == ["old"]


def test_events_are_never_changed(tmp_path):
    import sqlite3

    control = Control(tmp_path / "control.sqlite")
    control.propose("claim_conflict", None, {"x": (1.0, {})})
    with pytest.raises(sqlite3.IntegrityError), control.write() as db:
        db.execute("DELETE FROM review_events")
    control.close()

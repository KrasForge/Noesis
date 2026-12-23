"""Readers for the formats publishers moved to in 2026; every input here is made up for the test."""

from __future__ import annotations

import base64
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.ingestion.astronomy_registration_sources import RegistrationFormatError, parse_gcat
from src.ingestion.enforcement_sources import EnforcementFormatError, parse_edpb_register, requests_for
from src.ingestion.engineering_safety_sources import parse_bfu_table
from src.ingestion.insurance_sources import quote_cell
from src.ingestion.legislation_sources import LegislationFormatError, parse_clerk_vote
from src.ingestion.product_sources import parse_rasff_feed
from src.ingestion.public_finance_sources import parse_day_first
from src.ingestion.seven_zip import SevenZipError, members
from src.ingestion.source_packs import SourcePackError

ARCHIVE = base64.b64decode(
    "N3q8ryccAAR5ChIagwAAAAAAAAAgAAAAAAAAABBkM7YBAB15ZWFyO3ZhbHVlCjIwOTk7NQpzZWNvbmQgZmlsZQoAAACBMweuD9As"
    "9LyfP0dBBwq+u4ROvmfUnAoi/I6At3CiGTkhNywC3BbOVZ/c0qmQqNrDZMUxZwE1j6Cb4ifQZmhOl9c9zJ4F27ES+HK3NxtqSbbW"
    "6SrSX9G0y6OBmgAAABcGIgEJYQAHCwEAASMDAQEFXQAQAAAMbgoBoNuUawAA"
)


def test_7z_members_are_unpacked():
    assert members(ARCHIVE) == {"a.csv": b"year;value\n2099;5\n", "b.txt": b"second file\n"}


def test_7z_refuses_other_files_damage_and_too_much_content():
    damaged = bytearray(ARCHIVE)
    damaged[-1] ^= 0xFF
    for raw in (b"PK\x03\x04", ARCHIVE[:40], bytes(damaged)):
        with pytest.raises(SevenZipError):
            members(raw)
    with pytest.raises(SevenZipError):
        members(ARCHIVE, max_bytes=5)


def _vote(position="Yea", roll=7):
    return (
        "<rollcall-vote><vote-metadata><congress>119</congress><session>1st</session>"
        f"<rollcall-num>{roll}</rollcall-num><legis-num>H R 12</legis-num><vote-question>On Passage</vote-question>"
        "<vote-type>YEA-AND-NAY</vote-type><vote-result>Passed</vote-result><action-date>8-Dec-2025</action-date>"
        "</vote-metadata><vote-data><recorded-vote>"
        '<legislator name-id="X000001" party="D" state="ZZ">Example</legislator>'
        f"<vote>{position}</vote></recorded-vote></vote-data></rollcall-vote>"
    ).encode()


UNIT = {"congress": 119, "session": 1, "roll": 7}


def test_house_roll_call_names_the_bill_the_day_and_the_members_id():
    (record,) = parse_clerk_vote(_vote(), UNIT)
    fields = record["fields"]
    assert (fields["chamber"], fields["date"], fields["result"]) == ("House", "2025-12-08", "Passed")
    assert record["bill_key"] and "119" in record["bill_key"]
    assert [(p["scheme"], p["member_id"], p["position"]) for p in fields["positions"]] == [
        ("us-bioguide", "X000001", "Yea")]


def test_house_roll_call_refuses_another_vote_and_an_unknown_position():
    for raw in (_vote(roll=8), _vote("Perhaps"), b"<html/>"):
        with pytest.raises(LegislationFormatError):
            parse_clerk_vote(raw, UNIT)


ENTRY = """<div  class="foss-decision-teaser"><div class="a__id"> EDPBI:EE:OSS:D:2099:1 </div>
<time datetime="2099-09-30T12:00:00Z">30 September</time><a href="/system/files/2099-12/one.pdf">one</a>
<dl><dd class="a__main-legel-ref-value a__x">Article 17 (Right to erasure)</dd>
<dd class="a__concerned-sa-value a__x"><div class="icon-flag-es"></div></dd>
<dd class="a__outcome-value a__x">Reprimand</dd></dl></div>"""


def test_register_entry_becomes_an_action_of_the_lead_authority_with_its_document():
    records = parse_edpb_register(ENTRY.encode())
    action = next(r for r in records if r["kind"] == "enforcement_action")
    assert (action["action_number"], action["decided_on"]) == ("EDPBI:EE:OSS:D:2099:1", "2099-09-30")
    assert (action["authority"], action["outcome_as_published"]) == ("eu-dpa-ee", "Reprimand")
    assert [c["country"] for c in action["concerned_authorities"]] == ["ES"]
    assert any(r["kind"] == "enforcement_decision" and r["url"].endswith("/one.pdf") for r in records)


def test_register_page_without_entries_or_without_a_number_is_refused():
    for page in ("<html></html>", ENTRY.replace("EDPBI:EE", "EE")):
        with pytest.raises(EnforcementFormatError):
            parse_edpb_register(page.encode())
    path, parameters = requests_for("edpb-art60-html", {"register_page": "1"})["entry"]
    assert path.endswith("one-stop-shop-decisions_en") and parameters == {"page": 1}


REPORT = "S.23.01.22\nOwn funds\nTotal Group SCR \n18\x1b895 \n \nRatio \n331% \nTwice \n1 \nTwice \n2 \nEmpty \n \n"


@pytest.mark.parametrize("label, value, unit", [
    ("Total Group SCR", "18895", "EUR million"), ("Ratio", "331", "%"),
    ("Twice", None, "EUR million"), ("Empty", None, "EUR million"), ("Absent", None, "EUR million")])
def test_labelled_report_row_is_read_only_when_it_has_one_number(label, value, unit):
    figure = {"template": "S.23.01.22", "row": "R0680", "row_label": label, "column": "C0010", "label": label,
              "unit": "EUR million", "currency": "EUR"}
    cell = quote_cell(REPORT, figure, {"decimal": "."})
    assert (cell["value"], cell["unit"]) == (value, unit)
    assert cell["status"] == ("reported" if value else "unknown")


BFU = ("Jahr;Datum;Aktenzeichen;Unfallland;Unfallort;Ereignisschwere;Verletzungsgrad;Hersteller/Muster;Betriebsart;"
       "LFZ-Schaden\n"
       "2099;01.02.2099;BFU99-1;Deutschland;Ort;Unfall;Keine;Muster A;Privat;Ohne\n"
       "2099;01.02.2099;BFU99-1;Deutschland;Ort;Unfall;Keine;Muster B;Privat;Ohne\n"
       "2098;01.02.2098;BFU98-1;Deutschland;Ort;Unfall;Keine;Muster A;Privat;Ohne\n")


def test_bfu_rows_of_one_file_number_are_one_occurrence():
    found, skipped = parse_bfu_table(BFU.encode("cp1252"), url="https://www.bfu-web.de/x.csv", year="2099")
    assert (len(found), skipped) == (1, 1)
    statement = found[0][1]
    assert statement["occurrence"]["occurred_on"] == "2099-02-01"
    assert [s["fields"]["model"] for s in statement["subjects"]] == ["Muster A", "Muster B"]
    with pytest.raises(SourcePackError):
        parse_bfu_table(b"<html>captcha</html>", url="https://www.bfu-web.de/x.csv", year="2099")


def _feed(description="Notified by Germany on 03/02/2099"):
    return (f"<rss><channel><item><title>2099.0001 - Something in food</title><link>https://example.test/1</link>"
            f"<description>{description}</description></item></channel></rss>").encode()


def test_rasff_feed_states_reference_country_and_day():
    (notice,) = parse_rasff_feed(_feed())
    assert "2099.0001" in str(notice) and "2099-02-03" in str(notice)
    with pytest.raises(SourcePackError):
        parse_rasff_feed(_feed("Notified by Germany"))


GCAT = ("#JCAT\tSatcat\tPiece\tType\tName\tDDate\tStatus\n# Updated 2099 Dec  1 1200\n"
        "S1\t00001\t2099-001B\tR2\tStage\t2099 Mar  4 0506?\tR\n"
        "S2\t00002\t2099-001A\tP\tCraft\t2099 Mar  5\tR\n"
        "S3\t00003\t2098-001A\tR1\tOld\t2098 Mar  5\tR\n"
        "S4\t00004\t2099-002A\tR1\tUp\t2099 Mar  5\tO\n")


def test_gcat_keeps_reentered_objects_of_the_year_and_type():
    result = parse_gcat(GCAT.encode(), {"years": ["2099"], "columns": {"type": "R"}},
                        {"url": "https://planet4589.org/x.tsv", "label": "catalogue"})
    assert (result.counts["rows"], result.counts["out_of_scope"]) == (4, 3)
    text = str(result.records)
    assert "Stage" in text and "marked uncertain" in text and "Craft" not in text
    with pytest.raises(RegistrationFormatError):
        parse_gcat(b"other\n", {"years": ["2099"]}, {"url": "https://planet4589.org/x.tsv", "label": "catalogue"})


def test_day_first_dates():
    assert parse_day_first("03/02/2099") == "2099-02-03"
    assert parse_day_first("2099-02-03") is None


def _live_check():
    path = Path(__file__).resolve().parents[3] / "scripts/live_check.py"
    if not path.exists():
        pytest.skip("the merged checkout has no pack scripts")
    spec = importlib.util.spec_from_file_location("live_check", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_live_check_does_not_count_refused_rows_as_working():
    module = _live_check()
    rows = [{"rejection": {"code": "invalid_date", "reason": "unparseable date"}}, {"record": {"kind": "event"}}]
    source = {"source_id": "s", "auth": {"kind": "none"}, "operations": ["documents"],
              "budgets": {"max_pages": 1, "max_results": 10}}

    def run(records):
        page = SimpleNamespace(records=records, next_cursor=None, receipt={})
        factory = SimpleNamespace(compile=lambda *_a, **_k: SimpleNamespace(fetch_page=lambda *_a, **_k: page))
        return module.check(source, {}, None, factory, lambda _conn: SimpleNamespace(project_page=lambda **_k: None))

    assert run(rows) == (1, "ok")
    assert run(rows[:1]) == (0, "every record was refused: unparseable date")


def test_live_check_does_not_count_a_removed_item_as_working():
    module = _live_check()
    assert module._gone({"record": {"kind": "removal"}}) and module._gone({"state": "removed_by_source"})
    assert not module._gone({"record": {"kind": "enforcement_action", "removed_by_source": False}})


def test_water_map_service_is_asked_once_per_water_body_and_cycle():
    from src.ingestion.water_sources import WaterFormatError, requests_for, wise_map_rows

    entry = {"kind": "water_body_status", "eu_codes": ["DEAA_1", "DEAA_2"], "cycles": ["2016", "2022"], "map_layer": 2}
    requests = requests_for("eea-wise", entry)
    assert len(requests) == 4
    assert {query["where"] for _, _, query in requests} == {
        "euSurfaceWaterBodyCode='DEAA_1'", "euSurfaceWaterBodyCode='DEAA_2'"}
    assert "WFD2016_" in requests[0][1] and "WFD2022_" in requests[-1][1]
    assert requests_for("eea-wise", {k: v for k, v in entry.items() if k != "map_layer"})[0][1] == "/sql"
    assert wise_map_rows({"features": [{"attributes": {"cYear": 2022}}]}) == [{"cYear": 2022}]
    for body in ({"error": {"code": 400}}, {"features": [], "exceededTransferLimit": True}):
        with pytest.raises(WaterFormatError):
            wise_map_rows(body)


def test_minor_planet_center_ids_are_sent_as_a_body():
    from src.ingestion.astronomy_sources import _mpc_query

    asked = []
    ask = _mpc_query(lambda **request: asked.append(request) or {"status": 200, "content": b"{}"})
    ask(url="https://data.minorplanetcenter.net/api/query-identifier?ids=99942&ids=2099+AB", params={}, timeout=5)
    assert asked == [{"url": "https://data.minorplanetcenter.net/api/query-identifier", "params": {}, "timeout": 5,
                      "json_body": {"ids": ["99942", "2099 AB"]}}]


@pytest.mark.parametrize("text", ["20990928", "2099-09-28", "28.09.2099"])
def test_catastrophe_dates_are_read_as_the_publisher_writes_them(text):
    from src.domains.market.insurance import iso_day

    assert iso_day(text) == "2099-09-28"

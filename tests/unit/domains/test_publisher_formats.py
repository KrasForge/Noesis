"""Reader details that follow what the publishers send today."""

from __future__ import annotations

import io
import zipfile

import pytest

from src.ingestion.development_finance_sources import document_url
from src.ingestion.extractives_sources import parse_usgs
from src.ingestion.fisheries_sources import FisheriesFormatError, fishstat_archive, parse_fishstat
from src.ingestion.insurance_sources import read_csv
from src.ingestion.trade_sources import comext_period
from src.ingestion.transit_sources import parse_schedule


def _zip(members: dict[str, str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, body in members.items():
            archive.writestr(name, body)
    return out.getvalue()


def test_comext_months_are_read_in_both_spellings():
    assert comext_period("2099M01") == comext_period("2099-01")
    assert comext_period("2099-01")[0] == "2099-01"


def test_table_header_may_follow_a_title():
    declared = {"columns": {"event_name": "Name", "amount": "Cost"}}
    rows, missing = read_csv(b"A title\n(in millions)\nName,Cost\nStorm,5\n", declared)
    assert missing == []
    assert [(r["event_name"], r["amount"], r["_row"]) for r in rows] == [("Storm", "5", 4)]


def test_table_without_the_declared_columns_still_reports_them():
    _, missing = read_csv(b"Name,Other\nStorm,5\n", {"columns": {"event_name": "Name", "amount": "Cost"}})
    assert missing == ["amount"]


def test_zipped_fishstat_release_uses_iso_country_codes():
    body = fishstat_archive(_zip({
        "Capture_Quantity.csv": '"COUNTRY.UN_CODE","SPECIES.ALPHA_3_CODE","AREA.CODE","MEASURE","PERIOD","VALUE",'
                                '"STATUS"\n"578","COD","27","Q_tlw",2024,7,"A"\n"999","COD","27","Q_tlw",2024,1,"A"\n',
        "CL_FI_COUNTRY_GROUPS.csv": '"UN_Code","ISO3_Code"\n"578","NOR"\n"999",""\n'}))
    entry = {"areas": ["27"], "species": ["COD"], "countries": ["NOR"], "years": [2024], "release": "R1",
             "release_date": "2026-03-30"}
    assert len(parse_fishstat(body, "https://www.fao.org/x.zip", origin="fixture", entry=entry)) == 1
    assert "\n999," in body


def test_fishstat_archive_without_its_table_is_refused():
    with pytest.raises(FisheriesFormatError):
        fishstat_archive(_zip({"ReadMe.txt": "none"}))


def _minerals(where: bool):
    column = {"column": "Value", "statistic": "production", "unit": "t", "year": "2025"}
    if where:
        column["where"] = {"Commodity": "Copper", "Statistics": "Production"}
    return {"label": "x", "url": "https://www.sciencebase.gov/x", "columns": {"country": "Country"},
            "commodity": {"code": "copper", "label": "Copper", "definition": {"text": "Copper", "reference": "r"}},
            "countries": {"Chile": {"iso2": "CL"}},
            "release": {"label": "R", "published_on": "2026-02-06", "version": "v"}, "value_columns": [column]}


def test_long_mineral_table_reads_only_the_declared_rows():
    raw = (b"Commodity,Country,Statistics,Value\nCopper,Chile,Imports,68\nCopper,Chile,Production,5300\n"
           b"Lithium,Elsewhere,Production,1\n")
    parsed = parse_usgs(raw, document=_minerals(True))
    assert parsed["item_count"] == 1
    assert [o["row"] for o in parsed["items"][0]["observations"]] == [3]


def test_transit_reader_keeps_only_the_declared_route():
    feed = _zip({
        "agency.txt": "agency_id,agency_name\nA,Agency\n",
        "routes.txt": "route_id,route_short_name\nR1,1\nR2,2\n",
        "trips.txt": "route_id,service_id,trip_id\nR1,S,T1\nR2,S2,T2\n",
        "stop_times.txt": "trip_id,stop_id,stop_sequence\nT1,X,1\nT2,Y,1\n\n",
        "stops.txt": "stop_id,stop_name\nX,Ex\nY,Why\n",
        "calendar_dates.txt": "service_id,date,exception_type\nS,20990101,1\nS2,20990101,1\n"})
    parsed = parse_schedule(feed, ["R1", "R9"], max_stop_times=10)
    assert [s["stop_id"] for s in parsed["stops"]] == ["X"]
    assert [d["service_id"] for d in parsed["calendar_dates"]] == ["S"]
    assert parsed["missing_routes"] == ["R9"]


def test_oecd_series_come_from_the_declared_data_service():
    document = {"flow": "OECD.DCD.FSD,DSD_CRS@DF_CRS,1.8", "key": "DEU.KEN", "params": {}}
    default = document_url(document)
    assert document_url(document, "https://sdmx.oecd.org/public/rest/data") == default
    other = document_url(document, "https://sdmx.oecd.org/dcd-public/rest/data")
    assert other == default.replace("/public/", "/dcd-public/")

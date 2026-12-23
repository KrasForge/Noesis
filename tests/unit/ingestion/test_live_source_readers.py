"""Readers for publications whose addresses or formats changed: workbook sheets, OGC features, open data cases."""

from __future__ import annotations

import io
import json
import urllib.request
import zipfile

import pytest

from src.domains.technical.registries import MavenCentralProvider
from src.ingestion.competition_sources import CompetitionFormatError, parse_ec_case, requests_for
from src.ingestion.demographic_sources import DemographicFormatError, parse_berlin
from src.ingestion.sheet_rows import SheetError, sheet_rows
from src.ingestion.source_pack_runtime import HTTPSPageAdapter, _validate_redirect
from src.ingestion.source_packs import SourcePackError
from src.ingestion.wfs_api import WfsFeatureAdapter, validate_wfs_declaration
from tests.unit.geospatial_pack_helpers import manifest, source

MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
RELS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def _workbook(sheet_xml: str, *, shared: str = "", name: str = "T1") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as book:
        book.writestr("xl/workbook.xml", f'<workbook xmlns="{MAIN}" xmlns:r="{RELS}"><sheets>'
                      f'<sheet name="{name}" sheetId="1" r:id="rId1"/></sheets></workbook>')
        book.writestr("xl/_rels/workbook.xml.rels", '<Relationships><Relationship Id="rId1" '
                      'Target="worksheets/sheet1.xml"/></Relationships>')
        if shared:
            book.writestr("xl/sharedStrings.xml", f'<sst xmlns="{MAIN}">{shared}</sst>')
        book.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return out.getvalue()


def _sheet(rows: dict[int, dict[str, str]]) -> str:
    body = "".join(
        f'<row r="{number}">' + "".join(
            f'<c r="{column}{number}"><v>{text}</v></c>' if text.isdigit() else
            f'<c r="{column}{number}" t="inlineStr"><is><t>{text}</t></is></c>' for column, text in cells.items()
        ) + "</row>" for number, cells in rows.items())
    return f'<worksheet xmlns="{MAIN}"><sheetData>{body}</sheetData></worksheet>'


def test_sheet_rows_keep_positions_and_shared_text():
    raw = _workbook(f'<worksheet xmlns="{MAIN}"><sheetData><row r="2"><c r="A2" t="s"><v>0</v></c>'
                    '<c r="C2"><v>7</v></c></row></sheetData></worksheet>',
                    shared="<si><r><t>Mit</t></r><r><t>te</t></r><rPh><t>x</t></rPh></si>")
    assert sheet_rows(raw, "T1") == [[], ["Mitte", "", "7"]]


def test_sheet_rows_refuse_other_files_missing_sheets_and_entities():
    with pytest.raises(SheetError):
        sheet_rows(b"not a workbook", "T1")
    with pytest.raises(SheetError):
        sheet_rows(_workbook(_sheet({1: {"A": "x"}})), "T2")
    with pytest.raises(SheetError):
        sheet_rows(_workbook('<!DOCTYPE a [<!ENTITY e "x">]><worksheet>&e;</worksheet>'), "T1")


LAYOUT = {"sheet": "T1", "period": "Stichtag", "geography": "code", "geography_label": "name", "total": "Berlin",
          "geographies": {"Mitte": "01", "Pankow": "03"}}
ROWS = {1: {"A": "Stichtag", "B": "Berlin", "C": "Mitte", "D": "Pan-kow"}, 2: {"B": "Insgesamt"},
        3: {"A": "45657", "B": "30", "C": "10", "D": "20"}}


DEFINITION = {"concept": "population_stock", "measure": "stock", "procedure": "none", "population_base": "register",
              "reference": {"kind": "date", "label": "31 December"}, "breakdown": "none", "source_text": "Einwohner"}


def _berlin(rows=None, **changed):
    document = {"url": "https://example.test/a.xlsx", "label": "table", "table": "T", "frequency": "annual",
                "geography_level": {"scheme": "berlin-bezirk", "level": "bezirk", "code_list_version": "2001"},
                "columns": {**LAYOUT, "values": {"Insgesamt": "residents"}, **changed},
                "definitions": {"residents": DEFINITION}}
    return parse_berlin(_workbook(_sheet(rows or ROWS)), document=document)


def test_district_workbook_gives_each_district_and_leaves_the_city_total_out():
    series = _berlin()["series"]
    assert len(series) == 2
    text = json.dumps(series, default=str)
    assert "2024-12-31" in text and "Mitte" in text and "Pankow" in text
    assert sorted(o["value"] for s in series for o in s["observations"]) == ["10", "20"]


def test_district_workbook_refuses_an_undeclared_district_or_missing_group():
    with pytest.raises(DemographicFormatError):
        _berlin(geographies={"Mitte": "01"})
    with pytest.raises(DemographicFormatError):
        _berlin({1: ROWS[1], 2: {"B": "Andere"}, 3: ROWS[3]})


def _case_file():
    return json.dumps({"AT.1": {
        "metadata": {"caseNumber": ["AT.1"], "caseTitle": ["Example"], "caseInstrument": ["AT"],
                     "caseCompanies": ["Example Company"],
                     "caseSectors": [json.dumps({"code": "J.61", "label": "Telecoms"})]},
        "decisions": [{"metadata": {"decisionAdoptionDate": ["2020-01-02"],
                                    "decisionTypes": [json.dumps({"label": "Prohibition"})]},
                       "decisionAttachments": []}],
    }}).encode()


def test_open_data_case_is_read_from_the_instruments_file():
    unit = {"case_number": "AT.1", "open_data": True}
    assert requests_for("ec-case-json", unit) == {"case": ("/case-data-AT.json", {})}
    assert requests_for("ec-case-json", {"case_number": "AT.1"}) == {"case": ("/api/cases/AT.1", {})}
    text = json.dumps(parse_ec_case({"case": _case_file()}, unit))
    assert "Example Company" in text and "Prohibition" in text and "2020-01-02" in text


def test_open_data_case_must_be_in_the_file():
    with pytest.raises(CompetitionFormatError):
        parse_ec_case({"case": _case_file()}, {"case_number": "AT.2", "open_data": True})


def test_ogc_features_use_the_standards_parameters():
    declared = json.loads(json.dumps(source(manifest(), "berlin-bezirksgrenzen")))
    assert "SERVICE" in WfsFeatureAdapter(declared, transport=lambda *a, **k: {}).request_parameters({}, start=0, count=10)
    declared["wfs"]["protocol"] = "ogc-api-features"
    adapter = WfsFeatureAdapter(declared, transport=lambda *a, **k: {})
    params = adapter.request_parameters({"parameters": {"bbox": [13.0, 52.0, 13.1, 52.1]}}, start=20, count=10)
    assert params == {"f": "json", "limit": 10, "offset": 20, "bbox": "13.0,52.0,13.1,52.1"}
    declared["wfs"]["protocol"] = "other"
    with pytest.raises(SourcePackError):
        validate_wfs_declaration(declared)


def test_a_redirect_reaches_only_the_exact_host_the_adapter_names():
    start = "https://api.example.test/file"
    public = lambda _: ["8.8.8.8"]
    _validate_redirect(start, "https://files.example.test/x", public, redirect_hosts=("files.example.test",))
    for target in ("https://evil.files.example.test/x", "https://files.example.test.evil.test/x"):
        with pytest.raises(SourcePackError) as caught:
            _validate_redirect(start, target, public, redirect_hosts=("files.example.test",))
        assert caught.value.code == "network_policy"
    with pytest.raises(SourcePackError):
        _validate_redirect(start, "https://files.example.test/x", lambda _: ["127.0.0.1"],
                           redirect_hosts=("files.example.test",))
    with pytest.raises(SourcePackError):
        _validate_redirect(start, "http://files.example.test/x", public, redirect_hosts=("files.example.test",))


@pytest.mark.parametrize("target, kept", [("https://files.example.test/x", False), ("https://api.example.test/x", True)])
def test_credentials_do_not_follow_a_redirect_to_another_host(monkeypatch, target, kept):
    seen = {}

    class Stop(Exception):
        pass

    def build_opener(handler):
        class Opener:
            def open(self, req, timeout=None):
                seen["next"] = handler.redirect_request(req, None, 302, "Found", {}, target)
                raise Stop

        return Opener()

    monkeypatch.setattr("src.ingestion.source_pack_runtime._validate_endpoint", lambda *a, **k: None)
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 443))])
    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    with pytest.raises((Stop, SourcePackError)):
        HTTPSPageAdapter._request(
            url="https://api.example.test/file", params={}, timeout=5, redirect_hosts=("files.example.test",),
            headers={"Authorization": "Bearer x", "X-Api-Key": "x", "Accept": "text/csv", "User-Agent": "Noesis/1.0"})
    names = {name.casefold() for name in seen["next"].headers}
    assert {"accept", "user-agent"} <= names
    assert ({"authorization", "x-api-key"} <= names) is kept


def test_maven_central_is_read_at_its_current_address():
    assert MavenCentralProvider.registry_url == "https://central.sonatype.com"


def test_a_query_can_be_sent_as_the_body_of_a_get(monkeypatch):
    seen = {}

    class Opener:
        def open(self, req, timeout=None):
            seen["request"] = req
            raise TimeoutError

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_handlers: Opener())
    with pytest.raises(SourcePackError):
        HTTPSPageAdapter._request(url="https://api.example.test/ids", params={}, headers={"Accept": "application/json"},
                                  timeout=5, json_body={"ids": ["99942"]})
    request = seen["request"]
    assert request.get_method() == "GET" and json.loads(request.data) == {"ids": ["99942"]}
    assert request.get_header("Content-type") == "application/json"

"""The German election and lobby-register parsers against the layout the live files really have.

The figures and names are authored; the layout (a prose preamble before the header row, the group kind
``Einzelbewerber/Wählergruppe``, account facts in ``accountDetails``, one registrant listed once per version)
is that of kerg2.csv (BTW 2025) and the Lobbyregister search export (schema R2.27), both read on 2026-12-20.
"""

from __future__ import annotations

import json

import pytest

from src.ingestion.election_sources import ElectionFormatError, parse_kerg
from src.ingestion.lobbying_sources import parse_export

KERG = """\ufeff(c) Die Bundeswahlleiterin, Wiesbaden 2099;;;;;;;;;;;;
Ergebnisse nach Wahlkreisen;;;;;;;;;;;;
Status:;Endgültig;;;;;;;;;;;
Stand:;14.03.2099;10:50;;;;;;;;;;
;;;;;;;;;;;;
Wahlart;Wahltag;Gebietsart;Gebietsnummer;Gebietsname;UegGebietsart;UegGebietsnummer;Gruppenart;Gruppenname;Gruppenreihenfolge;Stimme;Anzahl;Prozent
BT;23.02.2099;Wahlkreis;1;Musterkreis;Land;1;System-Gruppe;Wahlberechtigte;-4;;1000;
BT;23.02.2099;Wahlkreis;1;Musterkreis;Land;1;System-Gruppe;Gültige;-1;1;800;80
BT;23.02.2099;Wahlkreis;1;Musterkreis;Land;1;Partei;Musterpartei;1;1;500;62,5
BT;23.02.2099;Wahlkreis;1;Musterkreis;Land;1;Einzelbewerber/Wählergruppe;EB: Muster;30;1;300;37,5
"""


def _registrant(number: str, entry_id: int, active: bool) -> dict:
    return {
        "registerNumber": number,
        "registerEntryDetails": {
            "registerEntryId": entry_id,
            "validFromDate": "2099-01-20T10:00:00.000+01:00",
        },
        "accountDetails": {
            "activeLobbyist": active,
            "firstPublicationDate": "2098-03-01T10:00:00.000+01:00",
        },
        "lobbyistIdentity": {"identity": "ORGANIZATION", "name": f"Fiktiv {number}"},
        "activitiesAndInterests": {
            "activity": {"code": "ACT_X", "de": "Unternehmen", "en": "Company"},
            "fieldsOfInterest": [],
        },
    }


def _export(*results: dict) -> dict:
    payload = {"sourceDate": "2099-02-01T06:31:00.046+01:00", "results": list(results)}
    return parse_export("de-lobbyregister-json", json.dumps(payload).encode())


def test_kerg_reads_past_the_preamble() -> None:
    parsed = parse_kerg(KERG.encode())

    assert parsed["stated_vintage"] == "certified"
    assert parsed["published_at"] == "2099-03-14T10:50:00"
    assert parsed["elections"][0]["name"] is None  # no line of the preamble names the election
    (contest,) = parsed["contests"]
    assert contest["figures"]["totals"]["electorate"] == 1000
    assert {(e["name"], e["kind"], e["votes"]) for e in contest["figures"]["entries"]} == {
        ("Musterpartei", "party", 500),
        ("EB: Muster", "candidate", 300),
    }


def test_kerg_without_its_columns_is_still_refused() -> None:
    with pytest.raises(ElectionFormatError, match="missing columns"):
        parse_kerg(KERG.replace("Gebietsnummer;Gebietsname", "Nummer;Name").encode())


def test_lobbyregister_search_export_states_who_has_left() -> None:
    entries = _export(_registrant("R009901", 1, True), _registrant("R009902", 2, False))[
        "entries"
    ]

    assert [e["lifecycle"] for e in entries] == ["active", "deregistered"]
    assert entries[0]["registered_on"] == "2098-03-01"
    assert entries[0]["category"] == "Unternehmen"


def test_lobbyregister_keeps_each_listed_version_of_a_registrant() -> None:
    entries = _export(_registrant("R009901", 1, True), _registrant("R009901", 2, True))[
        "entries"
    ]

    assert [e["native_version"] for e in entries] == ["1", "2"]

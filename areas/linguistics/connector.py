"""Join the files of a dataset in the format CLDF into one table, with names instead of codes."""

import csv
import io
import urllib.request


def fetch(settings, target):
    def rows(name):
        with urllib.request.urlopen(settings["address"] + name + ".csv", timeout=100) as response:
            return list(csv.DictReader(io.StringIO(response.read().decode("utf-8-sig"), newline="")))

    found = {"glottolog_languages": glottolog, "wals_features": wals, "grambank_features": grambank,
             "phoible_phonemes": phoible}[settings["dataset"]](rows)
    first = next(found)
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.DictWriter(stream, first)
        out.writeheader()
        out.writerow(first)
        out.writerows(found)


def by_id(rows):
    return {row["ID"]: row for row in rows}


def glottolog(rows):
    languages, codes = by_id(rows("languages")), by_id(rows("codes"))
    said = {}
    for row in rows("values"):
        said[row["Language_ID"], row["Parameter_ID"]] = row
    for code, row in languages.items():
        def value(what, code=code):
            return said.get((code, what), {}).get("Value", "")

        def label(what, code=code):
            return codes[said[code, what]["Code_ID"]]["Name"] if value(what) else ""

        yield {"code": code, "name": row["Name"], "level": row["Level"], "category": label("category"),
               "parent_code": value("classification").rpartition("/")[2], "family_code": row["Family_ID"],
               "family": languages[row["Family_ID"]]["Name"] if row["Family_ID"] else "",
               "language_code": row["Language_ID"], "iso_639_3": row["ISO639P3code"], "is_isolate": row["Is_Isolate"],
               "macroarea": row["Macroarea"], "countries": row["Countries"], "latitude": row["Latitude"],
               "longitude": row["Longitude"], "endangerment": label("aes"), "best_description": label("med")}


def wals(rows):
    languages, features, codes = by_id(rows("languages")), by_id(rows("parameters")), by_id(rows("codes"))
    for row in rows("values"):
        language, code = languages[row["Language_ID"]], codes[row["Code_ID"]]
        yield {"language_code": language["ID"], "language": language["Name"], "glottocode": language["Glottocode"],
               "iso_639_3": language["ISO639P3code"], "family": language["Family"], "genus": language["Genus"],
               "feature_code": row["Parameter_ID"], "feature": features[row["Parameter_ID"]]["Name"],
               "value_code": row["Value"], "value": code["Name"], "source": row["Source"]}


def grambank(rows):
    languages, features, codes = by_id(rows("languages")), by_id(rows("parameters")), by_id(rows("codes"))
    for row in rows("values"):
        language, known = languages[row["Language_ID"]], row["Value"] != "?"
        yield {"language_code": language["ID"], "language": language["Name"], "glottocode": language["Glottocode"],
               "iso_639_3": language["ISO639P3code"], "family": language["Family_name"],
               "feature_code": row["Parameter_ID"], "feature": features[row["Parameter_ID"]]["Name"],
               "value_code": row["Value"] if known else "",
               "value": codes[row["Code_ID"]]["Description"] if known else "", "source": row["Source"]}


def phoible(rows):
    languages, sounds, works = by_id(rows("languages")), by_id(rows("parameters")), by_id(rows("contributions"))
    for row in rows("values"):
        language, work = languages[row["Language_ID"]], works[row["Contribution_ID"]]
        yield {"id": row["ID"], "inventory": row["Contribution_ID"], "collection": work["Contributor_ID"],
               "language_code": language["ID"], "language": language["Name"] or work["Name"],
               "iso_639_3": language["ISO639P3code"], "family": language["Family_Name"],
               "phoneme": row["Value"], "kind": sounds[row["Parameter_ID"]]["SegmentClass"],
               "is_marginal": row["Marginal"], "allophones": row["Allophones"]}

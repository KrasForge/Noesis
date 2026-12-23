"""Tables of materials out of archives and JSON."""

import csv
import io
import json
import re
import urllib.request
import zipfile

# Column of the table: field of JARVIS.
JARVIS = {"jid": "jid", "formula": "formula", "spacegroup_number": "spg_number", "spacegroup": "spg_symbol",
          "crystal_system": "crys", "dimensionality": "dimensionality", "functional": "func", "density": "density",
          "formation_energy": "formation_energy_peratom", "energy_above_hull": "ehull",
          "band_gap": "optb88vdw_bandgap", "band_gap_mbj": "mbj_bandgap", "bulk_modulus": "bulk_modulus_kv",
          "shear_modulus": "shear_modulus_gv", "poisson_ratio": "poisson", "magnetic_moment": "magmom_oszicar",
          "superconducting_temperature": "Tc_supercon", "reference": "reference"}


def fetch(settings, target):
    found = {"steel_properties": steel, "titanium_alloys": titanium, "jarvis_materials": jarvis}[settings["dataset"]]
    rows = found(settings["address"])
    first = next(rows)
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.DictWriter(stream, first)
        out.writeheader()
        out.writerow(first)
        out.writerows(rows)


def load(address):
    with urllib.request.urlopen(address, timeout=150) as response:
        return response.read()


def steel(address):
    archive = zipfile.ZipFile(io.BytesIO(load(address)))

    def rows(name):
        with archive.open(f"steel_pp_v1/{name}.csv") as stream:
            yield from csv.DictReader(io.TextIOWrapper(stream, encoding="utf-8-sig", newline=""))

    states = {row["state_id"]: row for row in rows("states")}
    articles = {row["source_id"]: row for row in rows("sources")}
    for row in rows("measurements"):
        state = states[row["state_id"]]
        article = articles[state["source_id"]]
        yield {"id": row["measurement_id"], "state_id": row["state_id"], "material": state["material_designation"],
               "steel_class": state["steel_class"], "composition": state["composition_wt_pct"],
               "composition_kind": state["composition_type"], "processing": state["processing_route"],
               "heat_treatment": state["heat_treatment"], "test_temperature": state["test_temperature_C"],
               "specimen": state["specimen_type"], "tier": state["tier"], "property": row["property"],
               "value": number(row["value"]), "unit": row["unit"], "value_mpa": row["value_mpa"],
               "statistic": row["value_stat"], "origin": row["value_nature"], "test_method": row["test_method"],
               "doi": article["doi"], "published": article["published"], "found_in": row["source_location"]}


def number(text):
    """Some are printed as 1,000 or as 7.53 × 10^8."""
    if re.fullmatch(r"\d{1,3}(,\d{3})+", text):
        return text.replace(",", "")
    return re.sub(r"\s*×\s*10\^", "e", text)


def titanium(address):
    # The first column is a line number without a name.
    for row in csv.DictReader(io.StringIO(load(address).decode("utf-8-sig"), newline="")):
        yield {name: value for name, value in row.items() if name}


def jarvis(address):
    files = [one for one in json.loads(load(address))["files"]
             if one["name"].startswith("jdft_3d") and one["name"].endswith(".json.zip")]
    archive = zipfile.ZipFile(io.BytesIO(load(max(files, key=lambda one: one["id"])["download_url"])))
    fields = set(JARVIS.values())
    # The crystal structures are most of the file: they are dropped while it is read, or the memory is not enough.
    with archive.open(archive.namelist()[0]) as stream:
        materials = json.load(stream, object_pairs_hook=lambda pairs: {k: v for k, v in pairs if k in fields})
    for one in materials:
        yield {name: "" if one.get(field) in ("na", None) else one[field] for name, field in JARVIS.items()}

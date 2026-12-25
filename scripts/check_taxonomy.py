#!/usr/bin/env python3
"""Verify ADR-008 decimal taxonomy, ADR-006 source depth, license hygiene, provenance, toolsets, and packs.

Exit 0 when every invariant holds; exit 1 with a JSON report on stderr/stdout otherwise.
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from noesis.packs import Packs  # noqa: E402

FORBIDDEN_TRADEMARKS = ("dewey", "ddc", "webdewey")
CANONICAL_MAIN_CLASSES = [f"{n:03d}" for n in range(0, 1000, 100)]
CANONICAL_DIVISIONS = [f"{n:03d}" for n in range(0, 1000, 10)]
REQUIRED_TOOLSETS = ("everyday", "research", "security", "economics", "engineering")
REQUIRED_LEGACY_CORE = {"companies": "380", "ownership": "380"}
REQUIRED_METRON_ASSETS = {
    "eurostat_unemployment": "330",
    "eurostat_house_prices": "330",
    "macro_vintages": "330",
    "market_equities": "330",
    "vienna_josefstadt_buildings": "710",
    "vienna_josefstadt_heights": "710",
}


def check_all(root: Path = ROOT) -> dict[str, Any]:
    errors: list[str] = []

    packs_dir = root / "packs"
    schedule_path = packs_dir / "decimal_schedule.json"
    taxonomy_path = packs_dir / "taxonomy.json"
    depth_path = packs_dir / "depth.json"
    toolsets_path = packs_dir / "toolsets.json"
    provenance_path = root / "PROVENANCE.tsv"

    # 1. License hygiene across all clean-room taxonomy artifacts, PROVENANCE.tsv, and pack.toml files
    hygiene_targets = [
        schedule_path,
        taxonomy_path,
        depth_path,
        toolsets_path,
        provenance_path,
        *sorted((root / "areas").glob("*/pack.toml")),
        *sorted((root / "cold").glob("*/pack.toml")),
    ]
    for path in hygiene_targets:
        if not path.is_file():
            errors.append(f"missing required file: {path.relative_to(root)}")
            continue
        lower = path.read_text(encoding="utf-8").lower()
        for term in FORBIDDEN_TRADEMARKS:
            if term in lower:
                errors.append(f"license hygiene failure: forbidden term {term!r} in {path.relative_to(root)}")

    if errors:
        return {"ok": False, "errors": errors}

    schedule = json.loads(schedule_path.read_text(encoding="utf-8"))
    taxonomy = json.loads(taxonomy_path.read_text(encoding="utf-8"))
    depth_doc = json.loads(depth_path.read_text(encoding="utf-8"))
    toolsets_doc = json.loads(toolsets_path.read_text(encoding="utf-8"))

    # 2. Schedule completeness
    if schedule.get("schema") != "noesis.decimal-schedule-v1" or schedule.get("license") != "CC0-1.0":
        errors.append("packs/decimal_schedule.json must declare schema noesis.decimal-schedule-v1 and license CC0-1.0")
    if sorted(schedule.get("main_classes", {})) != CANONICAL_MAIN_CLASSES:
        errors.append("packs/decimal_schedule.json main_classes must be exact 000..900")
    sched_canonical = sorted(
        code for code, entry in schedule.get("divisions", {}).items() if entry.get("kind") == "division"
    )
    if sched_canonical != CANONICAL_DIVISIONS:
        errors.append(f"packs/decimal_schedule.json canonical divisions mismatch: {len(sched_canonical)} != 100")

    # 3. Validate mounted packs via noesis engine (including pack-lock.toml SHA-256 verification)
    loaded = Packs(root, "all").all()
    quarantined = {area: pack.problem for area, pack in loaded.items() if pack.status == "quarantined"}
    if quarantined:
        errors.append(f"quarantined packs: {quarantined}")
    if len(loaded) != 59:
        errors.append(f"expected 59 validated packs, found {len(loaded)}")

    # 4. Taxonomy completeness (covered + stubs == 100) and alignment with disk packs
    if taxonomy.get("schema") != "noesis.taxonomy-v2":
        errors.append("packs/taxonomy.json must declare schema noesis.taxonomy-v2")
    tax_divisions = taxonomy.get("divisions", {})
    if sorted(tax_divisions) != CANONICAL_DIVISIONS:
        errors.append(f"packs/taxonomy.json must map exact 100 canonical divisions; found {len(tax_divisions)}")

    mapped_areas: dict[str, str] = {}
    recomputed_corroborated: list[str] = []
    recomputed_thin: list[str] = []
    recomputed_stubs: list[str] = []
    seen_legacy_core: dict[str, str] = {}
    seen_metron: dict[str, str] = {}

    for code in CANONICAL_DIVISIONS:
        entry = tax_divisions.get(code)
        if not isinstance(entry, dict):
            errors.append(f"taxonomy division {code} missing or not an object")
            continue

        providers = entry.get("providers", [])
        origin_orgs = sorted({str(p["origin_org"]) for p in providers})
        expected_depth = len(origin_orgs)

        packs_list = entry.get("packs", [])
        legacy_list = entry.get("legacy_core_areas", [])
        metron_list = entry.get("metron_public_assets", [])

        for pack_item in packs_list:
            area = str(pack_item["area"])
            if area in mapped_areas:
                errors.append(f"area {area!r} mapped in multiple taxonomy divisions")
            mapped_areas[area] = code
            if area not in loaded:
                errors.append(f"taxonomy maps unknown pack area {area!r}")
            else:
                disk_pack = loaded[area]
                if disk_pack.decimal_division != code:
                    errors.append(
                        f"area {area!r} division mismatch: pack.toml={disk_pack.decimal_division!r}, taxonomy={code!r}"
                    )
                if disk_pack.decimal_id != pack_item.get("decimal_id"):
                    errors.append(f"area {area!r} decimal_id mismatch between pack.toml and taxonomy.json")

        for item in legacy_list:
            seen_legacy_core[str(item["area"])] = code
        for item in metron_list:
            seen_metron[str(item["asset"])] = code

        if not packs_list and not legacy_list and not metron_list:
            expected_status = "catalog_stub"
            recomputed_stubs.append(code)
        elif expected_depth >= 2:
            expected_status = "active_corroborated"
            recomputed_corroborated.append(code)
        else:
            expected_status = "active_single_origin"
            recomputed_thin.append(code)

        if entry.get("status") != expected_status:
            errors.append(f"taxonomy division {code} status={entry.get('status')!r}, expected {expected_status!r}")
        if entry.get("origin_depth") != expected_depth:
            errors.append(f"taxonomy division {code} origin_depth={entry.get('origin_depth')}, expected {expected_depth}")

        # 5. Consistency with depth.json
        d_entry = depth_doc.get("divisions", {}).get(code)
        if not isinstance(d_entry, dict):
            errors.append(f"depth.json missing division {code}")
            continue
        if d_entry.get("depth") != expected_depth:
            errors.append(f"depth.json division {code} depth={d_entry.get('depth')}, expected {expected_depth}")
        if d_entry.get("origin_orgs") != origin_orgs:
            errors.append(f"depth.json division {code} origin_orgs mismatch")
        if d_entry.get("status") != expected_status:
            errors.append(f"depth.json division {code} status mismatch")

    missing_on_disk = sorted(set(loaded) - set(mapped_areas))
    if missing_on_disk:
        errors.append(f"packs on disk missing from taxonomy.json: {missing_on_disk}")
    if seen_legacy_core != REQUIRED_LEGACY_CORE:
        errors.append(f"legacy_core_areas mismatch: {seen_legacy_core} != {REQUIRED_LEGACY_CORE}")
    if seen_metron != REQUIRED_METRON_ASSETS:
        errors.append(f"metron_public_assets mismatch: {seen_metron} != {REQUIRED_METRON_ASSETS}")

    covered = len(recomputed_corroborated) + len(recomputed_thin)
    if covered + len(recomputed_stubs) != 100:
        errors.append(f"covered ({covered}) + stubs ({len(recomputed_stubs)}) != 100")

    if depth_doc.get("schema") != "noesis.depth-v2":
        errors.append("packs/depth.json must declare schema noesis.depth-v2")
    if depth_doc.get("corroborated_divisions") != recomputed_corroborated:
        errors.append("packs/depth.json corroborated_divisions mismatch with taxonomy.json")
    if depth_doc.get("thin_divisions") != recomputed_thin:
        errors.append("packs/depth.json thin_divisions mismatch with taxonomy.json")
    if depth_doc.get("stub_divisions") != recomputed_stubs:
        errors.append("packs/depth.json stub_divisions mismatch with taxonomy.json")

    # 6. PROVENANCE.tsv completeness
    with provenance_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    prov_paths = {row["legacy_path"]: row for row in rows}
    expected_prov_paths: set[str] = set()
    for area, pack in loaded.items():
        prefix = "cold" if pack.status == "frozen" else "areas"
        key = f"{prefix}/{area}"
        expected_prov_paths.add(key)
        if key not in prov_paths:
            errors.append(f"PROVENANCE.tsv missing pack {key!r}")
        else:
            row = prov_paths[key]
            if row["canonical_division"] != pack.decimal_division:
                errors.append(f"PROVENANCE.tsv division mismatch for {key!r}")
            if row["decimal_id"] != pack.decimal_id:
                errors.append(f"PROVENANCE.tsv decimal_id mismatch for {key!r}")
    for area, div in REQUIRED_LEGACY_CORE.items():
        expected_prov_paths.add(area)
        if area not in prov_paths or prov_paths[area]["canonical_division"] != div:
            errors.append(f"PROVENANCE.tsv missing or mismatched legacy core area {area!r}")
    for asset, div in REQUIRED_METRON_ASSETS.items():
        key = f"metron:{asset}"
        expected_prov_paths.add(key)
        if key not in prov_paths or prov_paths[key]["canonical_division"] != div:
            errors.append(f"PROVENANCE.tsv missing or mismatched Metron asset {key!r}")
    if len(prov_paths) != len(rows):
        errors.append("PROVENANCE.tsv contains duplicate legacy_path rows")
    extra_prov = sorted(set(prov_paths) - expected_prov_paths)
    if extra_prov:
        errors.append(f"PROVENANCE.tsv has unexpected rows: {extra_prov}")

    # 7. packs/toolsets.json validation against real Packs selector expansion
    if toolsets_doc.get("schema") != "noesis.toolsets-v1":
        errors.append("packs/toolsets.json must declare schema noesis.toolsets-v1")
    toolsets = toolsets_doc.get("toolsets", {})
    for preset in REQUIRED_TOOLSETS:
        if preset not in toolsets:
            errors.append(f"packs/toolsets.json missing required preset {preset!r}")
            continue
        cfg = toolsets[preset]
        selector = str(cfg.get("selector", ""))
        resolved = Packs(root, selector, locked=False).all()
        active = sorted(area for area, pack in resolved.items() if pack.status in ("active", "frozen"))
        if cfg.get("areas") != active:
            errors.append(f"toolset {preset!r} areas mismatch: declared={cfg.get('areas')}, resolved={active}")
        if cfg.get("area_count") != len(active):
            errors.append(f"toolset {preset!r} area_count={cfg.get('area_count')} != {len(active)}")

    return {
        "ok": not errors,
        "areas": len(loaded),
        "quarantined": len(quarantined),
        "covered": covered,
        "stubs": len(recomputed_stubs),
        "corroborated": len(recomputed_corroborated),
        "thin": len(recomputed_thin),
        "provenance_rows": len(rows),
        "toolsets": len(toolsets),
        "errors": errors,
    }


def main() -> int:
    report = check_all(ROOT)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

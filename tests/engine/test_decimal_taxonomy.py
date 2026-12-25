"""ADR-008 decimal pack taxonomy, license hygiene, and selector tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKS_DIR = ROOT / "packs"
FORBIDDEN_TERMS = ("dewey", "ddc", "webdewey")
CANONICAL_MAIN_CLASSES = [f"{n:03d}" for n in range(0, 1000, 100)]
CANONICAL_DIVISIONS = [f"{n:03d}" for n in range(0, 1000, 10)]
DENSE_SECTIONS = ("004", "005", "006", "355", "621")


def test_decimal_schedule_completeness_and_schema() -> None:
    schedule_path = PACKS_DIR / "decimal_schedule.json"
    assert schedule_path.is_file(), "packs/decimal_schedule.json must exist"
    data = json.loads(schedule_path.read_text(encoding="utf-8"))

    assert data["schema"] == "noesis.decimal-schedule-v1"
    assert data["license"] == "CC0-1.0"
    assert sorted(data["main_classes"]) == CANONICAL_MAIN_CLASSES

    divisions = data["divisions"]
    canonical = sorted(code for code, entry in divisions.items() if entry.get("kind") == "division")
    assert canonical == CANONICAL_DIVISIONS
    assert len(canonical) == 100

    for section in DENSE_SECTIONS:
        assert section in divisions
        assert divisions[section]["kind"] == "section"

    for code, entry in divisions.items():
        assert re.fullmatch(r"[0-9]{3}", code), f"invalid decimal code: {code}"
        assert entry["main_class"] == f"{code[0]}00"
        assert isinstance(entry["caption"], str) and len(entry["caption"].strip()) >= 3
        assert re.fullmatch(r"Q[1-9][0-9]*", entry["wikidata_qid"]), f"invalid QID for {code}: {entry['wikidata_qid']}"


def test_license_hygiene_zero_trademark_strings() -> None:
    targets = [
        PACKS_DIR / "decimal_schedule.json",
        PACKS_DIR / "taxonomy.json",
        PACKS_DIR / "depth.json",
        PACKS_DIR / "toolsets.json",
    ]
    checked = 0
    for path in targets:
        if not path.is_file():
            continue
        checked += 1
        text = path.read_text(encoding="utf-8").lower()
        for term in FORBIDDEN_TERMS:
            assert term not in text, f"forbidden trademark term {term!r} found in {path.name}"
    assert checked >= 1

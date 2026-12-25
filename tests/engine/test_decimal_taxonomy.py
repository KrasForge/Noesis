"""ADR-008 decimal pack taxonomy, license hygiene, and selector tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from noesis.errors import NoesisError
from noesis.packs import Packs
from noesis.packs.decimal import DecimalMeta, parse_decimal_selector

ROOT = Path(__file__).resolve().parents[2]
PACKS_DIR = ROOT / "packs"
FORBIDDEN_TERMS = ("dewey", "ddc", "webdewey")
CANONICAL_MAIN_CLASSES = [f"{n:03d}" for n in range(0, 1000, 100)]
CANONICAL_DIVISIONS = [f"{n:03d}" for n in range(0, 1000, 10)]
DENSE_SECTIONS = ("004", "005", "006", "355", "621")


def _write_pack(
    root: Path,
    area: str,
    *,
    decimal_class: str,
    decimal_division: str,
    decimal_id: str,
    decimal_sections: list[str] | None = None,
) -> None:
    directory = root / "areas" / area
    directory.mkdir(parents=True, exist_ok=True)
    sections_line = (
        f"decimal_sections = {json.dumps(decimal_sections)}\n" if decimal_sections is not None else ""
    )
    (directory / "pack.toml").write_text(
        f'pack_api = "v1"\n'
        f'area = "{area}"\n'
        f'title = "{area.title()}"\n'
        f'tier = "A"\n'
        f'status = "active"\n'
        f'decimal_class = "{decimal_class}"\n'
        f'decimal_division = "{decimal_division}"\n'
        f"{sections_line}"
        f'decimal_id = "{decimal_id}"\n\n'
        f"[[datasets]]\n"
        f'id = "{area}_main"\n'
        f'title = "{area.title()} main"\n'
        f'key = ["id"]\n',
        encoding="utf-8",
    )


def _sample_packs_root(tmp_path: Path) -> Path:
    root = tmp_path / "packs_root"
    _write_pack(
        root,
        "labour",
        decimal_class="300",
        decimal_division="330",
        decimal_sections=["330", "331"],
        decimal_id="d330_economics_markets",
    )
    _write_pack(
        root,
        "demographics",
        decimal_class="300",
        decimal_division="300",
        decimal_sections=["300"],
        decimal_id="d300_sociology_demographics",
    )
    _write_pack(
        root,
        "vulnerabilities",
        decimal_class="000",
        decimal_division="000",
        decimal_sections=["005"],
        decimal_id="d005_software_security",
    )
    _write_pack(
        root,
        "ai_models",
        decimal_class="000",
        decimal_division="000",
        decimal_sections=["006"],
        decimal_id="d006_ai_models",
    )
    _write_pack(
        root,
        "astronomy",
        decimal_class="500",
        decimal_division="520",
        decimal_sections=["520"],
        decimal_id="d520_astronomy_geodesy",
    )
    _write_pack(
        root,
        "weather",
        decimal_class="500",
        decimal_division="550",
        decimal_sections=["550"],
        decimal_id="d550_earth_sciences",
    )
    _write_pack(
        root,
        "housing",
        decimal_class="700",
        decimal_division="710",
        decimal_sections=["710"],
        decimal_id="d710_urban_spatial_planning",
    )
    return root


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
        ROOT / "PROVENANCE.tsv",
    ]
    for path in targets:
        assert path.is_file(), f"required clean-room taxonomy artifact missing: {path}"
        text = path.read_text(encoding="utf-8").lower()
        for term in FORBIDDEN_TERMS:
            assert term not in text, f"forbidden trademark term {term!r} found in {path.name}"


def test_pack_api_v1_and_v2_native_support(tmp_path: Path) -> None:
    root = tmp_path / "mixed"
    # Minimal v1 pack
    v1_dir = root / "areas" / "legacy_v1"
    v1_dir.mkdir(parents=True)
    (v1_dir / "pack.toml").write_text(
        'pack_api = "v1"\n'
        'area = "legacy_v1"\n'
        'title = "Legacy v1"\n'
        'tier = "A"\n'
        'status = "active"\n\n'
        "[[datasets]]\n"
        'id = "main"\n'
        'title = "Main"\n'
        'key = ["id"]\n',
        encoding="utf-8",
    )
    # Full v2 pack
    v2_dir = root / "areas" / "modern_v2"
    v2_dir.mkdir(parents=True)
    (v2_dir / "pack.toml").write_text(
        'pack_api = "v2"\n'
        'area = "modern_v2"\n'
        'title = "Modern v2"\n'
        'tier = "B"\n'
        'status = "active"\n'
        'decimal_class = "300"\n'
        'decimal_division = "330"\n'
        'decimal_sections = ["330", "332"]\n'
        'decimal_id = "d330_economics_markets"\n'
        'gate = "public"\n'
        'record_shapes = ["time_series", "document_corpus"]\n'
        'jurisdictions = ["EU", "DE"]\n\n'
        "[[datasets]]\n"
        'id = "series"\n'
        'title = "Series"\n'
        'key = ["id"]\n\n'
        "[crosswalks]\n"
        'wikidata_p1036 = "330"\n'
        'wikidata_qid = "Q8134"\n'
        'dcat_themes = ["ECON"]\n\n'
        "[[providers]]\n"
        'id = "ecb"\n'
        'publisher = "European Central Bank"\n'
        'origin_org = "europa.ecb"\n'
        'license = "ECB-Statistical-Reuse-Open"\n'
        'evidence_doc = "evidence/ecb.md"\n'
        "live_verified = true\n",
        encoding="utf-8",
    )
    # Invalid v2 pack (missing required providers & mismatched decimal_division)
    bad_dir = root / "areas" / "bad_v2"
    bad_dir.mkdir(parents=True)
    (bad_dir / "pack.toml").write_text(
        'pack_api = "v2"\n'
        'area = "bad_v2"\n'
        'title = "Bad v2"\n'
        'tier = "A"\n'
        'status = "active"\n'
        'decimal_class = "300"\n'
        'decimal_division = "520"\n'
        'decimal_id = "d520_astronomy_geodesy"\n'
        'gate = "public"\n'
        'record_shapes = ["time_series"]\n',
        encoding="utf-8",
    )

    loaded = Packs(root, "all", locked=False).all()
    assert loaded["legacy_v1"].status == "active"
    assert loaded["legacy_v1"].pack_api == "v1"
    assert loaded["modern_v2"].status == "active"
    assert loaded["modern_v2"].pack_api == "v2"
    assert loaded["modern_v2"].decimal_id == "d330_economics_markets"
    assert loaded["modern_v2"].gate == "public"
    assert loaded["modern_v2"].record_shapes == ("time_series", "document_corpus")
    assert loaded["modern_v2"].providers[0].origin_org == "europa.ecb"
    assert loaded["bad_v2"].status == "quarantined"


def test_repo_taxonomy_depth_provenance_and_toolsets_end_to_end() -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_taxonomy", ROOT / "scripts/check_taxonomy.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report = module.check_all(ROOT)
    assert report["ok"], f"check_taxonomy errors: {report['errors']}"
    assert report["areas"] == 59
    assert report["quarantined"] == 0
    assert report["covered"] + report["stubs"] == 100

    # Verify live repo selector resolution with pack-lock.toml enabled
    econ = {a for a, p in Packs(ROOT, "d33*").all().items() if p.status == "active"}
    assert {"labour", "market", "public_finance", "tax", "wealth"} <= econ
    sec = {a for a, p in Packs(ROOT, "d005*,d355*").all().items() if p.status == "active"}
    assert sec == {"oss_ecosystems", "sanctions", "vulnerabilities"}
    sci = {a for a, p in Packs(ROOT, "d500..599").all().items() if p.status == "active"}
    assert {"astronomy", "astronomy_registration", "environment", "hazards", "life_sciences", "materials", "mathematics", "substances", "weather"} == sci


def test_decimal_selector_parsing_and_matching() -> None:
    meta_econ = DecimalMeta("300", "330", ("330", "331"), "d330_economics_markets")
    meta_demo = DecimalMeta("300", "300", ("300",), "d300_sociology_demographics")
    meta_vuln = DecimalMeta("000", "000", ("005",), "d005_software_security")

    assert parse_decimal_selector("d33*").matches_meta(meta_econ)
    assert not parse_decimal_selector("d33*").matches_meta(meta_demo)
    assert not parse_decimal_selector("d30*").matches_meta(meta_econ)
    assert parse_decimal_selector("d300..399").matches_meta(meta_econ)
    assert parse_decimal_selector("d300..399").matches_meta(meta_demo)
    assert parse_decimal_selector("d005*").matches_meta(meta_vuln)
    assert parse_decimal_selector("d00*").matches_meta(meta_vuln)
    assert parse_decimal_selector("d330_economics_markets").matches_meta(meta_econ)
    assert not parse_decimal_selector("d330_economics_markets").matches_meta(meta_demo)


def test_packs_decimal_prefix_and_range_selection(tmp_path: Path) -> None:
    root = _sample_packs_root(tmp_path)

    def active_areas(selector: str) -> set[str]:
        packs = Packs(root, selector, locked=False).all()
        return {name for name, pack in packs.items() if pack.status == "active"}

    assert active_areas("d33*") == {"labour"}
    assert active_areas("+d33*,d005*") == {"labour", "vulnerabilities"}
    assert active_areas("+d00*") == {"vulnerabilities", "ai_models"}
    assert active_areas("d500..599") == {"astronomy", "weather"}
    assert active_areas("+d500..599") == {"astronomy", "weather"}
    assert active_areas("d300..399") == {"labour", "demographics"}
    assert active_areas("d30*") == {"demographics"}
    assert active_areas("d710_urban_spatial_planning") == {"housing"}
    assert active_areas("labour,housing") == {"labour", "housing"}
    assert active_areas("labour,d006*") == {"labour", "ai_models"}
    assert active_areas("all") == {"labour", "demographics", "vulnerabilities", "ai_models", "astronomy", "weather", "housing"}
    assert active_areas("none") == set()


@pytest.mark.parametrize(
    "bad_selector",
    [
        "d999*",
        "d007*",
        "d991..999",
        "d500..400",
        "d1000*",
        "d*",
        "d",
        "d3x*",
        "d33*extra",
        "d..599",
        "d500..",
        "foo*",
        "500..599",
        "d330_nonexistent_pack",
        "+d33*,d999*",
    ],
)
def test_packs_invalid_or_unknown_decimal_selector_fails_closed(tmp_path: Path, bad_selector: str) -> None:
    root = _sample_packs_root(tmp_path)
    with pytest.raises(NoesisError) as exc:
        Packs(root, bad_selector, locked=False)
    assert exc.value.code == "invalid_areas"


def test_src_areas_decimal_selectors_and_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from src import areas as legacy_areas

    packs_root = _sample_packs_root(tmp_path)
    area_entries = [
        {"id": "labour", "title": "Labour"},
        {"id": "demographics", "title": "Demographics"},
        {"id": "vulnerabilities", "title": "Vulnerabilities"},
        {"id": "ai-models", "title": "AI Models"},
        {"id": "astronomy", "title": "Astronomy"},
        {"id": "weather", "title": "Weather"},
        {"id": "housing", "title": "Housing"},
    ]
    (packs_root / "areas.json").write_text(
        json.dumps({"contract": legacy_areas.CONTRACT, "areas": area_entries}),
        encoding="utf-8",
    )
    monkeypatch.setenv("NOESIS_PACKS_DIR", str(packs_root))
    legacy_areas._known.cache_clear()
    try:
        monkeypatch.setenv("NOESIS_AREAS", "labour,housing")
        assert set(legacy_areas.enabled()) == {"labour", "housing"}

        monkeypatch.setenv("NOESIS_AREAS", "+d33*,d005*")
        assert set(legacy_areas.enabled()) == {"labour", "vulnerabilities"}

        monkeypatch.setenv("NOESIS_AREAS", "+d00*")
        assert set(legacy_areas.enabled()) == {"vulnerabilities", "ai-models"}

        monkeypatch.setenv("NOESIS_AREAS", "d500..599")
        assert set(legacy_areas.enabled()) == {"astronomy", "weather"}

        monkeypatch.setenv("NOESIS_AREAS", "d300..399")
        assert set(legacy_areas.enabled()) == {"labour", "demographics"}

        for bad in ("d999*", "d500..400", "dabc*", "d330_nonexistent"):
            monkeypatch.setenv("NOESIS_AREAS", bad)
            with pytest.raises(legacy_areas.AreaError):
                legacy_areas.enabled()
    finally:
        legacy_areas._known.cache_clear()

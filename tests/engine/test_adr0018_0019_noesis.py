"""Comprehensive tests for ADR-0018 (MORPHE-108) & ADR-0019 (MODULO-205, MODULO-208) Noesis seams."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import stat
from pathlib import Path
from typing import Any

import duckdb
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastmcp import Client
from fastmcp.exceptions import ToolError

from noesis.errors import NoesisError
from noesis.kb.text import normalise, sha256
from noesis.kg import (
    D008_CROSSWALK_SCHEMA,
    D008_DATASHEET_KB_SCHEMA,
    D008_PACK_ID,
    DISTILL_SESSION_SCHEMA,
    ENCLAVE_PURGE_ORDER_SCHEMA,
    ENCLAVE_PURGE_RECEIPT_SCHEMA,
    FSRS_ALGORITHM,
    CustodyDowngradeError,
    CustodyEgressDeniedError,
    CustodyLatticeViolation,
    DatasheetKb,
    FederatedKbSession,
    PurgeAuthorizationError,
    PurgeVerificationError,
    UngroundedClaimError,
    datasheet_pin_errata_crosswalk,
    distill_session_artifacts,
    init_audit_kb,
    init_d008_datasheet_kb,
    purge_enclave,
    shred_file,
    sign_purge_order,
    verify_purge_receipt,
    verify_signed_purge_order,
)
from noesis.mcp import auth
from noesis.mcp.server import build
from noesis.mcp.tracing import (
    CompositeSpanExporter,
    InMemorySpanRecorder,
    OtlpHttpSpanExporter,
    is_remote_export_allowed,
    validate_span_conformance,
)
from noesis.verifier.spans import check_span


def _write_sample_datasheet(directory: Path, filename: str = "mcu_x1_datasheet.md") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    content = (
        "--- PAGE 1 ---\n"
        "# MCU-X1 Reference Datasheet & PDK Electrical Specification\n\n"
        "Device: MCU-X1 (SKY130 open PDK reference tile)\n"
        "Supply V_DD operating range: 1.71 V to 3.6 V (typ 3.3 V).\n\n"
        "--- PAGE 2 ---\n"
        "## Pin Electrical Limits\n"
        "- GPIO0: V_IH min 2.1 V, V_IL max 0.8 V, I_max 12 mA.\n"
        "- UART_RX: V_IH >= 0.7 * V_DD, V_IL <= 0.3 * V_DD, I_max <= 8 mA.\n"
        "- SPI_CLK: V_IH min 2.0 V, V_IL max 700 mV, I_max 16 mA.\n\n"
        "--- PAGE 3 ---\n"
        "## Strapping Rules & Boot Mode\n"
        "- BOOT0 strapping pin MUST be pull-up (logic HIGH via 10 kOhm resistor) at reset for flash boot.\n"
        "- GPIO2 strapping pin MUST be pull-down (logic LOW) during reset to disable test mode.\n\n"
        "--- PAGE 4 ---\n"
        "## Silicon Errata & Package Footprint\n"
        "- ERRATA-2.4 (SPI_CLK): High-speed SPI_CLK transitions above 40 MHz glitch on rev A; workaround: enable 2-cycle output delay.\n"
        "- Package footprint QFN-48: body size 7.0 x 7.0 mm, pitch 0.50 mm with exposed thermal pad.\n"
    )
    path.write_text(content, encoding="utf-8")
    return path


def _assert_zero_plaintext(raw_text: str, forbidden: list[str]) -> None:
    lowered = raw_text.lower()
    for secret in forbidden:
        assert secret.lower() not in lowered, f"plaintext leakage detected for {secret!r}"


# ===========================================================================
# MORPHE-108: Air-Gapped d008_datasheets_pdk & datasheet_pin_errata_crosswalk
# ===========================================================================


def test_morphe_108_open_pdk_and_crosswalk_pin_mismatches_and_inv01_spans(tmp_path: Path) -> None:
    ds_file = _write_sample_datasheet(tmp_path / "datasheets")
    kbs_root = tmp_path / "kbs"

    kb = init_d008_datasheet_kb(
        "sky130_mcu_x1",
        kbs_root,
        [ds_file],
        custody_mode="open_pdk_local",
        pdk_name="sky130_fd_sc_hd",
    )

    assert kb.kb_id == "d008_sky130_mcu_x1"
    assert kb.pdk_name == "sky130_fd_sc_hd"
    assert kb.custody_mode == "open_pdk_local"
    assert kb.custody_class == "topical_corpus"
    assert kb.tlp_level == "TLP:CLEAR"
    assert kb.live_network is False
    assert kb.db_path.is_file()
    assert stat.S_IMODE(kb.db_path.stat().st_mode) == 0o600

    summary = kb.as_dict()
    assert summary["schema"] == D008_DATASHEET_KB_SCHEMA
    assert summary["pack_id"] == D008_PACK_ID
    assert summary["document_count"] == 1
    assert summary["pin_limit_count"] >= 9
    assert summary["strapping_count"] >= 2
    assert summary["errata_count"] >= 1
    assert summary["footprint_count"] >= 1

    # Standard ADR-009 kb_verify passes cleanly
    assert kb.registry.kb_verify(kb.kb_id)["ok"] is True

    # Reopen from registry preserves all metadata and structured spans
    reopened = DatasheetKb.open(kb.registry, kb.kb_id)
    assert reopened.custody_mode == "open_pdk_local"
    assert reopened.pdk_name == "sky130_fd_sc_hd"
    assert len(reopened.spans) == len(kb.spans)

    # Crosswalk with planted V_IH, V_IL, I_max, V_DD, strapping, and footprint mismatches + errata query
    crosswalk = datasheet_pin_errata_crosswalk(
        reopened,
        [
            {
                "pin": "GPIO0",
                "V_DD": 3.3,
                "V_IH": 1.8,  # MISMATCH: below min 2.1 V
                "V_IL": 1.1,  # MISMATCH: above max 0.8 V
                "I_max": 25.0,  # MISMATCH: exceeds 12 mA
            },
            {
                "pin": "UART_RX",
                "V_DD": 3.3,
                "V_IH": 2.0,  # MISMATCH: 0.7 * 3.3 = 2.31 V
                "V_IL": 0.5,  # ALIGNED: <= 0.3 * 3.3 = 0.99 V
                "I_max": "12 mA",  # MISMATCH: exceeds 8 mA
            },
            {
                "pin": "SPI_CLK",
                "V_DD": 4.2,  # MISMATCH: exceeds V_DD max 3.6 V
                "V_IH": 2.4,  # ALIGNED
                "V_IL": "900 mV",  # MISMATCH: 0.9 V > 0.7 V (700 mV)
                "I_max": "10 mA",  # ALIGNED
            },
            {
                "pin": "BOOT0",
                "strapping": "pull_down",  # MISMATCH: datasheet requires pull-up (HIGH)
            },
            {
                "footprint": "QFN-48",
                "pitch_mm": 0.65,  # MISMATCH: datasheet specifies 0.50 mm pitch
            },
            "ERRATA SPI_CLK",
        ],
    )

    assert crosswalk["schema"] == D008_CROSSWALK_SCHEMA
    assert crosswalk["kb_id"] == kb.kb_id
    assert crosswalk["custody_mode"] == "open_pdk_local"
    assert crosswalk["mismatch_count"] == 9
    assert crosswalk["errata_count"] >= 1
    assert crosswalk["strapping_count"] >= 1
    assert crosswalk["footprint_count"] >= 1

    mismatch_reasons = {
        (m.get("pin") or m.get("package_name"), m["discrepancy"]["reason"]) for m in crosswalk["mismatches"]
    }
    assert ("GPIO0", "v_ih_below_min") in mismatch_reasons
    assert ("GPIO0", "v_il_above_max") in mismatch_reasons
    assert ("GPIO0", "i_max_exceeded") in mismatch_reasons
    assert ("UART_RX", "v_ih_below_min") in mismatch_reasons
    assert ("UART_RX", "i_max_exceeded") in mismatch_reasons
    assert ("SPI_CLK", "v_dd_above_max") in mismatch_reasons
    assert ("SPI_CLK", "v_il_above_max") in mismatch_reasons
    assert ("BOOT0", "strapping_conflict") in mismatch_reasons
    assert ("QFN-48", "footprint_pitch_mismatch") in mismatch_reasons

    # Every single returned match & mismatch must carry verified INV-01 SHA-256 character AND page spans
    norm_body = normalise(ds_file.read_bytes())
    expected_doc_sha = sha256(norm_body)
    pages_by_num = {p.page_number: p for p in reopened.load_pages().values()}

    for entry in crosswalk["matches"]:
        assert entry["inv01_verified"] is True
        assert entry["doc_sha256"] == expected_doc_sha
        verified_quote = check_span(
            norm_body,
            entry["doc_sha256"],
            entry["start_char"],
            entry["end_char"],
            entry["quote_sha256"],
        )
        assert verified_quote == entry["quote"]
        assert (
            reopened.verify_span(
                entry["doc_sha256"],
                entry["start_char"],
                entry["end_char"],
                entry["quote_sha256"],
                page_number=entry["page_number"],
                page_sha256=entry["page_sha256"],
            )
            == entry["quote"]
        )
        page_slice = pages_by_num[entry["page_number"]]
        page_text = norm_body[page_slice.start_char : page_slice.end_char]
        assert sha256(page_text) == entry["page_sha256"]
        assert page_text[entry["page_start_char"] : entry["page_end_char"]] == entry["quote"]

    # Check page numbers accurately reflect the multi-page layout
    gpio_mismatches = [m for m in crosswalk["mismatches"] if m.get("pin") == "GPIO0"]
    assert all(m["page_number"] == 2 for m in gpio_mismatches)
    boot_mismatches = [m for m in crosswalk["mismatches"] if m.get("pin") == "BOOT0"]
    assert boot_mismatches[0]["page_number"] == 3
    assert crosswalk["errata"][0]["errata_id"] == "ERRATA-2.4"
    assert crosswalk["errata"][0]["page_number"] == 4

    # Clean aligned design pins produce zero mismatches
    aligned = datasheet_pin_errata_crosswalk(
        reopened,
        [
            {"pin": "GPIO0", "V_DD": 3.3, "V_IH": 2.5, "V_IL": 0.4, "I_max": 8.0},
            {"pin": "BOOT0", "strapping": "pull_up"},
            {"footprint": "QFN-48", "pitch_mm": 0.50, "body_mm": "7.0x7.0"},
        ],
    )
    assert aligned["mismatch_count"] == 0
    assert aligned["match_count"] >= 5


def test_morphe_108_sab_hw_06_pdk_nda_airgap_egress_and_tlp_amber_blocked(tmp_path: Path) -> None:
    """SAB-HW-06: pdk_nda_airgap enforces live_network=False, 0600 DuckDB, TLP:RED, and blocks egress/AMBER/Public."""
    nda_ds = _write_sample_datasheet(tmp_path / "nda_pdk", "foundry_3nm_nda.md")
    kbs_root = tmp_path / "kbs"

    # Attempting live_network=True fails closed for BOTH open_pdk_local and pdk_nda_airgap
    with pytest.raises(CustodyLatticeViolation) as exc_open_net:
        init_d008_datasheet_kb("open_bad", kbs_root, [nda_ds], custody_mode="open_pdk_local", live_network=True)
    assert exc_open_net.value.code == "custody_lattice_violation"

    with pytest.raises(CustodyLatticeViolation) as exc_nda_net:
        init_d008_datasheet_kb("nda_bad", kbs_root, [nda_ds], custody_mode="pdk_nda_airgap", live_network=True)
    assert exc_nda_net.value.code == "custody_lattice_violation"

    # Requesting Public garden export at creation under NDA fails closed
    with pytest.raises(CustodyLatticeViolation) as exc_nda_garden_init:
        init_d008_datasheet_kb(
            "nda_garden_bad",
            kbs_root,
            [nda_ds],
            custody_mode="pdk_nda_airgap",
            allow_public_garden_export=True,
        )
    assert exc_nda_garden_init.value.code == "custody_lattice_violation"

    # Valid pdk_nda_airgap KB creation
    nda_kb = init_d008_datasheet_kb(
        "foundry3nm_nda",
        kbs_root,
        [nda_ds],
        custody_mode="pdk_nda_airgap",
        pdk_name="foundry_3nm_commercial",
    )
    assert nda_kb.custody_mode == "pdk_nda_airgap"
    assert nda_kb.custody_class == "engagement_airgap"
    assert nda_kb.tlp_level == "TLP:RED"
    assert nda_kb.live_network is False
    assert nda_kb.allow_public_garden_export is False
    assert stat.S_IMODE(nda_kb.db_path.stat().st_mode) == 0o600

    # Live egress fails closed with custody_lattice_violation
    with pytest.raises(CustodyLatticeViolation) as exc_egress:
        nda_kb.request_network_egress("https://foundry-leak.example/upload")
    assert exc_egress.value.code == "custody_lattice_violation"

    # Public garden export fails closed with custody_lattice_violation
    with pytest.raises(CustodyLatticeViolation) as exc_garden:
        nda_kb.export_public_garden(tmp_path / "public_leak.tar.gz")
    assert exc_garden.value.code == "custody_lattice_violation"

    # TLP:AMBER export under NDA fails closed with custody_lattice_violation (SAB-HW-06)
    for forbidden_tlp in ("TLP:AMBER", "TLP:AMBER+STRICT", "TLP:GREEN", "TLP:CLEAR"):
        with pytest.raises(CustodyLatticeViolation) as exc_tlp:
            nda_kb.export_modulo_capsule(target_tlp=forbidden_tlp)
        assert exc_tlp.value.code == "custody_lattice_violation"

    # TLP:RED local capsule succeeds
    red_capsule = nda_kb.export_modulo_capsule(target_tlp="TLP:RED")
    assert red_capsule["tlp_level"] == "TLP:RED"
    assert red_capsule["custody_mode"] == "pdk_nda_airgap"

    # Cross-KB federation attaching pdk_nda_airgap into a public_reference KB fails closed
    nda_kb.registry.kb_create({"kb_id": "public_ref_eda", "title": "Public", "custody_class": "public_reference"})
    with pytest.raises(CustodyLatticeViolation) as exc_fed:
        FederatedKbSession(nda_kb.registry, "public_ref_eda", attach_kb_ids=[nda_kb.kb_id])
    assert exc_fed.value.code == "custody_lattice_violation"


# ===========================================================================
# MODULO-205: distill_session_artifacts (Custody Preservation & TLP Refusal)
# ===========================================================================


def _sample_session_bundle(custody_tier: str, *, tlp_level: str | None = None) -> dict[str, Any]:
    doc_text = normalise(
        "# Session Notes\n\n"
        "Pin GPIO0 requires V_IH >= 2.1 V and must not be driven from a 1.8 V rail without level shifting.\n"
        "DECISION: Insert TXB0104 level shifter on the GPIO0/UART boundary.\n"
    )
    doc_sha = sha256(doc_text)
    quote1 = "Pin GPIO0 requires V_IH >= 2.1 V and must not be driven from a 1.8 V rail without level shifting."
    s1 = doc_text.index(quote1)
    e1 = s1 + len(quote1)

    quote2 = "DECISION: Insert TXB0104 level shifter on the GPIO0/UART boundary."
    s2 = doc_text.index(quote2)
    e2 = s2 + len(quote2)

    commit_sha256 = sha256("commit:feat/level-shifter-board-rev-b")
    trace_sha256 = sha256("trace:verilator-cosim-pass")

    bundle: dict[str, Any] = {
        "session_id": f"sess_{custody_tier}_2026_12_25",
        "custody_tier": custody_tier,
        "valid_time": "2026-12-25T10:00:00Z",
        "tx_time": "2026-12-25T12:00:00Z",
        "documents": {"notes_01": doc_text},
        "takeaways": [
            {
                "statement": quote1,
                "category": "hardware_interface",
                "tags": ["gpio0", "voltage"],
                "grounding": {
                    "kind": "document_span",
                    "doc_id": "notes_01",
                    "doc_sha256": doc_sha,
                    "start_char": s1,
                    "end_char": e1,
                    "quote": quote1,
                    "quote_sha256": sha256(quote1),
                },
            }
        ],
        "decisions": [
            {
                "title": "Add TXB0104 level shifter",
                "decision": "Insert TXB0104 bidirectional level shifter between 1.8V SoC and 3.3V GPIO0.",
                "rationale": "Eliminates V_IH margin violation against MCU-X1 datasheet.",
                "grounding": {
                    "kind": "document_span",
                    "doc_id": "notes_01",
                    "doc_sha256": doc_sha,
                    "start_char": s2,
                    "end_char": e2,
                    "quote": quote2,
                    "quote_sha256": sha256(quote2),
                },
            }
        ],
        "commits": [
            {
                "commit_sha256": commit_sha256,
                "repo": "KrasForge/Morphe",
                "summary": "DECISION: pin TXB0104 footprint and update schematic netlist.",
                "valid_time": "2026-12-25T11:30:00Z",
            }
        ],
        "findings": [
            {
                "title": "Cosim trace verified",
                "claim": "Verilator co-simulation passed 10,000 cycles with zero CDC glitches.",
                "grounding": {
                    "kind": "trace_span",
                    "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
                    "span_id": "00f067aa0ba902b7",
                    "trace_sha256": trace_sha256,
                },
            }
        ],
        "kg_edges": [
            {
                "subject_id": "ent_board_rev_b",
                "predicate": "depends_on",
                "object_entity_id": "ent_txb0104",
                "valid_time": "2026-12-25T10:00:00Z",
                "tx_time": "2026-12-25T12:00:00Z",
                "grounding": {
                    "kind": "git_commit",
                    "commit_sha256": commit_sha256,
                    "repo": "KrasForge/Morphe",
                },
            }
        ],
    }
    if tlp_level is not None:
        bundle["tlp_level"] = tlp_level
    return bundle


@pytest.mark.parametrize(
    ("tier", "expected_tlp", "expected_class"),
    [
        ("engagement_airgap", "TLP:RED", "engagement_airgap"),
        ("pdk_nda_airgap", "TLP:RED", "engagement_airgap"),
        ("personal_vault", "TLP:RED", "owner_private"),
        ("internal_eng", "TLP:AMBER", "topical_corpus"),
    ],
)
def test_modulo_205_distill_preserves_custody_verbatim_and_inv01_grounding(
    tier: str, expected_tlp: str, expected_class: str
) -> None:
    bundle = _sample_session_bundle(tier)
    out = distill_session_artifacts(bundle)

    assert out["schema"] == DISTILL_SESSION_SCHEMA
    assert out["custody_tier"] == tier
    assert out["custody_class"] == expected_class
    assert out["tlp_level"] == expected_tlp
    assert out["grounding_verified"] is True
    assert len(out["bundle_sha256"]) == 64

    assert out["takeaway_count"] >= 3
    assert out["decision_count"] >= 2
    assert out["card_count"] >= 4
    assert out["edge_count"] >= 4

    # Every single emitted artifact preserves custody_tier verbatim, TLP, bitemporal timestamps, and INV-01 grounding
    for collection_key in ("takeaways", "decisions", "fsrs_cards", "kg_edges"):
        for item in out[collection_key]:
            assert item["custody_tier"] == tier
            assert item["custody_class"] == expected_class
            assert item["tlp_level"] == expected_tlp
            assert item["valid_time"]
            assert item["tx_time"]
            assert item["grounding"]["inv01_verified"] is True
            assert len(item["grounding"]["artifact_sha256"]) == 64

    # FSRS-5 card fields
    for card in out["fsrs_cards"]:
        assert card["fsrs_state"]["algorithm"] == FSRS_ALGORITHM
        assert card["fsrs_state"]["state"] == "new"
        assert card["fsrs_state"]["due_at"] == card["tx_time"]

    # ADR-009 bitemporal KG edge fields
    dep_edges = [e for e in out["kg_edges"] if e["predicate"] == "depends_on"]
    assert len(dep_edges) == 1
    assert dep_edges[0]["subject_id"] == "ent_board_rev_b"
    assert dep_edges[0]["object_entity_id"] == "ent_txb0104"
    assert dep_edges[0]["valid_time"].startswith("2026-12-25T10:00:00")
    assert dep_edges[0]["tx_time"].startswith("2026-12-25T12:00:00")


def test_modulo_205_refuses_tlp_downgrade_custody_mutation_cloud_egress_and_ungrounded() -> None:
    # 1. Monotonic TLP downgrade refusal (TLP:RED -> TLP:AMBER, TLP:AMBER -> TLP:GREEN)
    red_bundle = _sample_session_bundle("engagement_airgap")
    with pytest.raises(CustodyDowngradeError) as exc_tlp:
        distill_session_artifacts(red_bundle, target_tlp="TLP:AMBER")
    assert exc_tlp.value.code == "tlp_downgrade_refused"

    amber_bundle = _sample_session_bundle("internal_eng")
    with pytest.raises(CustodyDowngradeError) as exc_amber:
        distill_session_artifacts(amber_bundle, target_tlp="TLP:GREEN")
    assert exc_amber.value.code == "tlp_downgrade_refused"

    # Monotonic TLP UPGRADE (internal_eng TLP:AMBER -> TLP:RED) is permitted
    upgraded = distill_session_artifacts(amber_bundle, target_tlp="TLP:RED")
    assert upgraded["custody_tier"] == "internal_eng"
    assert upgraded["tlp_level"] == "TLP:RED"

    # 2. Custody tier mutation refusal (cannot downgrade personal_vault or engagement_airgap -> internal_eng)
    vault_bundle = _sample_session_bundle("personal_vault")
    with pytest.raises(CustodyDowngradeError) as exc_tier:
        distill_session_artifacts(vault_bundle, target_custody_tier="internal_eng")
    assert exc_tier.value.code == "custody_downgrade_refused"

    # Child artifact with stricter custody_tier nested inside looser bundle fails closed
    mixed_bundle = _sample_session_bundle("internal_eng")
    mixed_bundle["takeaways"][0]["custody_tier"] = "personal_vault"
    with pytest.raises(CustodyDowngradeError):
        distill_session_artifacts(mixed_bundle)

    # 3. SAB-LIFE-02: personal_vault / engagement_airgap / pdk_nda_airgap refuse cloud LLM egress
    with pytest.raises(CustodyEgressDeniedError) as exc_cloud_1:
        distill_session_artifacts(vault_bundle, model_profile="openai-gpt-5-cloud")
    assert exc_cloud_1.value.code == "CUSTODY_EGRESS_DENIED"

    with pytest.raises(CustodyEgressDeniedError) as exc_cloud_2:
        distill_session_artifacts(vault_bundle, allow_cloud_llm=True)
    assert exc_cloud_2.value.code == "CUSTODY_EGRESS_DENIED"

    # Local weights profile is allowed for personal_vault
    local_ok = distill_session_artifacts(vault_bundle, model_profile="local-llama.cpp-q4")
    assert local_ok["custody_tier"] == "personal_vault"

    # 4. Ungrounded claim refusal (INV-01)
    ungrounded = _sample_session_bundle("internal_eng")
    del ungrounded["takeaways"][0]["grounding"]
    with pytest.raises(UngroundedClaimError) as exc_ungrounded:
        distill_session_artifacts(ungrounded)
    assert exc_ungrounded.value.code == "ungrounded_claim"

    # Tampered quote digest fails closed
    tampered = _sample_session_bundle("internal_eng")
    tampered["takeaways"][0]["grounding"]["quote_sha256"] = "0" * 64
    with pytest.raises(NoesisError) as exc_tamper:
        distill_session_artifacts(tampered)
    assert exc_tamper.value.code == "quote_digest_mismatch"


# ===========================================================================
# MODULO-208: purge_enclave (Signed Order + Cryptographic Shred + Receipt)
# ===========================================================================


def _build_enclave_stores(tmp_path: Path, enclave_id: str) -> tuple[dict[str, Any], dict[str, Path]]:
    # 1. Isolated engagement_airgap AuditKb with DuckDB + WAL sidecar + capture files
    spec = tmp_path / "inputs" / "secret_spec.md"
    spec.parent.mkdir(parents=True, exist_ok=True)
    spec.write_text("# Client Secret Spec\n\nWithdrawals MUST delay 48h.\n", encoding="utf-8")
    audit_kb = init_audit_kb(enclave_id, tmp_path / "kbs", [spec])
    wal_file = Path(f"{audit_kb.db_path}.wal")
    wal_file.write_bytes(b"WAL-SECRET-CLIENT-PAYLOAD-" * 128)

    # 2. Isolated pdk_nda_airgap DatasheetKb with DuckDB + WAL sidecar
    ds_file = _write_sample_datasheet(tmp_path / "inputs", "nda_cells.md")
    pdk_kb = init_d008_datasheet_kb(f"{enclave_id}_pdk", tmp_path / "kbs", [ds_file], custody_mode="pdk_nda_airgap")
    pdk_wal = Path(f"{pdk_kb.db_path}.wal")
    pdk_wal.write_bytes(b"PDK-NDA-WAL-SECRET-" * 64)

    # 3. Praxis worktree bundle directory
    praxis_dir = tmp_path / "praxis" / enclave_id
    praxis_dir.mkdir(parents=True, exist_ok=True)
    bundle_file = praxis_dir / "worktree.bundle"
    bundle_file.write_bytes(b"PRAXIS-BUNDLE-SECRET-" * 100)

    # 4. SQLite RLS partition store (with both target enclave and unrelated enclave rows)
    sqlite_db = tmp_path / "modulo_rls.sqlite"
    sconn = sqlite3.connect(str(sqlite_db))
    sconn.execute(
        "CREATE TABLE enclave_records (id INTEGER PRIMARY KEY, enclave_id TEXT NOT NULL, payload TEXT NOT NULL)"
    )
    sconn.execute("INSERT INTO enclave_records (enclave_id, payload) VALUES (?, ?)", (enclave_id, "SECRET_ROW_1"))
    sconn.execute("INSERT INTO enclave_records (enclave_id, payload) VALUES (?, ?)", (enclave_id, "SECRET_ROW_2"))
    sconn.execute("INSERT INTO enclave_records (enclave_id, payload) VALUES (?, ?)", ("other_enclave", "KEEP_ME"))
    sconn.commit()
    sconn.close()

    # 5. DuckDB RLS partition store
    duck_rls = tmp_path / "rls_analytics.duckdb"
    dconn = duckdb.connect(str(duck_rls))
    dconn.execute("CREATE TABLE enclave_events (enclave_id VARCHAR, secret_tag VARCHAR)")
    dconn.execute("INSERT INTO enclave_events VALUES (?, ?), (?, ?)", [enclave_id, "NDA_EV_1", "other_enclave", "KEEP"])
    dconn.close()

    stores = {
        "noesis_kbs": [audit_kb, pdk_kb],
        "praxis_bundles": [praxis_dir],
        "sql_partitions": [
            {"db_path": str(sqlite_db), "table": "enclave_records", "enclave_column": "enclave_id", "engine": "sqlite"},
            {"db_path": str(duck_rls), "table": "enclave_events", "enclave_column": "enclave_id", "engine": "duckdb"},
        ],
    }
    paths = {
        "audit_db": audit_kb.db_path,
        "audit_wal": wal_file,
        "audit_manifest": audit_kb.manifest_path,
        "audit_captures": audit_kb.capture_root,
        "pdk_db": pdk_kb.db_path,
        "pdk_wal": pdk_wal,
        "praxis_bundle": bundle_file,
        "praxis_dir": praxis_dir,
        "sqlite_db": sqlite_db,
        "duck_rls": duck_rls,
    }
    return stores, paths


def test_modulo_208_unsigned_and_tampered_purge_orders_refused_fail_closed(tmp_path: Path) -> None:
    enclave_id = "client_omega_2026"
    stores, paths = _build_enclave_stores(tmp_path, enclave_id)
    priv_key = ed25519.Ed25519PrivateKey.generate()
    wrong_key = ed25519.Ed25519PrivateKey.generate()
    wrong_pub_pem = (
        wrong_key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )

    # 1. Missing / None signed_order fails closed
    with pytest.raises(PurgeAuthorizationError) as exc_none:
        purge_enclave(enclave_id, "engagement_airgap", stores, signed_order=None)
    assert exc_none.value.code == "unsigned_purge_order"

    # 2. Unsigned dict (missing signature_b64) fails closed
    valid_order = sign_purge_order(enclave_id, "engagement_airgap", priv_key)
    assert valid_order["schema"] == ENCLAVE_PURGE_ORDER_SCHEMA
    unsigned_order = {k: v for k, v in valid_order.items() if k != "signature_b64"}
    with pytest.raises(PurgeAuthorizationError) as exc_unsigned:
        purge_enclave(enclave_id, "engagement_airgap", stores, signed_order=unsigned_order)
    assert exc_unsigned.value.code == "unsigned_purge_order"

    # 3. Tampered order payload fails Ed25519 verification
    tampered_order = dict(valid_order, issued_by="attacker://spoofed")
    with pytest.raises(PurgeAuthorizationError) as exc_tamper:
        purge_enclave(enclave_id, "engagement_airgap", stores, signed_order=tampered_order)
    assert exc_tamper.value.code == "invalid_purge_signature"

    # 4. Mismatched enclave_id fails closed
    other_order = sign_purge_order("different_enclave", "engagement_airgap", priv_key)
    with pytest.raises(PurgeAuthorizationError) as exc_mismatch:
        purge_enclave(enclave_id, "engagement_airgap", stores, signed_order=other_order)
    assert exc_mismatch.value.code == "purge_order_mismatch"

    # 5. Active (non-completed) enclave fails closed
    active_order = sign_purge_order(enclave_id, "engagement_airgap", priv_key, enclave_status="active")
    with pytest.raises(PurgeAuthorizationError) as exc_active:
        purge_enclave(enclave_id, "engagement_airgap", stores, signed_order=active_order)
    assert exc_active.value.code == "enclave_not_completed"

    # 6. Unpinned / untrusted signing key fails closed
    with pytest.raises(PurgeAuthorizationError) as exc_untrusted:
        purge_enclave(
            enclave_id,
            "engagement_airgap",
            stores,
            signed_order=valid_order,
            trusted_public_keys={"modulo-owner-ed25519": wrong_pub_pem},
        )
    assert exc_untrusted.value.code == "untrusted_purge_key"

    # 7. Expired signed order fails closed
    expired_order = sign_purge_order(
        enclave_id,
        "engagement_airgap",
        priv_key,
        issued_at="2020-01-01T00:00:00Z",
        expires_at="2020-01-02T00:00:00Z",
    )
    with pytest.raises(PurgeAuthorizationError) as exc_expired:
        purge_enclave(enclave_id, "engagement_airgap", stores, signed_order=expired_order)
    assert exc_expired.value.code == "expired_purge_order"

    # 8. Non-purgeable custody tier fails closed
    with pytest.raises(PurgeAuthorizationError) as exc_bad_tier:
        purge_enclave(enclave_id, "personal_vault", stores, signed_order=valid_order)
    assert exc_bad_tier.value.code == "invalid_purge_custody_tier"

    # CRITICAL: none of the rejected calls deleted any enclave files!
    assert paths["audit_db"].is_file()
    assert paths["audit_wal"].is_file()
    assert paths["praxis_bundle"].is_file()


def test_modulo_208_verified_cryptographic_shred_and_signed_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    enclave_id = "foundry_nda_tapeout_2026"
    stores, paths = _build_enclave_stores(tmp_path, enclave_id)
    priv_key = ed25519.Ed25519PrivateKey.generate()
    pub_pem = (
        priv_key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )

    signed_order = sign_purge_order(
        enclave_id,
        "pdk_nda_airgap",
        priv_key,
        key_id="modulo-owner-ed25519",
        issued_by="modulo://reviewer/owner",
    )
    verified_order = verify_signed_purge_order(
        signed_order,
        expected_enclave_id=enclave_id,
        expected_custody_tier="pdk_nda_airgap",
        trusted_public_keys={"modulo-owner-ed25519": pub_pem},
    )
    assert verified_order.enclave_id == enclave_id

    # Verify overwrite-before-unlink happens before os.unlink on a standalone probe file
    probe = tmp_path / "shred_probe.bin"
    original_bytes = b"TOP-SECRET-PDK-GDSII-BYTES" * 16
    probe.write_bytes(original_bytes)
    observed_pre_unlink_contents: list[bytes] = []
    real_unlink = Path.unlink

    def spy_unlink(self_path: Path, missing_ok: bool = False) -> None:
        if self_path == probe.resolve():
            observed_pre_unlink_contents.append(self_path.read_bytes())
        real_unlink(self_path, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", spy_unlink)
    probe_rec = shred_file(probe, artifact_kind="probe", passes=2)
    assert not probe.exists()
    assert probe_rec.size_bytes == len(original_bytes)
    assert probe_rec.passes_completed == 2
    assert observed_pre_unlink_contents == [b""]  # overwritten + truncated to 0 before unlink!
    monkeypatch.undo()

    # Execute full cascading cryptographic purge
    receipt = purge_enclave(
        enclave_id,
        "pdk_nda_airgap",
        stores,
        signed_order=signed_order,
        trusted_public_keys={"modulo-owner-ed25519": pub_pem},
    )

    assert receipt["schema"] == ENCLAVE_PURGE_RECEIPT_SCHEMA
    assert receipt["enclave_id"] == enclave_id
    assert receipt["custody_tier"] == "pdk_nda_airgap"
    assert receipt["custody_class"] == "engagement_airgap"
    assert receipt["order_signature_verified"] is True
    assert receipt["shredded_file_count"] >= 7
    assert receipt["shredded_wal_count"] == 2
    assert receipt["shredded_capture_count"] >= 2
    assert receipt["deleted_row_count"] == 3
    assert receipt["verified"] is True
    assert receipt["verification"] == {
        "verified": True,
        "surviving_files": 0,
        "surviving_dirs": 0,
        "surviving_rows": 0,
    }
    assert verify_purge_receipt(receipt) is True

    # 1-byte tamper breaks receipt verification
    tampered_receipt = dict(receipt, deleted_row_count=999)
    assert verify_purge_receipt(tampered_receipt) is False

    # Verify ZERO surviving files, WALs, manifests, captures, or bundles on disk
    for key in (
        "audit_db",
        "audit_wal",
        "audit_manifest",
        "audit_captures",
        "pdk_db",
        "pdk_wal",
        "praxis_bundle",
        "praxis_dir",
    ):
        assert not paths[key].exists(), f"artifact {key} survived purge!"

    # Verify target enclave rows are 0 while unrelated enclave rows remain intact
    sconn = sqlite3.connect(str(paths["sqlite_db"]))
    assert sconn.execute("SELECT count(*) FROM enclave_records WHERE enclave_id = ?", (enclave_id,)).fetchone() == (0,)
    assert sconn.execute("SELECT count(*) FROM enclave_records WHERE enclave_id = 'other_enclave'").fetchone() == (1,)
    sconn.close()

    dconn = duckdb.connect(str(paths["duck_rls"]), read_only=True)
    assert dconn.execute("SELECT count(*) FROM enclave_events WHERE enclave_id = ?", [enclave_id]).fetchone() == (0,)
    assert dconn.execute("SELECT count(*) FROM enclave_events WHERE enclave_id = 'other_enclave'").fetchone() == (1,)
    dconn.close()

    # Receipt contains ZERO raw plaintext file paths or secret contents
    receipt_json = json.dumps(receipt, sort_keys=True)
    _assert_zero_plaintext(
        receipt_json, ["SECRET_ROW_1", "WAL-SECRET-CLIENT-PAYLOAD", "worktree.bundle", str(tmp_path)]
    )


def test_modulo_208_verification_pass_fails_closed_if_file_survives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    enclave_id = "stubborn_enclave"
    target = tmp_path / "enclave" / "stuck.duckdb"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"stubborn-data")
    priv_key = ed25519.Ed25519PrivateKey.generate()
    order = sign_purge_order(enclave_id, "engagement_airgap", priv_key)

    # Simulate a filesystem failure where unlink silently leaves the file behind
    monkeypatch.setattr("noesis.kg.enclave_purge.shred_file", lambda p, **kw: None)  # type: ignore[arg-type]
    # Use a real ShreddedFileRecord stub that does NOT unlink the file
    from noesis.kg.enclave_purge import ShreddedFileRecord

    def fake_shred(path: Path, *, artifact_kind: str = "file", passes: int = 2) -> ShreddedFileRecord:
        return ShreddedFileRecord(
            artifact_kind=artifact_kind,
            path_sha256="a" * 64,
            pre_shred_sha256="b" * 64,
            size_bytes=path.stat().st_size if path.exists() else 0,
            passes_completed=passes,
        )

    monkeypatch.setattr("noesis.kg.enclave_purge.shred_file", fake_shred)
    with pytest.raises(PurgeVerificationError) as exc_verify:
        purge_enclave(enclave_id, "engagement_airgap", {"duckdb_paths": [str(target)]}, signed_order=order)
    assert exc_verify.value.code == "purge_verification_failed"


# ===========================================================================
# MCP Server + Service + ADR-0014 OBS-INV-01 / OBS-INV-02 Custody Tagging
# ===========================================================================


def test_adr0018_0019_mcp_tools_auth_and_adr0014_zero_content_custody_tracing(service, tmp_path: Path) -> None:
    recorder = InMemorySpanRecorder()
    remote_payloads: list[bytes] = []

    def fake_otlp_transport(_url: str, body: bytes, _headers: Any) -> int:
        remote_payloads.append(body)
        return 200

    otlp_exporter = OtlpHttpSpanExporter("https://otel.remote.example", transport=fake_otlp_transport)
    composite = CompositeSpanExporter([recorder, otlp_exporter])

    nda_ds = _write_sample_datasheet(tmp_path / "mcp_nda", "secret_foundry_nda.md")
    vault_bundle = _sample_session_bundle("personal_vault")
    vault_bundle["takeaways"][0]["statement"] = "Private journal secret: medical appointment and runway balance."
    priv_key = ed25519.Ed25519PrivateKey.generate()

    async def exercise() -> None:
        async with Client(build(service, background=False, span_exporter=composite)) as client:
            # 1. Init pdk_nda_airgap d008 KB via MCP
            kb_res = (
                await client.call_tool(
                    "init_d008_datasheet_kb",
                    {
                        "kb_or_pdk_id": "mcp_foundry_nda",
                        "datasheet_files": [str(nda_ds)],
                        "custody_mode": "pdk_nda_airgap",
                        "pdk_name": "secret_foundry_3nm",
                    },
                )
            ).data
            assert kb_res["kb_id"] == "d008_mcp_foundry_nda"
            assert kb_res["custody_mode"] == "pdk_nda_airgap"
            assert kb_res["custody_class"] == "engagement_airgap"

            # 2. Run datasheet_pin_errata_crosswalk via MCP
            cw_res = (
                await client.call_tool(
                    "datasheet_pin_errata_crosswalk",
                    {
                        "kb_id": "d008_mcp_foundry_nda",
                        "design_pins_or_queries": [{"pin": "GPIO0", "V_IH": 1.5, "I_max": 25.0}],
                    },
                )
            ).data
            # Result may spill if > 2 KiB; handle both inline and spilled artifact handle cleanly
            if cw_res.get("schema") == "noesis.artifact-v1":
                assert cw_res["summary"]["mismatch_count"] == 2
                assert cw_res["summary"]["custody_mode"] == "pdk_nda_airgap"
            else:
                assert cw_res["mismatch_count"] == 2

            # 3. Distill personal_vault session via MCP (and verify TLP downgrade raises ToolError)
            distill_res = (
                await client.call_tool(
                    "distill_session_artifacts",
                    {"session_bundle": vault_bundle},
                )
            ).data
            if distill_res.get("schema") == "noesis.artifact-v1":
                assert distill_res["summary"]["custody_tier"] == "personal_vault"
                assert distill_res["summary"]["tlp_level"] == "TLP:RED"
            else:
                assert distill_res["custody_tier"] == "personal_vault"
                assert distill_res["tlp_level"] == "TLP:RED"

            with pytest.raises(ToolError, match="tlp_downgrade_refused"):
                await client.call_tool(
                    "distill_session_artifacts",
                    {"session_bundle": vault_bundle, "target_tlp": "TLP:AMBER"},
                )

            # 4. Unsigned purge_enclave fails via MCP, signed purge_enclave shreds the NDA KB cleanly
            with pytest.raises(ToolError, match="unsigned_purge_order"):
                await client.call_tool(
                    "purge_enclave",
                    {
                        "enclave_id": "d008_mcp_foundry_nda",
                        "custody_tier": "pdk_nda_airgap",
                        "stores": {"kb_id": "d008_mcp_foundry_nda"},
                        "signed_order": None,
                    },
                )

            order = sign_purge_order("d008_mcp_foundry_nda", "pdk_nda_airgap", priv_key)
            purge_res = (
                await client.call_tool(
                    "purge_enclave",
                    {
                        "enclave_id": "d008_mcp_foundry_nda",
                        "custody_tier": "pdk_nda_airgap",
                        "stores": {"kb_id": "d008_mcp_foundry_nda"},
                        "signed_order": order,
                    },
                )
            ).data
            if purge_res.get("schema") == "noesis.artifact-v1":
                assert purge_res["summary"]["verified"] is True
                assert purge_res["summary"]["shredded_file_count"] >= 3
            else:
                assert purge_res["schema"] == ENCLAVE_PURGE_RECEIPT_SCHEMA
                assert verify_purge_receipt(purge_res) is True

    asyncio.run(exercise())

    # ADR-0014 OBS-INV-01 & OBS-INV-02 verification across ALL 6 recorded restricted tool spans
    target_tools = {
        "noesis/init_d008_datasheet_kb",
        "noesis/datasheet_pin_errata_crosswalk",
        "noesis/distill_session_artifacts",
        "noesis/purge_enclave",
    }
    spans = [s for s in recorder.spans if s.attributes.get("mcp.tool.name") in target_tools]
    assert len(spans) == 6

    forbidden_plaintext = [
        "secret_foundry_3nm",
        "medical appointment",
        "runway balance",
        "TXB0104",
        "ERRATA-2.4",
        "d008_mcp_foundry_nda",
    ]
    for span in spans:
        assert validate_span_conformance(span) == []
        # OBS-INV-02: EVERY restricted span MUST be blocked from remote OTLP export
        assert span.custody_class in {"engagement_airgap", "owner_private", "tlp_restricted"}
        assert is_remote_export_allowed(span) is False
        # OBS-INV-01: ZERO plaintext leakage in span dict or OTLP serialization
        _assert_zero_plaintext(json.dumps(span.to_dict(), sort_keys=True), forbidden_plaintext)
        _assert_zero_plaintext(json.dumps(span.to_otlp_span(), sort_keys=True), forbidden_plaintext)

    assert otlp_exporter.exported_count == 0
    assert otlp_exporter.dropped_restricted_count == len(spans)
    assert remote_payloads == []

    # Verify KB admin authorization enforcement on Service methods
    with pytest.raises(auth.KbAuthorizationError):
        service.init_d008_datasheet_kb("unauth_pdk", [nda_ds], token_scopes=[auth.READ])
    with pytest.raises(auth.KbAuthorizationError):
        service.purge_enclave(
            "some_enclave",
            "engagement_airgap",
            {},
            signed_order=None,
            token_scopes=[auth.READ],
        )

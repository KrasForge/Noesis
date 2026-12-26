"""Tests & Sabotage Gates for ADR-0022 §4 #6 Verified .laplace Postmortem & Crash Signature Store (#3041)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

import duckdb
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from support import world

from noesis.errors import NoesisError
from noesis.kg import (
    LAPLACE_CORRELATION_SCHEMA,
    LAPLACE_POSTMORTEM_SCHEMA,
    LAPLACE_RECEIPT_SCHEMA,
    LAPLACE_SLICE_SCHEMA,
    CustodyLatticeViolation,
    UnverifiedReplayError,
    compute_crash_signature,
    correlate_laplace_crash_signatures,
    ingest_laplace_postmortem,
    sanitize_ansi_text,
)
from noesis.mcp.server import build
from noesis.mcp.spill import LIMIT
from noesis.mcp.tracing import (
    InMemorySpanRecorder,
    is_remote_export_allowed,
    validate_span_conformance,
)


def _sha256(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _make_verified_receipt(
    seed: str = "superblock-01",
    *,
    outcome: str = "REPRODUCED",
    epochs_diverged: int = 0,
    mismatch_post_state: bool = False,
    mismatch_branches: bool = False,
    retired_branches: int = 4_829_104,
    transcript_sha256: str | None = None,
) -> dict[str, Any]:
    post_a = _sha256(f"{seed}:post-state-a")
    post_b = _sha256(f"{seed}:post-state-b-diverged") if mismatch_post_state else post_a
    receipt: dict[str, Any] = {
        "schema": LAPLACE_RECEIPT_SCHEMA,
        "laplace_binary_sha256": f"sha256:{_sha256('laplace-kernel-v1.0')}",
        "target_sha256": f"sha256:{_sha256(f'{seed}:target')}",
        "schedule_sha256": f"sha256:{_sha256(f'{seed}:schedule')}",
        "canary_double_run": {
            "run_a_retired_branches": retired_branches,
            "run_b_retired_branches": retired_branches + 17 if mismatch_branches else retired_branches,
            "run_a_post_state_sha256": f"sha256:{post_a}",
            "run_b_post_state_sha256": f"sha256:{post_b}",
            "epochs_diverged": epochs_diverged,
        },
        "outcome": outcome,
        "minimized_events_count": 3,
        "heavy_flock_wait_ms": 0,
    }
    if transcript_sha256 is not None:
        receipt["transcript_sha256"] = f"sha256:{transcript_sha256}"
    return receipt


def _make_superblock_slice(
    *,
    symbol: str = "kernel::snapshot_store::snapshot_write_header+0x1c",
    file_line: str = "kernel/snapshot_store.c:412",
    transcript_sha256: str | None = None,
) -> dict[str, Any]:
    transcript_hex = transcript_sha256 or _sha256(f"transcript:{symbol}:{file_line}")
    return {
        "schema": LAPLACE_SLICE_SCHEMA,
        "trap_site": {
            "epoch": 20,
            "pc": "0x55a8f10421c0",
            "symbol": symbol,
            "file:line": file_line,
            "signal_or_assertion": "superblock_generation_monotonic",
        },
        "causal_chain": [
            {
                "epoch": 20,
                "kind": "power_cut_drop_unflushed",
                "detail": "dropped dirty superblock page prior to fsync barrier",
            },
            {
                "epoch": 19,
                "kind": "missed_barrier",
                "syscall": "pwrite64",
                "action": "partial_bytes",
                "symbol": "snapshot_flush_meta+0x08",
            },
            {
                "epoch": 14,
                "kind": "last_memory_write",
                "symbol": "snapshot_write_header+0x14",
            },
        ],
        "spill_transcript_uri": f"artifact://sha256:{transcript_hex}",
    }


def _make_dma_xleak_slice(seed: str = "dma-01") -> dict[str, Any]:
    return {
        "schema": LAPLACE_SLICE_SCHEMA,
        "trap_site": {
            "epoch": 1024,
            "pc": "0x800012a4",
            "symbol": "rtl_cosim::dma_ring_submit_v1+0x34",
            "file:line": "fw/dma_ctrl.c:188",
            "signal_or_assertion": "UNINITIALIZED_HW_STATE_LEAK",
        },
        "causal_chain": [
            {"epoch": 1024, "kind": "x_scramble_divergence", "detail": "seed vs ~seed diverged at MMIO read"},
            {"epoch": 1020, "kind": "mmio_uninitialized_read", "symbol": "dma_sram_ctrl_read"},
            {"epoch": 1012, "kind": "dma_descriptor_fetch", "symbol": "dma_ring_submit_v1"},
        ],
        "spill_transcript_uri": f"artifact://sha256:{_sha256(f'transcript:{seed}')}",
    }


def _make_eintr_convoy_slice(seed: str = "eintr-01") -> dict[str, Any]:
    return {
        "schema": LAPLACE_SLICE_SCHEMA,
        "trap_site": {
            "epoch": 540,
            "pc": "0x7f1100224010",
            "symbol": "sync::mutex_acquire_slow+0x28",
            "file:line": "src/sync/mutex.rs:219",
            "signal_or_assertion": "EINTR_LOCK_CONVOY_DEADLOCK",
        },
        "causal_chain": [
            {"epoch": 540, "kind": "eintr_retry_starvation", "errno": "EINTR"},
            {"epoch": 532, "kind": "lock_contention_yield", "symbol": "mutex_acquire_slow"},
            {"epoch": 520, "kind": "syscall_fault", "syscall": "futex", "action": "EINTR"},
        ],
        "spill_transcript_uri": f"artifact://sha256:{_sha256(f'transcript:{seed}')}",
    }


# 1. LAPLACE-INV-02 Canary Double-Run Admission Gate (SAB-LAPLACE-01)


def test_canary_double_run_admission_gate_fail_closed():
    conn = duckdb.connect(":memory:")
    try:
        slice_v1 = _make_superblock_slice()

        # 1a. NONDETERMINISM_LEAK_FAULT outcome rejected before any table mutation
        leak_receipt = _make_verified_receipt("leak-outcome", outcome="NONDETERMINISM_LEAK_FAULT", epochs_diverged=1)
        with pytest.raises(UnverifiedReplayError, match="NONDETERMINISM_LEAK_FAULT"):
            ingest_laplace_postmortem(conn, receipt=leak_receipt, slice_v1=slice_v1)

        # 1b. epochs_diverged > 0 rejected even if outcome claims REPRODUCED
        div_receipt = _make_verified_receipt("div-epochs", outcome="REPRODUCED", epochs_diverged=3)
        with pytest.raises(UnverifiedReplayError, match="epochs_diverged=3"):
            ingest_laplace_postmortem(conn, receipt=div_receipt, slice_v1=slice_v1)

        # 1c. run_a_post_state_sha256 != run_b_post_state_sha256 rejected
        state_mismatch = _make_verified_receipt("state-mismatch", mismatch_post_state=True)
        with pytest.raises(UnverifiedReplayError, match="post-state SHA-256 mismatch"):
            ingest_laplace_postmortem(conn, receipt=state_mismatch, slice_v1=slice_v1)

        # 1d. run_a_retired_branches != run_b_retired_branches rejected
        branch_mismatch = _make_verified_receipt("branch-mismatch", mismatch_branches=True)
        with pytest.raises(UnverifiedReplayError, match="retired branch divergence"):
            ingest_laplace_postmortem(conn, receipt=branch_mismatch, slice_v1=slice_v1)

        # 1e. Missing canary_double_run block rejected
        no_canary = _make_verified_receipt("no-canary")
        del no_canary["canary_double_run"]
        with pytest.raises(UnverifiedReplayError, match="canary_double_run"):
            ingest_laplace_postmortem(conn, receipt=no_canary, slice_v1=slice_v1)

        # 1f. Non-REPRODUCED outcome rejected
        not_repro = _make_verified_receipt("not-repro", outcome="UNREPRODUCED")
        with pytest.raises(UnverifiedReplayError, match="REPRODUCED"):
            ingest_laplace_postmortem(conn, receipt=not_repro, slice_v1=slice_v1)

        # Zero tables or rows created by rejected admissions
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema='main'"
            ).fetchall()
        }
        assert "laplace_postmortems" not in tables

        # 1g. Valid LAPLACE-INV-02 receipt succeeds and persists bitemporal KG assertions + INV-01 spans
        transcript_hex = _sha256("verified-superblock-transcript")
        ok_slice = _make_superblock_slice(transcript_sha256=transcript_hex)
        ok_receipt = _make_verified_receipt("ok-superblock")
        res = ingest_laplace_postmortem(
            conn,
            receipt=ok_receipt,
            slice_v1=ok_slice,
            custody_tier="d005_software_security",
            transcript_sha256=transcript_hex,
            audit_id="audit-2026-001",
            target_name="snapshot_store",
            valid_from="2026-12-20T00:00:00Z",
            recorded_at="2026-12-26T00:00:00Z",
        )
        assert res["schema"] == LAPLACE_POSTMORTEM_SCHEMA
        assert res["verified"] is True
        assert res["already_ingested"] is False
        assert res["custody_tier"] == "d005_software_security"
        assert res["custody_class"] == "topical_corpus"
        assert res["canary_double_run"]["epochs_diverged"] == 0
        assert res["transcript_sha256"] == transcript_hex
        assert res["target_sha256"] == _sha256("ok-superblock:target")
        assert res["schedule_sha256"] == _sha256("ok-superblock:schedule")
        assert res["laplace_binary_sha256"] == _sha256("laplace-kernel-v1.0")
        assert res["assertion_count"] == 3
        assert len(res["assertion_ids"]) == 3

        # Verify bitemporal KG assertions and INV-01 spans actually exist in DuckDB
        asrt_count = conn.execute("SELECT count(*) FROM kg_assertions").fetchone()[0]
        span_count = conn.execute("SELECT count(*) FROM kg_evidence_spans").fetchone()[0]
        assert asrt_count == 3
        assert span_count == 6  # 2 INV-01 spans (transcript + receipt) per assertion

        # Idempotent re-ingest returns already_ingested=True with identical IDs
        dup = ingest_laplace_postmortem(
            conn,
            receipt=ok_receipt,
            slice_v1=ok_slice,
            custody_tier="d005_software_security",
            transcript_sha256=transcript_hex,
            audit_id="audit-2026-001",
            target_name="snapshot_store",
            valid_from="2026-12-20T00:00:00Z",
            recorded_at="2026-12-26T00:00:00Z",
        )
        assert dup["already_ingested"] is True
        assert dup["postmortem_id"] == res["postmortem_id"]
        assert dup["assertion_ids"] == res["assertion_ids"]

        # Provenance conflict between explicit transcript_sha256 and slice spill_transcript_uri fails closed
        with pytest.raises(NoesisError, match="provenance_mismatch"):
            ingest_laplace_postmortem(
                conn,
                receipt=ok_receipt,
                slice_v1=ok_slice,
                transcript_sha256=_sha256("different-transcript"),
            )
    finally:
        conn.close()


# 2. ANSI / Terminal-Escape Sanitization (SAB-LAPLACE-04)


def test_ansi_terminal_escape_sanitization_and_provenance():
    raw_payload = "\x1b[31mERROR\x1b[0m \x1b]52;c;cHduZWQ=\x07 \x1bPignored_dcs\x1b\\ \x9b2Jclean\x00\x07"
    cleaned, stripped_bytes = sanitize_ansi_text(raw_payload)
    assert "\x1b" not in cleaned
    assert "\x9b" not in cleaned
    assert "\x07" not in cleaned
    assert "\x00" not in cleaned
    assert "ERROR" in cleaned and "clean" in cleaned
    assert stripped_bytes > 0

    conn = duckdb.connect(":memory:")
    try:
        transcript_hex = _sha256("ansi-hostile-hook-transcript")
        hostile_slice = {
            "schema": LAPLACE_SLICE_SCHEMA,
            "trap_site": {
                "epoch": 77,
                "pc": "0x401234",
                "symbol": "\x1b[1;31mbuild_rs_postinstall+0x10\x1b[0m",
                "file:line": "\x1b]0;pwned_title\x07build.rs:42",
                "signal_or_assertion": "\x1b[31mHOSTILE_EGRESS_BLOCKED\x1b[0m",
            },
            "causal_chain": [
                {
                    "epoch": 77,
                    "kind": "\x1b[33msyscall_fault\x1b[0m",
                    "syscall": "connect",
                    "detail": "\x1b]52;c;ZXhmaWw=\x07ENETUNREACH on raw socket\x9b31m\x00",
                }
            ],
            "frames": [
                {"fn": "\x1b[35mtrojan_hook\x1b[0m", "msg": "\x1b[2J\x1b[Hfake prompt injection"},
            ],
            "spill_transcript_uri": f"artifact://sha256:{transcript_hex}",
        }
        receipt = _make_verified_receipt("ansi-hook")
        res = ingest_laplace_postmortem(
            conn,
            receipt=receipt,
            slice_v1=hostile_slice,
            custody_tier="d005_software_security",
            target_name="\x1b[31mevil-crate\x1b[0m",
        )
        assert res["ansi_bytes_stripped"] > 0
        serialized = json.dumps(res, ensure_ascii=False)
        for bad in ("\x1b", "\x9b", "\x9d", "\x07", "\x00"):
            assert bad not in serialized
        assert res["trap_signal"] == "hostile_egress_blocked"
        assert res["symbol_family"] == "build_rs_postinstall"
        assert res["target_name"] == "evil-crate"
        assert res["transcript_sha256"] == transcript_hex
        assert res["target_sha256"] == _sha256("ansi-hook:target")
        assert res["schedule_sha256"] == _sha256("ansi-hook:schedule")
        assert res["laplace_binary_sha256"] == _sha256("laplace-kernel-v1.0")

        # Confirm persisted DuckDB rows contain zero escape bytes
        stored_rows = conn.execute(
            "SELECT crash_signature, sanitized_slice_json, target_name FROM laplace_postmortems"
        ).fetchall()
        assert len(stored_rows) == 1
        for col in stored_rows[0]:
            assert "\x1b" not in str(col)
            assert "\x9b" not in str(col)
            assert "\x07" not in str(col)

        kg_rows = conn.execute("SELECT canonical_name, wiki_slug FROM kg_entities").fetchall()
        for name, slug in kg_rows:
            assert "\x1b" not in str(name) and "\x1b" not in str(slug)
    finally:
        conn.close()


# 3. Custody Isolation: d005_software_security vs engagement_airgap (Zero Cross-Tier Leak)


def test_custody_tier_isolation_row_level_and_kb_level(tmp_path):
    # 3a. Row-level isolation on a single connection
    conn = duckdb.connect(":memory:")
    try:
        sb_slice = _make_superblock_slice()
        d005_res = ingest_laplace_postmortem(
            conn,
            receipt=_make_verified_receipt("public-d005-audit"),
            slice_v1=sb_slice,
            custody_tier="d005_software_security",
            audit_id="audit_d005_open",
            target_name="open-storage-engine",
        )
        airgap_alpha_res = ingest_laplace_postmortem(
            conn,
            receipt=_make_verified_receipt("airgap-client-alpha"),
            slice_v1=sb_slice,
            custody_tier="engagement_airgap",
            audit_id="audit_client_alpha",
            engagement_id="eng_alpha",
            target_name="client-alpha-secret-vault",
        )
        airgap_beta_res = ingest_laplace_postmortem(
            conn,
            receipt=_make_verified_receipt("airgap-client-beta"),
            slice_v1=sb_slice,
            custody_tier="engagement_airgap",
            audit_id="audit_client_beta",
            engagement_id="eng_beta",
            target_name="client-beta-secret-ledger",
        )

        # Querying d005_software_security MUST NEVER return engagement_airgap records
        d005_corr = correlate_laplace_crash_signatures(
            conn,
            slice_v1_or_signature=sb_slice,
            custody_tier="d005_software_security",
        )
        assert d005_corr["schema"] == LAPLACE_CORRELATION_SCHEMA
        assert d005_corr["match_count"] == 1
        assert d005_corr["matches"][0]["postmortem_id"] == d005_res["postmortem_id"]
        assert d005_corr["matches"][0]["custody_tier"] == "d005_software_security"
        d005_blob = json.dumps(d005_corr)
        assert "client-alpha-secret-vault" not in d005_blob
        assert "client-beta-secret-ledger" not in d005_blob
        assert airgap_alpha_res["receipt_sha256"] not in d005_blob
        assert airgap_beta_res["receipt_sha256"] not in d005_blob

        # Querying engagement_airgap scoped to eng_alpha MUST NOT leak d005 or eng_beta
        alpha_corr = correlate_laplace_crash_signatures(
            conn,
            slice_v1_or_signature=sb_slice,
            custody_tier="engagement_airgap",
            engagement_id="eng_alpha",
        )
        assert alpha_corr["match_count"] == 1
        assert alpha_corr["matches"][0]["postmortem_id"] == airgap_alpha_res["postmortem_id"]
        assert alpha_corr["matches"][0]["custody_tier"] == "engagement_airgap"
        assert "client-beta-secret-ledger" not in json.dumps(alpha_corr)
        assert "open-storage-engine" not in json.dumps(alpha_corr)
    finally:
        conn.close()

    # 3b. KB-level custody boundaries & public export guard via Service/KbRegistry
    svc = world(tmp_path)
    try:
        svc.kb_registry.kb_create(
            {
                "kb_id": "kb_airgap_laplace",
                "title": "Airgap Laplace Audit KB",
                "custody_class": "engagement_airgap",
            }
        )
        svc.kb_registry.kb_create(
            {
                "kb_id": "kb_public_ref",
                "title": "Public Reference KB",
                "custody_class": "public_reference",
            }
        )
        svc.kb_registry.kb_create(
            {
                "kb_id": "kb_d005_sec",
                "title": "d005 Software Security KB",
                "custody_class": "topical_corpus",
            }
        )

        # Cannot ingest engagement_airgap into public_reference or public-exportable topical_corpus KB
        with pytest.raises(NoesisError, match="custody_isolation_violation"):
            svc.ingest_laplace_postmortem(
                "kb_public_ref",
                receipt=_make_verified_receipt("airgap-to-public"),
                slice_v1=_make_superblock_slice(),
                custody_tier="engagement_airgap",
            )
        with pytest.raises(NoesisError, match="custody_isolation_violation"):
            svc.ingest_laplace_postmortem(
                "kb_d005_sec",
                receipt=_make_verified_receipt("airgap-to-exportable-d005"),
                slice_v1=_make_superblock_slice(),
                custody_tier="engagement_airgap",
            )

        # Cannot downgrade an engagement_airgap KB to d005_software_security on ingest or correlate
        with pytest.raises(NoesisError, match="custody_isolation_violation"):
            svc.ingest_laplace_postmortem(
                "kb_airgap_laplace",
                receipt=_make_verified_receipt("d005-into-airgap"),
                slice_v1=_make_superblock_slice(),
                custody_tier="d005_software_security",
            )

        ingested_airgap = svc.ingest_laplace_postmortem(
            "kb_airgap_laplace",
            receipt=_make_verified_receipt("airgap-valid"),
            slice_v1=_make_superblock_slice(),
            custody_tier="engagement_airgap",
            engagement_id="eng_secret_99",
        )
        assert ingested_airgap["allow_public_garden_export"] is False

        with pytest.raises(NoesisError, match="custody_isolation_violation"):
            svc.correlate_laplace_crash_signatures(
                "kb_airgap_laplace",
                slice_v1_or_signature=_make_superblock_slice(),
                custody_tier="d005_software_security",
            )

        # Public garden export of the engagement_airgap KB MUST fail closed
        with pytest.raises(CustodyLatticeViolation):
            svc.kb_manage_corpora(
                "public_garden_export",
                "kb_airgap_laplace",
                output_path=tmp_path / "forbidden_garden.tar.gz",
            )
    finally:
        svc.close()


# 4. Recurring Fault Signature Correlation Across Historical Audits (Basanos p3)


def test_recurring_fault_signature_correlation_across_audits():
    conn = duckdb.connect(":memory:")
    try:
        # Audit 1: Pre-fsync superblock corruption (exact symbol family, different offset/line)
        sb_1 = ingest_laplace_postmortem(
            conn,
            receipt=_make_verified_receipt("audit-sb-1"),
            slice_v1=_make_superblock_slice(
                symbol="kernel::snapshot_store::snapshot_write_header_v1+0x14",
                file_line="kernel/snapshot_store.c:390",
            ),
            custody_tier="d005_software_security",
            audit_id="audit_2025_q4_storage",
            target_name="kras-snapshot-v1",
            valid_from="2025-11-01T00:00:00Z",
            recorded_at="2025-11-02T00:00:00Z",
        )
        # Audit 2: Variant pre-fsync superblock corruption in another codebase
        sb_2 = ingest_laplace_postmortem(
            conn,
            receipt=_make_verified_receipt("audit-sb-2"),
            slice_v1=_make_superblock_slice(
                symbol="wal_engine::commit_superblock_header+0x88",
                file_line="src/wal/superblock.c:118",
            ),
            custody_tier="d005_software_security",
            audit_id="audit_2026_q1_wal",
            target_name="wal-engine-v2",
            valid_from="2026-02-01T00:00:00Z",
            recorded_at="2026-02-05T00:00:00Z",
        )
        # Audit 3: DMA 'X-leak (Verilator 2-state uninitialized SRAM)
        dma_1 = ingest_laplace_postmortem(
            conn,
            receipt=_make_verified_receipt("audit-dma-1"),
            slice_v1=_make_dma_xleak_slice("dma-audit-1"),
            custody_tier="d005_software_security",
            audit_id="audit_2026_q1_rtl_dma",
            target_name="axi-dma-fw",
            valid_from="2026-03-01T00:00:00Z",
            recorded_at="2026-03-02T00:00:00Z",
        )
        # Audit 4: EINTR lock convoy
        eintr_1 = ingest_laplace_postmortem(
            conn,
            receipt=_make_verified_receipt("audit-eintr-1"),
            slice_v1=_make_eintr_convoy_slice("eintr-audit-1"),
            custody_tier="d005_software_security",
            audit_id="audit_2026_q2_runtime",
            target_name="async-mutex-rt",
            valid_from="2026-06-01T00:00:00Z",
            recorded_at="2026-06-02T00:00:00Z",
        )

        # Build-invariant normalization: v1+0x14 and v2+0x9c normalize to identical crash_signature
        new_sb_slice = _make_superblock_slice(
            symbol="kernel::snapshot_store::snapshot_write_header_v2+0x9c",
            file_line="kernel/snapshot_store.c:505",
        )
        assert compute_crash_signature(new_sb_slice).crash_signature == sb_1["crash_signature"]

        # Correlate new pre-fsync superblock corruption slice
        sb_corr = correlate_laplace_crash_signatures(
            conn,
            slice_v1_or_signature=new_sb_slice,
            custody_tier="d005_software_security",
            limit=5,
        )
        assert sb_corr["match_count"] == 2
        # Exact signature match ranks #1, variant ranks #2
        assert sb_corr["matches"][0]["postmortem_id"] == sb_1["postmortem_id"]
        assert sb_corr["matches"][0]["score"] == 1.0
        assert sb_corr["matches"][0]["match_kind"] == "exact_signature"
        assert sb_corr["matches"][0]["receipt_sha256"] == sb_1["receipt_sha256"]
        assert sb_corr["matches"][0]["assertion_ids"] == sb_1["assertion_ids"]

        assert sb_corr["matches"][1]["postmortem_id"] == sb_2["postmortem_id"]
        assert 0.75 <= sb_corr["matches"][1]["score"] < 1.0
        assert sb_corr["matches"][1]["receipt_sha256"] == sb_2["receipt_sha256"]
        assert sb_corr["matches"][1]["assertion_ids"] == sb_2["assertion_ids"]

        # Unrelated fault classes (DMA 'X-leak and EINTR lock convoy) do not spuriously match
        matched_ids = {m["postmortem_id"] for m in sb_corr["matches"]}
        assert dma_1["postmortem_id"] not in matched_ids
        assert eintr_1["postmortem_id"] not in matched_ids
        assert set(sb_corr["cited_assertion_ids"]) == set(sb_1["assertion_ids"]) | set(sb_2["assertion_ids"])

        # Correlate DMA 'X-leak
        dma_corr = correlate_laplace_crash_signatures(
            conn,
            slice_v1_or_signature=_make_dma_xleak_slice("dma-new-run"),
            custody_tier="d005_software_security",
        )
        assert dma_corr["match_count"] == 1
        assert dma_corr["matches"][0]["postmortem_id"] == dma_1["postmortem_id"]
        assert dma_corr["matches"][0]["receipt_sha256"] == dma_1["receipt_sha256"]

        # Correlate EINTR lock convoy by raw canonical crash_signature string
        eintr_corr = correlate_laplace_crash_signatures(
            conn,
            slice_v1_or_signature=eintr_1["crash_signature"],
            custody_tier="d005_software_security",
        )
        assert eintr_corr["match_count"] == 1
        assert eintr_corr["matches"][0]["postmortem_id"] == eintr_1["postmortem_id"]
        assert eintr_corr["matches"][0]["score"] == 1.0

        # Bitemporal known_at filter excludes audits recorded after 2025-12-31
        as_of_2025 = correlate_laplace_crash_signatures(
            conn,
            slice_v1_or_signature=new_sb_slice,
            custody_tier="d005_software_security",
            known_at="2025-12-31T23:59:59Z",
        )
        assert as_of_2025["match_count"] == 1
        assert as_of_2025["matches"][0]["postmortem_id"] == sb_1["postmortem_id"]
    finally:
        conn.close()


# 5. MCP Tooling, Spillover & ADR-0014 Zero-Content Tracing


def test_mcp_laplace_tools_and_adr0014_zero_content_tracing(tmp_path):
    svc = world(tmp_path)
    recorder = InMemorySpanRecorder()
    secret_symbol = "secret_enclave_vault_superblock_key_handler"
    secret_detail = "TOP-SECRET CLIENT MEMORY FRAME DO NOT LOG IN OTLP"

    try:
        svc.kb_registry.kb_create(
            {
                "kb_id": "kb_airgap_mcp",
                "title": "Airgap Laplace MCP KB",
                "custody_class": "engagement_airgap",
            }
        )
        svc.kb_registry.kb_create(
            {
                "kb_id": "kb_d005_mcp",
                "title": "d005 Laplace MCP KB",
                "custody_class": "topical_corpus",
            }
        )

        airgap_slice = {
            "schema": LAPLACE_SLICE_SCHEMA,
            "trap_site": {
                "epoch": 20,
                "pc": "0x55a8f10421c0",
                "symbol": secret_symbol,
                "file:line": "vault/superblock.c:99",
                "signal_or_assertion": "superblock_generation_monotonic",
            },
            "causal_chain": [
                {"epoch": 20, "kind": "power_cut_drop_unflushed", "detail": secret_detail},
                {"epoch": 19, "kind": "missed_barrier", "detail": secret_detail},
            ],
            "spill_transcript_uri": f"artifact://sha256:{_sha256('airgap-mcp-transcript')}",
        }
        traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

        async def _run_mcp() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
            server = build(svc, background=False, span_exporter=recorder)
            async with Client(server) as client:
                ingested = (
                    await client.call_tool(
                        "ingest_laplace_postmortem",
                        {
                            "kb_id": "kb_airgap_mcp",
                            "receipt": _make_verified_receipt("airgap-mcp"),
                            "slice_v1": airgap_slice,
                            "custody_tier": "engagement_airgap",
                            "engagement_id": "eng_mcp_01",
                            "target_name": "secret-vault-bin",
                        },
                        meta={"traceparent": traceparent},
                    )
                ).data

                correlated = (
                    await client.call_tool(
                        "correlate_laplace_crash_signatures",
                        {
                            "kb_id": "kb_airgap_mcp",
                            "slice_v1_or_signature": airgap_slice,
                            "custody_tier": "engagement_airgap",
                            "engagement_id": "eng_mcp_01",
                            "limit": 5,
                        },
                        meta={"traceparent": traceparent},
                    )
                ).data

                # Rejected unverified receipt returns ToolError (mcp.tool.outcome == tool_error)
                with pytest.raises(ToolError, match="NONDETERMINISM_LEAK_FAULT"):
                    await client.call_tool(
                        "ingest_laplace_postmortem",
                        {
                            "kb_id": "kb_d005_mcp",
                            "receipt": _make_verified_receipt("bad-mcp", outcome="NONDETERMINISM_LEAK_FAULT"),
                            "slice_v1": _make_superblock_slice(),
                            "custody_tier": "d005_software_security",
                        },
                        meta={"traceparent": traceparent},
                    )

                # Spillover test: large slice_v1 > 2 KiB spills cleanly to artifact:// with summary fields
                large_chain = [
                    {
                        "epoch": i,
                        "kind": "missed_barrier",
                        "detail": f"hop-{i}-" + ("x" * 120),
                    }
                    for i in range(30)
                ]
                large_slice = {
                    "schema": LAPLACE_SLICE_SCHEMA,
                    "trap_site": {
                        "epoch": 30,
                        "pc": "0x400100",
                        "symbol": "snapshot_write_header+0x4",
                        "signal_or_assertion": "superblock_generation_monotonic",
                    },
                    "causal_chain": large_chain,
                    "spill_transcript_uri": f"artifact://sha256:{_sha256('large-spill-transcript')}",
                }
                spilled = (
                    await client.call_tool(
                        "ingest_laplace_postmortem",
                        {
                            "kb_id": "kb_d005_mcp",
                            "receipt": _make_verified_receipt("large-spill"),
                            "slice_v1": large_slice,
                            "custody_tier": "d005_software_security",
                            "include_sanitized_slice": True,
                        },
                        meta={"traceparent": traceparent},
                    )
                ).data
                return ingested, correlated, spilled

        ingested, correlated, spilled = asyncio.run(_run_mcp())
        assert ingested["verified"] is True
        assert ingested["custody_tier"] == "engagement_airgap"
        assert correlated["match_count"] == 1
        assert correlated["matches"][0]["postmortem_id"] == ingested["postmortem_id"]
        assert correlated["matches"][0]["receipt_sha256"] == ingested["receipt_sha256"]
        assert correlated["matches"][0]["assertion_ids"] == ingested["assertion_ids"]

        # Verify spill handle respects 2 KiB limit and surfaces Laplace summary keys
        assert spilled["schema"] == "noesis.artifact-v1"
        assert len(json.dumps(spilled, ensure_ascii=False).encode("utf-8")) <= LIMIT
        assert "postmortem_id" in spilled["summary"]
        assert "crash_signature" in spilled["summary"]
        assert "receipt_sha256" in spilled["summary"]
        assert spilled["summary"]["custody_tier"] == "d005_software_security"

        # Verify ADR-0014 zero-content OTLP spans (OBS-INV-01 & OBS-INV-02)
        spans = recorder.spans
        assert len(spans) == 4
        for span in spans:
            assert validate_span_conformance(span) == []
            assert span.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
            span_json = json.dumps(span.to_dict(), ensure_ascii=False)
            assert secret_symbol not in span_json
            assert secret_detail not in span_json
            assert "secret-vault-bin" not in span_json

        airgap_spans = [s for s in spans if s.custody_class == "engagement_airgap"]
        assert len(airgap_spans) == 2
        for span in airgap_spans:
            assert is_remote_export_allowed(span) is False

        error_spans = [s for s in spans if s.outcome == "tool_error"]
        assert len(error_spans) == 1
        assert error_spans[0].name == "tools/call noesis/ingest_laplace_postmortem"
    finally:
        svc.close()

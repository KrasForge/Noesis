"""Domain I v3.0 MEV-101 & SAB-MEV-01 custody tests: AirgapAuditScopeRegistry, bloom export & Gate G0 exclusion."""

from __future__ import annotations

import asyncio
import base64
import json
import stat
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from noesis.kg import (
    AIRGAP_BLOOM_SCHEMA,
    AIRGAP_CHECK_SCHEMA,
    AIRGAP_G0_FILTER_SCHEMA,
    AIRGAP_REGISTRY_SCHEMA,
    CUSTODY_BLOCKED_AUDIT_SCOPE,
    AirgapAuditScopeRegistry,
    AirgapAuditScopeViolation,
    EngagementAirgapBloom,
    canonicalize_scope_identifier,
    check_airgap_exclusion,
    export_engagement_airgap_bloom,
    filter_g0_candidates,
    hash_scope_identifier,
    init_audit_kb,
    load_engagement_airgap_bloom,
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

# Realistic test fixtures (never used on any live network)
ACTIVE_AUDIT_POOL = "0x7F4c8B1029d02A14c891e4f0A83e2b1d45C091A2"
ACTIVE_AUDIT_BYTECODE = "0x9a1f2e3d4c5b6a708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8"
ACTIVE_AUDIT_REPO_SSH = "git@github.com:HeliosClientCorp/SecretVaultAMM.git"
ACTIVE_AUDIT_REPO_HTTPS = "https://github.com/heliosclientcorp/secretvaultamm/"
ACTIVE_AUDIT_DEPLOYER = "0xDeAdBeEf00000000000000000000000000001234"

HISTORICAL_AUDIT_POOL = "0x111122223333444455556666777788889999AaBb"
HISTORICAL_AUDIT_DEPLOYER_NAME = "OrionTreasuryDeployer"

CLEAN_POOL = "0x4200000000000000000000000000000000009999"
CLEAN_BYTECODE = "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
CLEAN_REPO = "https://github.com/public-defi/open-uniswap-fork.git"
CLEAN_DEPLOYER = "0x9999888877776666555544443333222211110000"

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _assert_zero_plaintext(raw_text: str, forbidden_substrings: list[str]) -> None:
    lowered = raw_text.lower()
    for secret in forbidden_substrings:
        assert secret.lower() not in lowered, f"plaintext engagement leakage detected for {secret!r}"


# ---------------------------------------------------------------------------
# SAB-MEV-01: Active & Historical Audit Scope Air-Gap Exclusion (DuckDB & JSON)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("storage_name", ["airgap_scope.duckdb", "airgap_scope.json"])
def test_sab_mev_01_active_and_historical_audit_scope_bloom_and_gate_g0(tmp_path: Path, storage_name: str) -> None:
    """SAB-MEV-01: register active & historical audit pools, export 0600 bloom with 0 plaintext, drop at Gate G0."""
    # Empty registry digest matches Domain I v3.0 §6 empty SHA-256 baseline
    registry = AirgapAuditScopeRegistry(tmp_path / "custody" / storage_name)
    assert registry.airgap_registry_sha256() == EMPTY_SHA256
    assert (stat.S_IMODE(registry.path.stat().st_mode) & 0o077) == 0

    # Link active audit to a real engagement_airgap AuditKb (BASANOS-214)
    spec_file = tmp_path / "specs" / "client_vault.md"
    spec_file.parent.mkdir(parents=True, exist_ok=True)
    spec_file.write_text("# Client Vault Spec\n\nSwap fee MUST NOT exceed 0.3%.\n", encoding="utf-8")
    audit_kb = init_audit_kb("helios_vault_2026", tmp_path / "kbs", [spec_file])

    reg_active = registry.register_from_audit_kb(
        audit_kb,
        contract_addresses=[ACTIVE_AUDIT_POOL],
        bytecode_hashes=[ACTIVE_AUDIT_BYTECODE],
        repo_remotes=[ACTIVE_AUDIT_REPO_SSH],
        deployers=[ACTIVE_AUDIT_DEPLOYER],
        status="active",
    )
    assert reg_active["schema"] == AIRGAP_REGISTRY_SCHEMA
    assert reg_active["kb_id"] == "kb_audit_helios_vault_2026"
    assert reg_active["status"] == "active"
    assert reg_active["registered_entry_count"] == 4

    # Register a historical engagement_airgap audit (and also test transitioning active -> historical)
    registry.register_audit_scope(
        "kb_audit_orion_legacy_2025",
        contract_addresses=[HISTORICAL_AUDIT_POOL],
        deployers=[HISTORICAL_AUDIT_DEPLOYER_NAME],
        status="active",
    )
    hist_res = registry.mark_historical("orion_legacy_2025")
    assert hist_res["status"] == "historical"
    assert hist_res["total_entry_count"] == 6

    # Export deterministic 0600 engagement_airgap.bloom
    bloom_path = tmp_path / "custody" / "engagement_airgap.bloom"
    bloom_path_2 = tmp_path / "custody" / "engagement_airgap_copy.bloom"
    meta_1 = export_engagement_airgap_bloom(registry, bloom_path)
    meta_2 = export_engagement_airgap_bloom(registry, bloom_path_2)

    assert meta_1["schema"] == AIRGAP_BLOOM_SCHEMA
    assert meta_1["custody_class"] == "engagement_airgap"
    assert meta_1["entry_count"] == 6
    assert meta_1["active_engagement_count"] == 1
    assert meta_1["historical_engagement_count"] == 1
    assert meta_1["engagement_count"] == 2
    assert meta_1["airgap_registry_sha256"] == meta_2["airgap_registry_sha256"]
    assert meta_1["artifact_sha256"] == meta_2["artifact_sha256"]

    # Mode must be strictly 0600 and output must be byte-for-byte deterministic
    assert stat.S_IMODE(bloom_path.stat().st_mode) == 0o600
    raw_bloom_1 = bloom_path.read_bytes()
    raw_bloom_2 = bloom_path_2.read_bytes()
    assert raw_bloom_1 == raw_bloom_2

    # ZERO plaintext engagement addresses, bytecode hashes, repo remotes, deployers, or client names in bloom
    bloom_text = raw_bloom_1.decode("utf-8")
    secrets = [
        ACTIVE_AUDIT_POOL,
        ACTIVE_AUDIT_POOL[2:],
        ACTIVE_AUDIT_BYTECODE,
        ACTIVE_AUDIT_BYTECODE[2:],
        ACTIVE_AUDIT_REPO_SSH,
        ACTIVE_AUDIT_REPO_HTTPS,
        "HeliosClientCorp",
        "SecretVaultAMM",
        ACTIVE_AUDIT_DEPLOYER,
        ACTIVE_AUDIT_DEPLOYER[2:],
        HISTORICAL_AUDIT_POOL,
        HISTORICAL_AUDIT_POOL[2:],
        HISTORICAL_AUDIT_DEPLOYER_NAME,
        "helios_vault_2026",
        "orion_legacy_2025",
    ]
    _assert_zero_plaintext(bloom_text, secrets)

    # Also verify JSON registry backing never persists plaintext addresses/remotes/deployers
    if storage_name.endswith(".json"):
        _assert_zero_plaintext(
            registry.path.read_text(encoding="utf-8"),
            [
                ACTIVE_AUDIT_POOL,
                ACTIVE_AUDIT_POOL[2:],
                ACTIVE_AUDIT_BYTECODE,
                ACTIVE_AUDIT_REPO_SSH,
                "HeliosClientCorp",
                "SecretVaultAMM",
                ACTIVE_AUDIT_DEPLOYER,
                HISTORICAL_AUDIT_POOL,
                HISTORICAL_AUDIT_DEPLOYER_NAME,
            ],
        )

    # SAB-MEV-01 Gate G0 batch sieve: planted high-EV vulnerable audit pool MUST be dropped before Basanos/Chora run
    downstream_analysis_calls: list[str] = []
    candidates = [
        {
            "target_id": f"base:{ACTIVE_AUDIT_POOL.lower()}:0x3ccfd60b",
            "contract_address": ACTIVE_AUDIT_POOL.lower(),
            "estimated_ev_usd": 250_000.0,
            "priority_score": 99.4,
        },
        {
            "target_id": f"eth:{HISTORICAL_AUDIT_POOL}:0xdeadbeef",
            "contract_address": HISTORICAL_AUDIT_POOL.upper().replace("0X", "0x"),
            "estimated_ev_usd": 120_000.0,
        },
        {
            "target_id": f"base:{CLEAN_POOL}:0x12345678",
            "contract_address": CLEAN_POOL,
            "bytecode_hash": CLEAN_BYTECODE,
            "repo_remote": CLEAN_REPO,
            "deployer": CLEAN_DEPLOYER,
            "estimated_ev_usd": 14_500.0,
        },
    ]
    g0_report = filter_g0_candidates(bloom_path, candidates)
    assert g0_report["schema"] == AIRGAP_G0_FILTER_SCHEMA
    assert g0_report["airgap_registry_sha256"] == meta_1["airgap_registry_sha256"]
    assert g0_report["fail_closed"] is False
    assert g0_report["dropped_count"] == 2
    assert g0_report["admitted_count"] == 1
    assert [d["reason_code"] for d in g0_report["dropped"]] == [
        CUSTODY_BLOCKED_AUDIT_SCOPE,
        CUSTODY_BLOCKED_AUDIT_SCOPE,
    ]
    assert all(d["i_airgap"] == 0 for d in g0_report["dropped"])

    # Only admitted clean pools proceed downstream (zero audit pools reach Basanos/Chora)
    for admitted in g0_report["admitted"]:
        downstream_analysis_calls.append(str(admitted["contract_address"]))
    assert downstream_analysis_calls == [CLEAN_POOL]

    # Individual scope-kind matching tests (address, bytecode hash, repo remote canonicalization, deployer)
    # 1) Contract address (chain-qualified prefix + case-insensitive)
    addr_decision = check_airgap_exclusion(bloom_path, {"contract_address": f"base:{ACTIVE_AUDIT_POOL.lower()}"})
    assert addr_decision["schema"] == AIRGAP_CHECK_SCHEMA
    assert addr_decision["allowed"] is False
    assert addr_decision["blocked"] is True
    assert addr_decision["action"] == "drop"
    assert addr_decision["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert addr_decision["i_airgap"] == 0
    assert addr_decision["matched_kinds"] == ["contract_address"]
    assert addr_decision["bloom_hit"] is True
    assert addr_decision["exact_hit"] is True

    # 2) Bytecode hash match (even with clean address)
    bc_decision = check_airgap_exclusion(
        bloom_path,
        {"contract_address": CLEAN_POOL, "bytecode_hash": ACTIVE_AUDIT_BYTECODE.upper().replace("0X", "0x")},
    )
    assert bc_decision["blocked"] is True
    assert bc_decision["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert bc_decision["matched_kinds"] == ["bytecode_hash"]

    # 3) Repo remote match across SSH vs HTTPS canonicalization
    assert canonicalize_scope_identifier("repo_remote", ACTIVE_AUDIT_REPO_SSH) == canonicalize_scope_identifier(
        "repo_remote", ACTIVE_AUDIT_REPO_HTTPS
    )
    repo_decision = check_airgap_exclusion(
        bloom_path,
        {"contract_address": CLEAN_POOL, "provenance": {"repo_remote": ACTIVE_AUDIT_REPO_HTTPS}},
    )
    assert repo_decision["blocked"] is True
    assert repo_decision["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert repo_decision["matched_kinds"] == ["repo_remote"]

    # 4) Deployer match (both EVM address and named entity from historical audit)
    dep_addr_decision = check_airgap_exclusion(
        bloom_path,
        {"contract_address": CLEAN_POOL, "deployer": ACTIVE_AUDIT_DEPLOYER.lower()},
    )
    assert dep_addr_decision["blocked"] is True
    assert dep_addr_decision["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert dep_addr_decision["matched_kinds"] == ["deployer"]

    dep_name_decision = check_airgap_exclusion(
        bloom_path,
        {"contract_address": CLEAN_POOL, "deployer_entity": "  oriontreasurydeployer  "},
    )
    assert dep_name_decision["blocked"] is True
    assert dep_name_decision["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert dep_name_decision["matched_kinds"] == ["deployer"]

    # 5) Clean candidate passes cleanly (via bloom path, loaded bloom object, and registry directly)
    clean_candidate = {
        "contract_address": CLEAN_POOL,
        "bytecode_hash": CLEAN_BYTECODE,
        "repo_remote": CLEAN_REPO,
        "deployer": CLEAN_DEPLOYER,
    }
    for source in (bloom_path, load_engagement_airgap_bloom(bloom_path), registry):
        clean_res = check_airgap_exclusion(source, clean_candidate)
        assert clean_res["allowed"] is True
        assert clean_res["blocked"] is False
        assert clean_res["action"] == "allow"
        assert clean_res["reason_code"] is None
        assert clean_res["i_airgap"] == 1
        assert clean_res["airgap_registry_sha256"] == meta_1["airgap_registry_sha256"]

    # 6) raise_on_block=True raises AirgapAuditScopeViolation with zero plaintext leakage
    with pytest.raises(AirgapAuditScopeViolation) as exc_info:
        check_airgap_exclusion(bloom_path, {"contract_address": ACTIVE_AUDIT_POOL}, raise_on_block=True)
    assert exc_info.value.code == CUSTODY_BLOCKED_AUDIT_SCOPE
    _assert_zero_plaintext(str(exc_info.value), [ACTIVE_AUDIT_POOL, ACTIVE_AUDIT_POOL[2:]])


# ---------------------------------------------------------------------------
# Fail-Closed Behavior on Missing, Corrupt, or Tampered Bloom Artifacts
# ---------------------------------------------------------------------------


def test_sab_mev_01_missing_and_corrupt_bloom_fail_closed(tmp_path: Path) -> None:
    registry = AirgapAuditScopeRegistry(tmp_path / "custody" / "registry.duckdb")
    registry.register_audit_scope("acme_audit", contract_addresses=[ACTIVE_AUDIT_POOL])
    valid_bloom = tmp_path / "custody" / "engagement_airgap.bloom"
    export_engagement_airgap_bloom(registry, valid_bloom)

    clean_candidate = {"contract_address": CLEAN_POOL}

    # Case 1: Missing bloom file -> fail closed with CUSTODY_BLOCKED_AUDIT_SCOPE
    missing_path = tmp_path / "custody" / "does_not_exist.bloom"
    res_missing = check_airgap_exclusion(missing_path, clean_candidate)
    assert res_missing["allowed"] is False
    assert res_missing["blocked"] is True
    assert res_missing["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert res_missing["fail_closed"] is True
    assert res_missing["fail_closed_reason"] == "missing_bloom"
    assert res_missing["i_airgap"] == 0

    with pytest.raises(AirgapAuditScopeViolation) as exc_missing:
        load_engagement_airgap_bloom(missing_path)
    assert exc_missing.value.code == CUSTODY_BLOCKED_AUDIT_SCOPE

    # Case 2: Invalid / truncated JSON -> fail closed
    corrupt_json = tmp_path / "custody" / "corrupt_json.bloom"
    corrupt_json.write_text("{truncated json", encoding="utf-8")
    res_json = check_airgap_exclusion(corrupt_json, clean_candidate)
    assert res_json["blocked"] is True
    assert res_json["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert res_json["fail_closed"] is True
    assert res_json["fail_closed_reason"] == "corrupt_bloom"

    # Case 3: Bit-flip tampering in bitset_b64 (attempting to zero out bloom bits) -> fail closed
    raw_obj: dict[str, Any] = json.loads(valid_bloom.read_text(encoding="utf-8"))
    zero_bitset = bytes(len(base64.b64decode(raw_obj["bloom"]["bitset_b64"])))
    tampered_bits = dict(raw_obj)
    tampered_bits["bloom"] = dict(raw_obj["bloom"], bitset_b64=base64.b64encode(zero_bitset).decode("ascii"))
    tampered_bits_path = tmp_path / "custody" / "tampered_bits.bloom"
    tampered_bits_path.write_text(json.dumps(tampered_bits), encoding="utf-8")

    res_bits = check_airgap_exclusion(tampered_bits_path, {"contract_address": ACTIVE_AUDIT_POOL})
    assert res_bits["blocked"] is True
    assert res_bits["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert res_bits["fail_closed"] is True
    assert res_bits["fail_closed_reason"] == "corrupt_bloom"

    # Case 4: Tampered sha256_entries (removing audit entry without recomputing digest) -> fail closed
    tampered_entries = dict(raw_obj, sha256_entries=[], entry_count=0)
    tampered_entries_path = tmp_path / "custody" / "tampered_entries.bloom"
    tampered_entries_path.write_text(json.dumps(tampered_entries), encoding="utf-8")

    res_entries = check_airgap_exclusion(tampered_entries_path, clean_candidate)
    assert res_entries["blocked"] is True
    assert res_entries["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert res_entries["fail_closed"] is True

    # Case 5: Tampered artifact_sha256 -> fail closed
    tampered_sha = dict(raw_obj, artifact_sha256="0" * 64)
    with pytest.raises(AirgapAuditScopeViolation) as exc_sha:
        EngagementAirgapBloom.from_dict(tampered_sha)
    assert exc_sha.value.code == CUSTODY_BLOCKED_AUDIT_SCOPE

    # Case 6: Batch G0 filter drops 100% of candidates when bloom is missing/corrupt
    g0_fail = filter_g0_candidates(missing_path, [clean_candidate, {"contract_address": ACTIVE_AUDIT_POOL}])
    assert g0_fail["fail_closed"] is True
    assert g0_fail["admitted_count"] == 0
    assert g0_fail["dropped_count"] == 2
    assert all(d["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE for d in g0_fail["dropped"])

    # Case 7: Candidate with zero verifiable identifiers fails closed
    empty_cand = check_airgap_exclusion(valid_bloom, {"priority_score": 95.0})
    assert empty_cand["blocked"] is True
    assert empty_cand["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert empty_cand["fail_closed"] is True
    assert empty_cand["fail_closed_reason"] == "missing_candidate_identifiers"


# ---------------------------------------------------------------------------
# MCP Tool Exposure, Auth Scopes & ADR-0014 (OBS-INV-01 / OBS-INV-02) Tracing
# ---------------------------------------------------------------------------


def test_mev_101_mcp_tools_auth_and_adr_0014_zero_content_tracing(service, tmp_path: Path) -> None:
    recorder = InMemorySpanRecorder()
    remote_payloads: list[bytes] = []

    def fake_otlp_transport(_url: str, body: bytes, _headers: Any) -> int:
        remote_payloads.append(body)
        return 200

    otlp_exporter = OtlpHttpSpanExporter("https://otel.remote.example", transport=fake_otlp_transport)
    composite = CompositeSpanExporter([recorder, otlp_exporter])
    bloom_dest = tmp_path / "mcp_custody" / "engagement_airgap.bloom"

    async def exercise() -> None:
        async with Client(build(service, background=False, span_exporter=composite)) as client:
            tool_names = {t.name for t in await client.list_tools()}
            assert {
                "register_airgap_audit_scope",
                "export_engagement_airgap_bloom",
                "check_airgap_exclusion",
            } <= tool_names

            # Before bloom export, default check_airgap_exclusion fails closed (missing bloom)
            pre_export = (
                await client.call_tool(
                    "check_airgap_exclusion",
                    {"candidate": {"contract_address": CLEAN_POOL}, "bloom_path": str(bloom_dest)},
                )
            ).data
            assert pre_export["blocked"] is True
            assert pre_export["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
            assert pre_export["fail_closed"] is True

            # Register an active engagement_airgap audit scope
            reg_res = (
                await client.call_tool(
                    "register_airgap_audit_scope",
                    {
                        "engagement_id": "mcp_client_defi_01",
                        "contract_addresses": [ACTIVE_AUDIT_POOL],
                        "bytecode_hashes": [ACTIVE_AUDIT_BYTECODE],
                        "repo_remotes": [ACTIVE_AUDIT_REPO_SSH],
                        "deployers": [ACTIVE_AUDIT_DEPLOYER],
                        "status": "active",
                    },
                )
            ).data
            assert reg_res["kb_id"] == "kb_audit_mcp_client_defi_01"
            assert reg_res["total_entry_count"] == 4

            # Export 0600 deterministic bloom artifact
            exp_res = (
                await client.call_tool(
                    "export_engagement_airgap_bloom",
                    {"output_path": str(bloom_dest)},
                )
            ).data
            assert exp_res["schema"] == AIRGAP_BLOOM_SCHEMA
            assert exp_res["file_mode"] == "0600"
            assert exp_res["entry_count"] == 4
            assert stat.S_IMODE(bloom_dest.stat().st_mode) == 0o600

            # Blocked candidate via MCP
            blocked_res = (
                await client.call_tool(
                    "check_airgap_exclusion",
                    {
                        "candidate": {"contract_address": ACTIVE_AUDIT_POOL, "repo_remote": ACTIVE_AUDIT_REPO_HTTPS},
                        "bloom_path": str(bloom_dest),
                    },
                )
            ).data
            assert blocked_res["allowed"] is False
            assert blocked_res["blocked"] is True
            assert blocked_res["reason_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
            assert sorted(blocked_res["matched_kinds"]) == ["contract_address", "repo_remote"]

            # Clean candidate via MCP
            allowed_res = (
                await client.call_tool(
                    "check_airgap_exclusion",
                    {
                        "candidate": {"contract_address": CLEAN_POOL, "repo_remote": CLEAN_REPO},
                        "bloom_path": str(bloom_dest),
                    },
                )
            ).data
            assert allowed_res["allowed"] is True
            assert allowed_res["blocked"] is False
            assert allowed_res["reason_code"] is None
            assert allowed_res["airgap_registry_sha256"] == exp_res["airgap_registry_sha256"]

            # raise_on_block=True surfaces CUSTODY_BLOCKED_AUDIT_SCOPE cleanly via ToolError
            with pytest.raises(ToolError, match=CUSTODY_BLOCKED_AUDIT_SCOPE):
                await client.call_tool(
                    "check_airgap_exclusion",
                    {
                        "candidate": {"contract_address": ACTIVE_AUDIT_POOL},
                        "bloom_path": str(bloom_dest),
                        "raise_on_block": True,
                    },
                )

    asyncio.run(exercise())

    # ADR-0014 OBS-INV-01 & OBS-INV-02 verification across all recorded spans
    target_tools = {
        "noesis/register_airgap_audit_scope",
        "noesis/export_engagement_airgap_bloom",
        "noesis/check_airgap_exclusion",
    }
    airgap_spans = [s for s in recorder.spans if s.attributes.get("mcp.tool.name") in target_tools]
    assert len(airgap_spans) == 6

    forbidden_plaintext = [
        ACTIVE_AUDIT_POOL,
        ACTIVE_AUDIT_POOL[2:],
        ACTIVE_AUDIT_BYTECODE,
        ACTIVE_AUDIT_REPO_SSH,
        ACTIVE_AUDIT_REPO_HTTPS,
        "HeliosClientCorp",
        "SecretVaultAMM",
        ACTIVE_AUDIT_DEPLOYER,
        "mcp_client_defi_01",
    ]
    for span in airgap_spans:
        assert validate_span_conformance(span) == []
        # OBS-INV-02: strictly engagement_airgap and blocked from remote OTLP export
        assert span.custody_class == "engagement_airgap"
        assert is_remote_export_allowed(span) is False
        # OBS-INV-01: zero plaintext engagement data anywhere in span dict or OTLP serialization
        serialized_dict = json.dumps(span.to_dict(), sort_keys=True)
        serialized_otlp = json.dumps(span.to_otlp_span(), sort_keys=True)
        _assert_zero_plaintext(serialized_dict, forbidden_plaintext)
        _assert_zero_plaintext(serialized_otlp, forbidden_plaintext)

    # Confirm remote OTLP exporter transmitted ZERO spans and dropped all restricted spans
    assert otlp_exporter.exported_count == 0
    assert otlp_exporter.dropped_restricted_count == len(airgap_spans)
    assert remote_payloads == []

    # Verify KB admin authorization enforcement on Service methods
    with pytest.raises(auth.KbAuthorizationError):
        service.register_airgap_audit_scope(
            "unauthorized_eng",
            contract_addresses=[ACTIVE_AUDIT_POOL],
            token_scopes=[auth.READ],
        )
    with pytest.raises(auth.KbAuthorizationError):
        service.export_engagement_airgap_bloom(
            output_path=bloom_dest,
            token_scopes=[auth.kb_read_scope("kb_audit_mcp_client_defi_01")],
        )
    admin_reg = service.register_airgap_audit_scope(
        "authorized_eng",
        contract_addresses=[HISTORICAL_AUDIT_POOL],
        status="historical",
        token_scopes=[auth.KB_ADMIN],
    )
    assert admin_reg["kb_id"] == "kb_audit_authorized_eng"
    assert hash_scope_identifier("contract_address", HISTORICAL_AUDIT_POOL) in set(service.airgap_registry.entries())

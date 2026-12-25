"""Unit and sabotage tests for ADR-0015 Noesis seams (BASANOS-214, BASANOS-224, BASANOS-229 / #3031)."""

from __future__ import annotations

import asyncio
import json
import stat
from pathlib import Path

import duckdb
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from noesis.errors import NoesisError
from noesis.kb.text import normalise, sha256
from noesis.kg import (
    AUDIT_KB_SCHEMA,
    SPEC_CROSSWALK_SCHEMA,
    AuditKb,
    CustodyLatticeViolation,
    FederatedKbSession,
    check_live_network_allowed,
    check_public_garden_export_allowed,
    compile_wiki,
    export_wiki_bundle,
    init_audit_kb,
    spec_claim_crosswalk,
)
from noesis.mcp import auth
from noesis.mcp.server import build
from noesis.mcp.tracing import InMemorySpanRecorder, is_remote_export_allowed
from noesis.packs import CVE_TRIAGE_SCHEMA, D005_PACK_ID, parse_cargo_lock, triage_reachable_cves
from noesis.verifier.spans import check_span

# ---------------------------------------------------------------------------
# BASANOS-214: Engagement Airgap Audit KB Initialization & Custody Lattice
# ---------------------------------------------------------------------------


def _write_sample_specs(spec_dir: Path) -> list[Path]:
    spec_dir.mkdir(parents=True, exist_ok=True)
    rfc = spec_dir / "rfc-9001-auth.md"
    rfc.write_text(
        "# RFC-9001 Session Authentication — Normative Rules\n\n"
        "Session tokens MUST expire after 72h of inactivity.\n\n"
        "Refresh tokens SHALL NOT be reused after revocation.\n",
        encoding="utf-8",
    )
    adr = spec_dir / "adr-0007-limits.md"
    adr.write_text(
        "# ADR-0007 Request & Fee Limits\n\n"
        "Maximum batch size MUST NOT exceed 100 items per request.\n\n"
        "User password length MUST be at least 12 characters.\n\n"
        "Protocol fee MUST NOT exceed 0.5% on any swap.\n",
        encoding="utf-8",
    )
    whitepaper = spec_dir / "protocol-whitepaper.txt"
    whitepaper.write_text(
        "Protocol White Paper §2\n\n"
        "Spill envelope payload MUST NOT exceed 2 KiB before offloading to content-addressed storage.\n",
        encoding="utf-8",
    )
    openapi = spec_dir / "openapi-v1.yaml"
    openapi.write_text(
        "openapi: 3.1.0\n"
        "info:\n"
        "  title: Target Service API\n"
        "paths:\n"
        "  /v1/sessions:\n"
        "    post:\n"
        "      summary: Issue bearer session token\n"
        "      description: Issued bearer tokens expire after 72h and MUST enforce tenant isolation.\n",
        encoding="utf-8",
    )
    return [rfc, adr, whitepaper, openapi]


def test_basanos_214_init_audit_kb_ingests_specs_with_inv01_spans(tmp_path: Path) -> None:
    specs = _write_sample_specs(tmp_path / "specs")
    kbs_root = tmp_path / "kbs"

    kb = init_audit_kb("acme_2026", kbs_root, specs)

    assert kb.kb_id == "kb_audit_acme_2026"
    assert kb.engagement_id == "acme_2026"
    assert kb.custody_class == "engagement_airgap"
    assert kb.live_network is False
    assert kb.allow_live_network is False
    assert kb.allow_public_garden_export is False
    assert kb.db_path.name == "kb_audit_acme_2026.duckdb"
    assert kb.db_path.is_file()
    assert (stat.S_IMODE(kb.db_path.stat().st_mode) & 0o077) == 0

    summary = kb.as_dict()
    assert summary["schema"] == AUDIT_KB_SCHEMA
    assert summary["document_count"] == 4
    assert summary["normative_clause_count"] >= 6
    assert {doc.doc_kind for doc in kb.documents} == {"rfc", "adr", "whitepaper", "openapi"}

    # Every stored span obeys INV-01 exact UTF-8 character offsets and SHA-256 digests
    docs = kb.load_documents()
    for span in kb.load_clauses(normative_only=False):
        body = docs[span.doc_sha256]
        verified = check_span(body, span.doc_sha256, span.start_char, span.end_char, span.quote_sha256)
        assert verified == span.quote
        assert kb.verify_span(span.doc_sha256, span.start_char, span.end_char, span.quote_sha256) == span.quote

    # Verify multi-byte UTF-8 character offset fidelity (em-dash / section sign in whitepaper)
    wp_doc = next(d for d in kb.documents if d.doc_kind == "whitepaper")
    wp_body = normalise((tmp_path / "specs" / "protocol-whitepaper.txt").read_bytes())
    assert wp_doc.doc_sha256 == sha256(wp_body)
    wp_clause = next(c for c in kb.clauses if c.doc_id == wp_doc.doc_id and "2 KiB" in c.quote)
    assert wp_body[wp_clause.start_char : wp_clause.end_char] == wp_clause.quote
    assert sha256(wp_body[wp_clause.start_char : wp_clause.end_char]) == wp_clause.quote_sha256

    # Standard ADR-009 kb_verify passes cleanly
    verify_report = kb.registry.kb_verify(kb.kb_id)
    assert verify_report["ok"] is True, verify_report

    # Reopening from registry preserves metadata and clauses
    reopened = AuditKb.open(kb.registry, kb.kb_id)
    assert reopened.kb_id == kb.kb_id
    assert len(reopened.documents) == 4
    assert len(reopened.clauses) == len(kb.clauses)


def test_basanos_214_sabotage_live_egress_and_public_garden_fail_closed(service, tmp_path: Path) -> None:
    specs = _write_sample_specs(tmp_path / "specs")
    kb = init_audit_kb("client_x", service.settings.kbs, specs)

    # SABOTAGE 1: Live network egress from kb_audit_<id> MUST fail closed with custody_lattice_violation
    with pytest.raises(CustodyLatticeViolation) as exc_net:
        kb.request_network_egress("https://attacker.example/exfil")
    assert exc_net.value.code == "custody_lattice_violation"

    with pytest.raises(CustodyLatticeViolation) as exc_net_helper:
        check_live_network_allowed(kb.manifest, destination="https://osv.dev/v1/query")
    assert exc_net_helper.value.code == "custody_lattice_violation"

    with pytest.raises(CustodyLatticeViolation) as exc_init_net:
        init_audit_kb("client_net_bad", service.settings.kbs, specs, live_network=True)
    assert exc_init_net.value.code == "custody_lattice_violation"

    # SABOTAGE 2: Public garden export from kb_audit_<id> MUST fail closed with custody_lattice_violation
    with pytest.raises(CustodyLatticeViolation) as exc_garden:
        kb.export_public_garden(tmp_path / "public_garden.tar.gz")
    assert exc_garden.value.code == "custody_lattice_violation"

    with pytest.raises(CustodyLatticeViolation) as exc_garden_helper:
        check_public_garden_export_allowed(kb.manifest, destination="public_garden")
    assert exc_garden_helper.value.code == "custody_lattice_violation"

    with pytest.raises(CustodyLatticeViolation) as exc_init_garden:
        init_audit_kb("client_garden_bad", service.settings.kbs, specs, allow_public_garden_export=True)
    assert exc_init_garden.value.code == "custody_lattice_violation"

    with pytest.raises(CustodyLatticeViolation) as exc_snap:
        kb.registry.kb_export_snapshot(kb.kb_id, tmp_path / "garden_snap.tar.gz", public_garden=True)
    assert exc_snap.value.code == "custody_lattice_violation"

    compiled = compile_wiki(kb.registry, kb.kb_id)
    assert compiled.public_garden_blocked is True
    with pytest.raises(NoesisError) as exc_wiki:
        export_wiki_bundle(compiled, tmp_path / "wiki_garden", public_garden=True)
    assert exc_wiki.value.code == "custody_lattice_violation"

    with pytest.raises(CustodyLatticeViolation) as exc_service_garden:
        service.kb_manage_corpora("public_garden_export", kb.kb_id)
    assert exc_service_garden.value.code == "custody_lattice_violation"

    with pytest.raises(NoesisError) as exc_service_wiki:
        service.kg_compile_wiki(kb_id=kb.kb_id, output_path=tmp_path / "wiki_out", public_garden=True)
    assert exc_service_wiki.value.code == "custody_lattice_violation"

    # SABOTAGE 3: Cross-KB federation attaching kb_audit_<id> into a public KB MUST fail closed
    service.kb_registry.kb_create(
        {"kb_id": "public_garden_ref", "title": "Public", "custody_class": "public_reference"}
    )
    with pytest.raises(CustodyLatticeViolation) as exc_fed:
        FederatedKbSession(service.kb_registry, "public_garden_ref", attach_kb_ids=[kb.kb_id])
    assert exc_fed.value.code == "custody_lattice_violation"


# ---------------------------------------------------------------------------
# BASANOS-224: spec_claim_crosswalk(kb, symbols)
# ---------------------------------------------------------------------------


def test_basanos_224_sabotage_token_expiry_72h_vs_7_days(tmp_path: Path) -> None:
    """Sabotage gate: RFC/ADR specifies 'tokens expire after 72h' while code sets 86400 * 7."""
    spec_file = tmp_path / "adr_003_tokens.md"
    spec_text = (
        "# ADR-003 Token Lifecycle\n\n"
        "Access and session tokens MUST expire after 72h.\n\n"
        "Maximum batch size MUST NOT exceed 100 items.\n"
    )
    spec_file.write_text(spec_text, encoding="utf-8")

    kb = init_audit_kb("token_audit", tmp_path / "kbs", [spec_file])
    symbols = [
        {
            "symbol_id": "sym_token_expiry",
            "name": "TOKEN_EXPIRY_SECONDS",
            "kind": "const",
            "file": "src/auth/tokens.py",
            "line": 18,
            "value": "86400 * 7",
        },
        {
            "symbol_id": "sym_batch_limit",
            "name": "MAX_BATCH_SIZE",
            "kind": "const",
            "file": "src/api/batch.py",
            "line": 9,
            "value": 250,
        },
        {
            "symbol_id": "sym_unrelated_port",
            "name": "DEFAULT_HTTP_PORT",
            "kind": "const",
            "file": "src/config.py",
            "line": 4,
            "value": 8080,
        },
    ]

    result = spec_claim_crosswalk(kb, symbols)
    assert result["schema"] == SPEC_CROSSWALK_SCHEMA
    assert result["kb_id"] == "kb_audit_token_audit"
    assert result["custody_class"] == "engagement_airgap"
    assert result["mismatch_count"] == 2

    # Verify the exact token expiry discrepancy
    token_mismatches = [m for m in result["mismatches"] if m["symbol_name"] == "TOKEN_EXPIRY_SECONDS"]
    assert len(token_mismatches) == 1
    tm = token_mismatches[0]
    assert tm["status"] == "mismatch"
    assert tm["inv01_verified"] is True
    assert tm["spec_value"] == 72.0
    assert tm["spec_unit"] == "h"
    assert tm["spec_canonical_value"] == 259200.0
    assert tm["code_canonical_value"] == 604800.0
    assert tm["canonical_unit"] == "s"
    assert tm["discrepancy"]["delta"] == 345600.0

    # Exact INV-01 UTF-8 character span check against normalised source document
    norm_body = normalise(spec_text)
    assert tm["doc_sha256"] == sha256(norm_body)
    assert norm_body[tm["start_char"] : tm["end_char"]] == tm["quote"]
    assert sha256(tm["quote"]) == tm["quote_sha256"]
    assert "72h" in tm["quote"]

    # Verify batch size upper-bound mismatch (250 > 100)
    batch_mismatches = [m for m in result["mismatches"] if m["symbol_name"] == "MAX_BATCH_SIZE"]
    assert len(batch_mismatches) == 1
    assert batch_mismatches[0]["comparator"] == "<="

    # Unrelated constant MUST NOT falsely match
    assert all(m["symbol_name"] != "DEFAULT_HTTP_PORT" for m in result["matches"])


def test_basanos_224_aligned_multi_language_expressions_and_tamper_gate(tmp_path: Path) -> None:
    specs = _write_sample_specs(tmp_path / "specs")
    kb = init_audit_kb("polyglot_spec", tmp_path / "kbs", specs)

    aligned_symbols = [
        {
            "name": "SESSION_TOKEN_TTL",
            "file": "src/auth.rs",
            "signature": "pub const SESSION_TOKEN_TTL: Duration = Duration::from_secs(72 * 3600);",
        },
        {
            "name": "MAX_BATCH_SIZE",
            "file": "src/api.py",
            "value": 100,
        },
        {
            "name": "MIN_PASSWORD_LENGTH",
            "file": "src/auth.py",
            "value": 16,
        },
        {
            "name": "PROTOCOL_FEE_BPS",
            "file": "contracts/Pool.sol",
            "value": 30,
        },
        {
            "name": "SPILL_PAYLOAD_LIMIT_BYTES",
            "file": "src/mcp/spill.py",
            "value": 2048,
        },
    ]
    aligned = spec_claim_crosswalk(kb, aligned_symbols)
    assert aligned["mismatch_count"] == 0
    assert aligned["match_count"] >= 5
    assert all(m["status"] == "aligned" for m in aligned["matches"] if m["spec_value"] is not None)

    # Solidity & Python duration mismatch variants
    sol_py_mismatch = spec_claim_crosswalk(
        kb,
        [
            {"name": "TOKEN_EXPIRY", "file": "contracts/Auth.sol", "value": "7 days"},
            {"name": "SESSION_TOKEN_LIFETIME", "file": "src/auth.py", "value": "timedelta(days=7)"},
            {"name": "PROTOCOL_FEE_BPS", "file": "contracts/Pool.sol", "value": 120},
            {"name": "MIN_PASSWORD_LENGTH", "file": "src/auth.py", "value": 8},
            {"name": "SPILL_PAYLOAD_LIMIT_BYTES", "file": "src/mcp/spill.py", "value": 4096},
        ],
    )
    mismatched_names = {m["symbol_name"] for m in sol_py_mismatch["mismatches"]}
    assert {
        "TOKEN_EXPIRY",
        "SESSION_TOKEN_LIFETIME",
        "PROTOCOL_FEE_BPS",
        "MIN_PASSWORD_LENGTH",
        "SPILL_PAYLOAD_LIMIT_BYTES",
    } <= mismatched_names

    # INV-01 tamper sabotage: mutating the captured document on disk MUST fail closed
    first_doc = kb.documents[0]
    capture_file = kb.capture_root / f"{first_doc.doc_sha256}.txt"
    capture_file.write_text("TAMPERED SPEC CONTENT", encoding="utf-8")
    with pytest.raises(NoesisError, match="document_digest_mismatch"):
        spec_claim_crosswalk(kb, [{"name": "TOKEN_EXPIRY_SECONDS", "value": "86400 * 7"}])


# ---------------------------------------------------------------------------
# BASANOS-229: d005_software_security Call-Reachable CVE Triage
# ---------------------------------------------------------------------------


def test_basanos_229_sabotage_cargo_lock_reachable_vs_unreachable_cve(tmp_path: Path) -> None:
    """Sabotage gate: unreachable vulnerable crate function -> unreachable_dep; reachable -> p4_briefing_lead."""
    cargo_lock = """
version = 3

[[package]]
name = "dead-xml"
version = "0.4.2"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "jwt-core"
version = "1.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "patched-tls"
version = "2.5.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
    dependencies = parse_cargo_lock(cargo_lock)
    assert len(dependencies) == 3

    advisories = [
        # Advisory 1: dead-xml@0.4.2 has vulnerable function dead_xml::parse_dtd (NOT called by app)
        {
            "advisory_id": "CVE-2026-1111",
            "source": "OSV",
            "package": "dead-xml",
            "ecosystem": "crates.io",
            "affected_versions": ["<0.5.0"],
            "vulnerable_functions": ["dead_xml::parse_dtd"],
            "severity": "HIGH",
            "cvss_score": 8.1,
            "summary": "XXE in DTD parser",
        },
        # Advisory 2 (OSV + NVD + CISA KEV merged via CVE alias): jwt-core::decode_unchecked IS reachable
        {
            "advisory_id": "RUSTSEC-2026-0042",
            "aliases": ["CVE-2026-2222"],
            "source": "OSV",
            "package": "jwt-core",
            "ecosystem": "crates.io",
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}],
            "vulnerable_functions": ["jwt_core::decode_unchecked"],
            "severity": "HIGH",
            "summary": "Signature bypass in decode_unchecked",
        },
        {
            "advisory_id": "CVE-2026-2222",
            "source": "NVD",
            "package": "jwt-core",
            "ecosystem": "crates.io",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
        },
        {
            "advisory_id": "CVE-2026-2222",
            "source": "CISA_KEV",
            "in_kev": True,
            "kev_due_date": "2026-06-01",
        },
        # Advisory 3: patched-tls is at 2.5.0 >= fixed 2.4.0 -> NOT affected
        {
            "advisory_id": "CVE-2025-9999",
            "source": "OSV",
            "package": "patched-tls",
            "ecosystem": "crates.io",
            "fixed_version": "2.4.0",
            "vulnerable_functions": ["patched_tls::handshake"],
            "severity": "CRITICAL",
        },
    ]

    call_edges = [
        {"caller": "app::main", "callee": "app::router::dispatch", "file": "src/main.rs", "line": 12},
        {"caller": "app::router::dispatch", "callee": "app::auth::verify_bearer", "file": "src/router.rs", "line": 44},
        {
            "caller": "app::auth::verify_bearer",
            "callee": "jwt_core::decode_unchecked",
            "file": "src/auth.rs",
            "line": 71,
        },
        # App calls a SAFE function in dead-xml, NOT parse_dtd
        {"caller": "app::router::dispatch", "callee": "dead_xml::escape_text", "file": "src/router.rs", "line": 58},
        # Dead internal helper inside dead-xml calling parse_dtd MUST NOT create a false entrypoint
        {"caller": "dead_xml::unused_internal", "callee": "dead_xml::parse_dtd"},
        # Patched crate is called, but version is already fixed
        {"caller": "app::main", "callee": "patched_tls::handshake"},
    ]

    report = triage_reachable_cves(dependencies, advisories, call_edges)
    assert report["schema"] == CVE_TRIAGE_SCHEMA
    assert report["pack"] == D005_PACK_ID
    assert report["matched_advisory_count"] == 2
    assert report["not_affected_count"] == 1
    assert report["reachable_count"] == 1
    assert report["unreachable_count"] == 1

    # Reachable vulnerable function promoted to p4_briefing_lead with concrete call chain & merged KEV
    assert len(report["p4_briefing_leads"]) == 1
    lead = report["p4_briefing_leads"][0]
    assert lead["advisory_id"] == "CVE-2026-2222"
    assert "RUSTSEC-2026-0042" in lead["aliases"]
    assert set(lead["sources"]) == {"CISA_KEV", "NVD", "OSV"}
    assert lead["in_kev"] is True
    assert lead["cvss_score"] == 9.8
    assert lead["priority"] == "critical"
    assert lead["disposition"] == "p4_briefing_lead"
    assert lead["reachable"] is True
    assert lead["call_chain"] == [
        "app::main",
        "app::router::dispatch",
        "app::auth::verify_bearer",
        "jwt_core::decode_unchecked",
    ]
    assert lead["hops"] == 3
    assert len(lead["call_chain_edges"]) == 3
    assert lead["call_chain_edges"][2]["file"] == "src/auth.rs"

    # Dead/unreachable vulnerable function downgraded to unreachable_dep
    assert len(report["unreachable_deps"]) == 1
    dead = report["unreachable_deps"][0]
    assert dead["advisory_id"] == "CVE-2026-1111"
    assert dead["package"] == "dead-xml"
    assert dead["disposition"] == "unreachable_dep"
    assert dead["priority"] == "downgraded"
    assert dead["reachable"] is False
    assert dead["call_chain"] == []
    assert dead["hops"] is None

    # Verify Parquet input support for dependencies.parquet and call_edges.parquet
    deps_pq = tmp_path / "dependencies.parquet"
    edges_pq = tmp_path / "call_edges.parquet"
    conn = duckdb.connect(":memory:")
    try:
        conn.execute(
            f"""COPY (
                SELECT 'dead-xml' AS package, '0.4.2' AS version, 'crates.io' AS ecosystem
                UNION ALL
                SELECT 'jwt-core', '1.1.0', 'crates.io'
            ) TO '{deps_pq}' (FORMAT PARQUET)"""
        )
        conn.execute(
            f"""COPY (
                SELECT 'app::main' AS caller, 'jwt_core::decode_unchecked' AS callee
            ) TO '{edges_pq}' (FORMAT PARQUET)"""
        )
    finally:
        conn.close()

    pq_report = triage_reachable_cves(deps_pq, advisories, edges_pq)
    assert pq_report["reachable_count"] == 1
    assert pq_report["unreachable_count"] == 1


# ---------------------------------------------------------------------------
# End-to-End MCP & Service Integration + ADR-0014 Custody Tracing
# ---------------------------------------------------------------------------


def test_adr_0015_mcp_tools_service_and_obs_inv_02_custody(service, tmp_path: Path) -> None:
    specs = _write_sample_specs(tmp_path / "specs")
    recorder = InMemorySpanRecorder()

    async def exercise() -> None:
        async def unwrap(client: Client, payload: dict[str, object]) -> dict[str, object]:
            if payload.get("schema") == "noesis.artifact-v1":
                uri = str(payload["uri"])
                raw_text = (await client.read_resource(uri))[0].text
                return dict(json.loads(raw_text))
            return payload

        async with Client(build(service, background=False, span_exporter=recorder)) as client:
            init_raw = (
                await client.call_tool(
                    "init_audit_kb",
                    {
                        "engagement_id": "mcp_eng_01",
                        "spec_files": [str(p) for p in specs],
                    },
                )
            ).data
            init_res = await unwrap(client, init_raw)
            assert init_res["kb_id"] == "kb_audit_mcp_eng_01"
            assert init_res["custody_class"] == "engagement_airgap"
            assert init_res["live_network"] is False
            assert init_res["document_count"] == 4

            # Sabotage via MCP: live_network=True fails closed with custody_lattice_violation
            with pytest.raises(ToolError, match="custody_lattice_violation"):
                await client.call_tool(
                    "init_audit_kb",
                    {
                        "engagement_id": "mcp_eng_bad_net",
                        "spec_files": [str(specs[0])],
                        "live_network": True,
                    },
                )

            # Sabotage via MCP: public_garden_export fails closed with custody_lattice_violation
            with pytest.raises(ToolError, match="custody_lattice_violation"):
                await client.call_tool(
                    "kb_manage_corpora",
                    {"action": "public_garden_export", "kb_id": "kb_audit_mcp_eng_01"},
                )

            crosswalk_raw = (
                await client.call_tool(
                    "spec_claim_crosswalk",
                    {
                        "kb_id": "kb_audit_mcp_eng_01",
                        "symbols": [
                            {
                                "name": "TOKEN_EXPIRY_SECONDS",
                                "file": "src/auth.py",
                                "line": 7,
                                "value": "86400 * 7",
                            }
                        ],
                    },
                )
            ).data
            crosswalk = await unwrap(client, crosswalk_raw)
            assert int(crosswalk["mismatch_count"]) >= 1
            mismatches = crosswalk["mismatches"]
            assert isinstance(mismatches, list)
            assert mismatches[0]["inv01_verified"] is True

            triage_raw = (
                await client.call_tool(
                    "triage_reachable_cves",
                    {
                        "dependencies": [
                            {"package": "vuln-a", "version": "1.0.0", "ecosystem": "cargo"},
                            {"package": "vuln-b", "version": "1.0.0", "ecosystem": "cargo"},
                        ],
                        "advisories": [
                            {
                                "advisory_id": "CVE-2026-0001",
                                "package": "vuln-a",
                                "ecosystem": "cargo",
                                "affected_versions": ["<2.0.0"],
                                "vulnerable_functions": ["vuln_a::bad_fn"],
                                "severity": "HIGH",
                            },
                            {
                                "advisory_id": "CVE-2026-0002",
                                "package": "vuln-b",
                                "ecosystem": "cargo",
                                "affected_versions": ["<2.0.0"],
                                "vulnerable_functions": ["vuln_b::dead_fn"],
                                "severity": "HIGH",
                            },
                        ],
                        "call_edges": [
                            {"caller": "app::entry", "callee": "vuln_a::bad_fn"},
                        ],
                    },
                )
            ).data
            triage = await unwrap(client, triage_raw)
            assert triage["reachable_count"] == 1
            assert triage["unreachable_count"] == 1
            leads = triage["p4_briefing_leads"]
            dead = triage["unreachable_deps"]
            assert isinstance(leads, list) and leads[0]["advisory_id"] == "CVE-2026-0001"
            assert isinstance(dead, list) and dead[0]["advisory_id"] == "CVE-2026-0002"

    asyncio.run(exercise())

    # ADR-0014 OBS-INV-02 check: init_audit_kb and spec_claim_crosswalk spans MUST be tagged engagement_airgap
    # and blocked from remote OTLP export.
    audit_spans = [
        s
        for s in recorder.spans
        if s.attributes.get("mcp.tool.name") in {"noesis/init_audit_kb", "noesis/spec_claim_crosswalk"}
    ]
    assert len(audit_spans) >= 2
    for span in audit_spans:
        assert span.custody_class == "engagement_airgap"
        assert is_remote_export_allowed(span) is False

    # Per-KB scope authorization check on spec_claim_crosswalk
    with pytest.raises(auth.KbAuthorizationError):
        service.spec_claim_crosswalk(
            "kb_audit_mcp_eng_01",
            [{"name": "TOKEN_EXPIRY_SECONDS", "value": "86400 * 7"}],
            token_scopes=[auth.kb_read_scope("some_other_kb")],
        )
    allowed = service.spec_claim_crosswalk(
        "kb_audit_mcp_eng_01",
        [{"name": "TOKEN_EXPIRY_SECONDS", "value": "86400 * 7"}],
        token_scopes=[auth.kb_read_scope("kb_audit_mcp_eng_01")],
    )
    assert allowed["mismatch_count"] >= 1

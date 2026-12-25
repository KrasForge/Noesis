"""Unit and sabotage tests for ADR-009 Deterministic KB-to-Modulo Markdown Wiki Compiler (#3025 / NOESIS-3303)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import zipfile
from pathlib import Path

import pytest
from fastmcp import Client

from noesis.cli import NOT_IN_ORDER
from noesis.cli import main as cli_main
from noesis.kg import (
    CHORAVP1_MAGIC,
    PACK_V2_SCHEMA,
    WIKI_PAGE_SCHEMA,
    AssertionInput,
    EntityInput,
    EvidenceSpanInput,
    apply_wiki_sync,
    compile_wiki,
    decode_choravp1,
    export_wiki_bundle,
    sync_wiki_against_existing,
)
from noesis.mcp import auth
from noesis.mcp.server import build


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _seed_wiki_kb(
    service,
    kb_id: str = "mev_hooks_2026",
    *,
    custody_class: str = "topical_corpus",
    allow_garden: bool = True,
) -> None:
    rec = service.kb_registry.kb_create(
        {
            "kb_id": kb_id,
            "title": "Uniswap v4 Hooks KB",
            "custody_class": custody_class,
            "policy": {"allow_public_garden_export": allow_garden, "min_independent_origins": 2},
        }
    )
    quote = (
        "PoolManager settles net currency deltas at the end of the unlock callback using EIP-1153 transient storage."
    )
    doc_sha = _sha256(quote)
    (rec.capture_root / f"{doc_sha}.txt").write_text(quote, encoding="utf-8")

    with service.kb_registry.open_store(kb_id) as store:
        store.add_entity(
            EntityInput(
                entity_id="ent_poolmgr",
                entity_kind="software_pkg",
                canonical_name="Uniswap v4 PoolManager",
                decimal_division="005",
                summary_cited="Singleton pool accounting contract for Uniswap v4.",
                cpe_or_purl="pkg:github/uniswap/v4-core@4.0.0",
                recorded_at="2026-01-10T00:00:00Z",
            )
        )
        store.add_entity(
            EntityInput(
                entity_id="ent_eip1153",
                entity_kind="statute",
                canonical_name="EIP-1153 Transient Storage",
                decimal_division="005",
                recorded_at="2026-01-10T00:00:00Z",
            )
        )
        store.add_entity(
            EntityInput(
                entity_id="ent_reentrancy",
                entity_kind="concept",
                canonical_name="Delta Accounting Reentrancy",
                decimal_division="005",
                recorded_at="2026-01-10T00:00:00Z",
            )
        )
        store.add_entity(
            EntityInput(
                entity_id="ent_bench",
                entity_kind="concept",
                canonical_name="v3 Multi-Hop Gas Baseline",
                decimal_division="330",
                recorded_at="2026-01-10T00:00:00Z",
            )
        )
        store.add_alias(
            source_pack="corpus:v4_core",
            raw_identifier="PoolManager.sol",
            entity_id="ent_poolmgr",
            recorded_at="2026-01-10T00:00:00Z",
        )
        store.add_alias(
            source_pack="corpus:v4_core",
            raw_identifier="v4 Singleton PoolManager",
            entity_id="ent_poolmgr",
            recorded_at="2026-01-10T00:00:00Z",
        )

        span = EvidenceSpanInput(
            span_id="sp_pm_1",
            artifact_sha256=doc_sha,
            locator_kind="utf8_char_range",
            start_offset=0,
            end_offset=len(quote),
            quote_sha256=_sha256(quote),
        )
        # Corroborated (2 origins) SUPPORTS assertion with evidence span
        store.add_assertion(
            AssertionInput(
                subject_id="ent_poolmgr",
                predicate="implements_standard",
                object_entity_id="ent_eip1153",
                origin_cluster_id="orig_whitepaper",
                recorded_at="2026-01-11T00:00:00Z",
            ),
            evidence_spans=[span],
        )
        store.add_assertion(
            AssertionInput(
                subject_id="ent_poolmgr",
                predicate="implements_standard",
                object_entity_id="ent_eip1153",
                origin_cluster_id="orig_audit_spearbit",
                recorded_at="2026-01-11T00:00:00Z",
            )
        )
        # Logos-inferred assertion with receipt ID
        store.add_assertion(
            AssertionInput(
                subject_id="ent_poolmgr",
                predicate="known_risk_class",
                object_entity_id="ent_reentrancy",
                origin_cluster_id="orig_logos_rule",
                derivation_kind="LOGOS_INFERRED",
                logos_receipt_id="lg_88a1f",
                recorded_at="2026-01-12T00:00:00Z",
            )
        )
        # Quantitative assertion with unit_ucum & CI (single origin -> ABSTAIN in open gaps!)
        store.add_assertion(
            AssertionInput(
                subject_id="ent_poolmgr",
                predicate="measured_value",
                literal_num=18.5,
                unit_ucum="%",
                ci_lower=15.0,
                ci_upper=22.0,
                sample_size_n=120,
                origin_cluster_id="orig_blog_post",
                recorded_at="2026-01-13T00:00:00Z",
            )
        )
        # Contradicted claim: SUPPORTS + REFUTES collision on ent_poolmgr related_to ent_bench
        store.add_assertion(
            AssertionInput(
                subject_id="ent_poolmgr",
                predicate="related_to",
                object_entity_id="ent_bench",
                stance="SUPPORTS",
                origin_cluster_id="orig_bench_a",
                recorded_at="2026-01-14T00:00:00Z",
            )
        )
        store.add_assertion(
            AssertionInput(
                subject_id="ent_poolmgr",
                predicate="related_to",
                object_entity_id="ent_bench",
                stance="REFUTES",
                origin_cluster_id="orig_bench_b",
                recorded_at="2026-01-14T00:00:00Z",
            )
        )


def test_four_archetypes_and_double_build_byte_identity(service, tmp_path: Path) -> None:
    _seed_wiki_kb(service)

    first = compile_wiki(service.kb_registry, "mev_hooks_2026")
    second = compile_wiki(service.kb_registry, "mev_hooks_2026")

    # Verify all 4 page archetypes exist
    archetypes = {page.archetype for page in first.pages}
    assert archetypes == {"index", "entity_dossier", "cluster_synthesis", "contradictions_ledger"}

    # Check Entity Dossier content contract
    dossier = next(p for p in first.pages if p.title == "Uniswap v4 PoolManager")
    assert f"modulo_schema: {WIKI_PAGE_SCHEMA}" in dossier.content
    assert "kb_id: mev_hooks_2026" in dossier.content
    assert "entity_id: ent_poolmgr" in dossier.content
    assert 'decimal_division: "005"' in dossier.content
    assert 'aliases: ["PoolManager.sol", "v4 Singleton PoolManager"]' in dossier.content
    assert "## Operator Notes & Theses" in dossier.content
    assert '<!-- noesis:managed:start section="facts" sha256="' in dossier.content
    assert "<!-- noesis:managed:end -->" in dossier.content
    assert "[[EIP-1153 Transient Storage]]" in dossier.content
    assert "```noesis-evidence" in dossier.content
    assert "[Inferred via Logos receipt `lg_88a1f`]" in dossier.content
    assert "18.5" in dossier.content

    # Check Wiki Home & MOC
    index_page = next(p for p in first.pages if p.archetype == "index")
    assert "format: CHORAVP1" in index_page.content
    assert "[[Uniswap v4 PoolManager]]" in index_page.content
    assert "[[KB: Uniswap v4 Hooks KB — Contradictions & Abstentions]]" in index_page.content

    # Check Contradictions & Open Gaps Ledger
    ledger_page = next(p for p in first.pages if p.archetype == "contradictions_ledger")
    assert "stance_collision" in ledger_page.content
    assert "single_origin" in ledger_page.content

    # SABOTAGE / DETERMINISM GATE: double-build in two clean directories + zips MUST be 100% byte-identical
    dir_a, dir_b = tmp_path / "build_a", tmp_path / "build_b"
    export_wiki_bundle(first, dir_a, export_format="dir")
    export_wiki_bundle(second, dir_b, export_format="dir")

    files_a = {p.relative_to(dir_a).as_posix(): p.read_bytes() for p in sorted(dir_a.rglob("*")) if p.is_file()}
    files_b = {p.relative_to(dir_b).as_posix(): p.read_bytes() for p in sorted(dir_b.rglob("*")) if p.is_file()}
    assert files_a == files_b

    # Zip & pack-v2 archives are also 100% byte-identical
    zip_a = export_wiki_bundle(first, tmp_path / "wiki_a.zip", export_format="zip")
    zip_b = export_wiki_bundle(second, tmp_path / "wiki_b.zip", export_format="zip")
    assert zip_a["archive_sha256"] == zip_b["archive_sha256"]

    pack_a = export_wiki_bundle(first, tmp_path / "pack_a.zip", export_format="pack-v2")
    pack_b = export_wiki_bundle(second, tmp_path / "pack_b.zip", export_format="pack-v2")
    assert pack_a["archive_sha256"] == pack_b["archive_sha256"]

    with zipfile.ZipFile(tmp_path / "pack_a.zip", "r") as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names
        assert "pack-manifest-v2.json" in names
        assert "mev_hooks_2026.viewport" in names
        pack_manifest = json.loads(zf.read("pack-manifest-v2.json").decode("utf-8"))
        assert pack_manifest["schema"] == PACK_V2_SCHEMA
        assert pack_manifest["policies"]["upgrade"] == "preserve-user-content"
        vp_bytes = zf.read("mev_hooks_2026.viewport")
        assert vp_bytes.startswith(CHORAVP1_MAGIC)
        assert decode_choravp1(vp_bytes)["schema"] == "chora.viewport-v1"


def test_custody_propagation_blocks_public_garden(service) -> None:
    _seed_wiki_kb(service, kb_id="airgap_client", custody_class="engagement_airgap", allow_garden=True)
    _seed_wiki_kb(service, kb_id="private_owner", custody_class="owner_private", allow_garden=True)
    _seed_wiki_kb(service, kb_id="topical_nogarden", custody_class="topical_corpus", allow_garden=False)
    _seed_wiki_kb(service, kb_id="public_open", custody_class="public_reference", allow_garden=True)

    for restricted_id in ("airgap_client", "private_owner", "topical_nogarden"):
        compiled = compile_wiki(service.kb_registry, restricted_id)
        assert compiled.visibility == "private_vault"
        assert compiled.public_garden_blocked is True
        assert compiled.manifest["public_garden_blocked"] is True
        for page in compiled.pages:
            assert page.visibility == "private_vault"
            assert page.public_garden_blocked is True
            assert "visibility: private_vault" in page.content
            assert "public_garden_blocked: true" in page.content

    open_compiled = compile_wiki(service.kb_registry, "public_open")
    assert open_compiled.visibility == "workspace"
    assert open_compiled.public_garden_blocked is False
    for page in open_compiled.pages:
        assert "visibility: workspace" in page.content
        assert "public_garden_blocked: false" in page.content


def test_incremental_sync_preserves_human_edits_and_flags_managed_conflict(service, tmp_path: Path) -> None:
    _seed_wiki_kb(service)
    vault_dir = tmp_path / "modulo_vault"

    # 1. Initial sync creates all pages
    c1 = compile_wiki(service.kb_registry, "mev_hooks_2026")
    plan1 = sync_wiki_against_existing(c1, vault_dir)
    assert plan1["counts"]["create"] == len(c1.pages)
    assert plan1["has_conflicts"] is False
    applied1 = apply_wiki_sync(vault_dir, c1, plan1)
    assert applied1["written_count"] == len(c1.pages)

    # 2. Re-compile unchanged KB -> 0 writes, every page action="unchanged"
    c2 = compile_wiki(service.kb_registry, "mev_hooks_2026")
    plan2 = sync_wiki_against_existing(c2, vault_dir)
    assert plan2["counts"]["unchanged"] == len(c2.pages)
    assert plan2["writes_required"] == 0
    applied2 = apply_wiki_sync(vault_dir, c2, plan2)
    assert applied2["written_count"] == 0

    # 3. Human writes custom prose & [[Links]] in ## Operator Notes & Theses AND custom frontmatter key
    dossier_rel = "entities/Uniswap v4 PoolManager.md"
    dossier_path = vault_dir / dossier_rel
    original = dossier_path.read_text(encoding="utf-8")
    human_note = "Check transient-storage lock interactions for [[Basanos]] `pack-eip7702-v4hooks-v1`."
    edited = original.replace(
        "<!-- Human-owned section: never overwritten by wiki re-compilation -->",
        "<!-- Human-owned section: never overwritten by wiki re-compilation -->\n" + human_note,
    ).replace(
        "modulo_schema: noesis.wiki-page.v1\n",
        "modulo_schema: noesis.wiki-page.v1\noperator_priority: high\n",
    )
    dossier_path.write_text(edited, encoding="utf-8")

    # Upstream KB gains a new assertion on ent_poolmgr
    with service.kb_registry.open_store("mev_hooks_2026") as store:
        store.add_entity(EntityInput("ent_hook", "software_pkg", "beforeSwap Callback", "005"))
        store.add_assertion(
            AssertionInput(
                subject_id="ent_poolmgr",
                predicate="exposes_hook",
                object_entity_id="ent_hook",
                origin_cluster_id="orig_whitepaper",
                recorded_at="2026-01-20T00:00:00Z",
            )
        )
        store.add_assertion(
            AssertionInput(
                subject_id="ent_poolmgr",
                predicate="exposes_hook",
                object_entity_id="ent_hook",
                origin_cluster_id="orig_audit_spearbit",
                recorded_at="2026-01-20T00:00:00Z",
            )
        )

    c3 = compile_wiki(service.kb_registry, "mev_hooks_2026")
    plan3 = sync_wiki_against_existing(c3, vault_dir)
    assert plan3["has_conflicts"] is False
    dossier_item = next(item for item in plan3["items"] if item["rel_path"] == dossier_rel)
    assert dossier_item["action"] == "update"
    apply_wiki_sync(vault_dir, c3, plan3)

    merged_on_disk = dossier_path.read_text(encoding="utf-8")
    # 100% of human prose, manual [[Basanos]] link, and custom frontmatter preserved!
    assert human_note in merged_on_disk
    assert "operator_priority: high" in merged_on_disk
    # New upstream relationship materialized inside managed block!
    assert "[[beforeSwap Callback]]" in merged_on_disk

    # 4. SABOTAGE GATE: Human edits INSIDE the managed block -> MUST trigger action="conflict", NEVER overwrite!
    tampered = merged_on_disk.replace("[[beforeSwap Callback]]", "[[Human Tampered Managed Link]]")
    dossier_path.write_text(tampered, encoding="utf-8")

    c4 = compile_wiki(service.kb_registry, "mev_hooks_2026")
    plan4 = sync_wiki_against_existing(c4, vault_dir)
    assert plan4["has_conflicts"] is True
    assert plan4["counts"]["conflict"] == 1
    conflict_item = next(item for item in plan4["items"] if item["rel_path"] == dossier_rel)
    assert conflict_item["action"] == "conflict"
    assert len(conflict_item["conflicts"]) == 1
    assert any("Human Tampered Managed Link" in line for line in conflict_item["conflicts"][0]["diff"])

    applied4 = apply_wiki_sync(vault_dir, c4, plan4)
    assert dossier_rel in applied4["conflicts"]
    # File on disk was NOT silently overwritten!
    assert "[[Human Tampered Managed Link]]" in dossier_path.read_text(encoding="utf-8")


def test_filtered_compile_mcp_tool_and_cli_kb_commands(service, tmp_path: Path, monkeypatch, capsys) -> None:
    _seed_wiki_kb(service, kb_id="mev_hooks_2026", custody_class="engagement_airgap")

    # Filtered by decimal_division="330" only includes ent_bench
    div_only = service.kg_compile_wiki(kb_id="mev_hooks_2026", decimal_division="330")
    dossier_titles = [p["title"] for p in div_only["pages"] if p["archetype"] == "entity_dossier"]
    assert dossier_titles == ["v3 Multi-Hop Gas Baseline"]

    # Cross-KB scope check on kg_compile_wiki
    with pytest.raises(auth.KbAuthorizationError):
        service.kg_compile_wiki(kb_id="mev_hooks_2026", token_scopes=["noesis:kb:other_kb:read"])

    # MCP tool kg_compile_wiki works cleanly over FastMCP
    async def call_mcp() -> None:
        async with Client(build(service, background=False)) as client:
            res = (await client.call_tool("kg_compile_wiki", {"kb_id": "mev_hooks_2026"})).data
            summary = res["summary"] if res.get("schema") == "noesis.artifact-v1" else res
            assert summary["kb_id"] == "mev_hooks_2026"
            assert summary["page_count"] >= 4

    asyncio.run(call_mcp())

    # CLI end-to-end: noesis kb create / list / status / export / verify / compile-wiki
    cli_home = tmp_path / "cli_home"
    monkeypatch.setenv("NOESIS_HOME", str(cli_home))

    assert (
        cli_main(
            [
                "--home",
                str(cli_home),
                "kb",
                "create",
                "cli_kb",
                "--title",
                "CLI KB",
                "--custody-class",
                "topical_corpus",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert cli_main(["--home", str(cli_home), "kb", "list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["count"] == 1 and listed["kbs"][0]["kb_id"] == "cli_kb"

    assert cli_main(["--home", str(cli_home), "kb", "status", "cli_kb"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["kb_id"] == "cli_kb"

    snap_out = tmp_path / "cli_kb.tar.gz"
    assert cli_main(["--home", str(cli_home), "kb", "export", "cli_kb", "--output", str(snap_out)]) == 0
    capsys.readouterr()
    assert snap_out.is_file()

    assert cli_main(["--home", str(cli_home), "kb", "verify", "cli_kb"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert cli_main(["--home", str(cli_home), "kb", "verify", str(snap_out)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    pack_out = tmp_path / "cli_wiki_pack.zip"
    assert (
        cli_main(
            ["--home", str(cli_home), "kb", "compile-wiki", "cli_kb", "--format", "pack-v2", "--output", str(pack_out)]
        )
        == 0
    )
    compiled_out = json.loads(capsys.readouterr().out)
    assert compiled_out["export"]["format"] == "pack-v2"
    assert pack_out.is_file()

    # Sync CLI with conflict returns NOT_IN_ORDER (exit code 3)
    wiki_dir = tmp_path / "cli_wiki_dir"
    assert cli_main(["--home", str(cli_home), "kb", "compile-wiki", "cli_kb", "--output", str(wiki_dir), "--sync"]) == 0
    capsys.readouterr()
    index_md = next(wiki_dir.glob("KB*.md"))
    index_md.write_text(index_md.read_text(encoding="utf-8").replace("cli_kb", "TAMPERED_ID"), encoding="utf-8")
    assert (
        cli_main(["--home", str(cli_home), "kb", "compile-wiki", "cli_kb", "--output", str(wiki_dir), "--sync"])
        == NOT_IN_ORDER
    )
    capsys.readouterr()

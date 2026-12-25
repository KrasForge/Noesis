"""Unit and sabotage tests for ADR-009 Multi-KB Registry, KG Schema & Custody-Lattice Federation (#3023 / NOESIS-3301)."""

from __future__ import annotations

import hashlib
import io
import shutil
import stat
import tarfile
from pathlib import Path

import pytest

from noesis.errors import NoesisError
from noesis.kg import (
    CUSTODY_CLASSES,
    MANIFEST_SCHEMA,
    AssertionInput,
    CustodyLatticeViolation,
    EntityInput,
    EvidenceSpanInput,
    FederatedKbSession,
    ImmutableAssertionError,
    KbRegistry,
    check_attach_allowed,
    parse_kb_manifest,
)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_custody_classes_and_automatic_policy_enforcement(tmp_path: Path) -> None:
    registry = KbRegistry(tmp_path / "kbs")
    assert CUSTODY_CLASSES == ("public_reference", "topical_corpus", "engagement_airgap", "owner_private")

    pub = registry.kb_create(
        {
            "schema": MANIFEST_SCHEMA,
            "kb_id": "main",
            "title": "Public Reference KB",
            "custody_class": "public_reference",
            "policy": {"allow_public_garden_export": True, "allow_live_network": True},
        }
    )
    assert pub.manifest.policy.allow_public_garden_export is True
    assert pub.db_path.is_file()
    assert pub.capture_root.is_dir()

    airgap = registry.kb_create(
        {
            "kb_id": "client_audit_x",
            "title": "Client Security Audit X",
            "custody_class": "engagement_airgap",
            "policy": {"allow_public_garden_export": True, "allow_live_network": True},
        }
    )
    # Automatic fail-closed overrides for engagement_airgap
    assert airgap.manifest.policy.allow_public_garden_export is False
    assert airgap.manifest.policy.allow_live_network is False
    assert (stat.S_IMODE(airgap.db_path.stat().st_mode) & 0o077) == 0

    private = registry.kb_create(
        {
            "kb_id": "personal_vault",
            "title": "Personal Private Archive",
            "custody_class": "owner_private",
            "policy": {"allow_public_garden_export": True},
        }
    )
    assert private.manifest.policy.allow_public_garden_export is False
    assert (stat.S_IMODE(private.db_path.stat().st_mode) & 0o077) == 0

    listed = registry.kb_list()
    assert [item["kb_id"] for item in listed] == ["client_audit_x", "main", "personal_vault"]

    # Round-trip kb.toml
    reparsed = parse_kb_manifest(airgap.manifest_path)
    assert reparsed == airgap.manifest
    assert reparsed.sha256() == airgap.manifest.sha256()


def test_schema_validation_and_append_only_sabotage(tmp_path: Path) -> None:
    registry = KbRegistry(tmp_path / "kbs")
    registry.kb_create({"kb_id": "research_a", "title": "Research A", "custody_class": "topical_corpus"})

    with registry.open_store("research_a") as store:
        store.add_entity(
            EntityInput(
                entity_id="ent_acme",
                entity_kind="organization",
                canonical_name="Acme Holdings Ltd",
                decimal_division="380",
                lei="5493001KJTIIGC8Y1R12",
            )
        )
        store.add_entity(
            EntityInput(
                entity_id="ent_berlin",
                entity_kind="location",
                canonical_name="Berlin",
                decimal_division="910",
                wikidata_qid="Q64",
            )
        )
        store.add_entity(
            EntityInput(
                entity_id="ent_munich",
                entity_kind="location",
                canonical_name="Munich",
                decimal_division="910",
                wikidata_qid="Q1726",
            )
        )
        store.add_alias(
            source_pack="d380_commerce_transport",
            raw_identifier="ACME HOLDINGS",
            entity_id="ent_acme",
            confidence=0.98,
            receipt_or_card_id="snap_001",
        )

        # Reject unknown predicate
        with pytest.raises(NoesisError, match="unknown_predicate"):
            store.add_assertion(
                AssertionInput(
                    subject_id="ent_acme",
                    predicate="invented_unregistered_predicate",
                    object_entity_id="ent_berlin",
                    origin_cluster_id="orig_1",
                )
            )

        # Reject numeric literal without UCUM unit
        with pytest.raises(NoesisError, match="missing_unit"):
            store.add_assertion(
                AssertionInput(
                    subject_id="ent_acme",
                    predicate="reported_metric",
                    literal_num=42.5,
                    origin_cluster_id="orig_1",
                )
            )

        # Reject LOGOS_INFERRED without receipt
        with pytest.raises(NoesisError, match="invalid_assertion"):
            store.add_assertion(
                AssertionInput(
                    subject_id="ent_acme",
                    predicate="controls",
                    object_entity_id="ent_berlin",
                    derivation_kind="LOGOS_INFERRED",
                    origin_cluster_id="orig_1",
                )
            )

        quote = "Acme Holdings Ltd is headquartered in Berlin."
        span = EvidenceSpanInput(
            span_id="sp_1",
            artifact_sha256=_sha256("doc1"),
            locator_kind="utf8_char_range",
            start_offset=0,
            end_offset=len(quote),
            quote_sha256=_sha256(quote),
        )
        a1 = store.add_assertion(
            AssertionInput(
                subject_id="ent_acme",
                predicate="headquartered_in",
                object_entity_id="ent_berlin",
                origin_cluster_id="orig_filing_1",
                valid_from="2020-01-01T00:00:00Z",
                recorded_at="2024-01-01T00:00:00Z",
            ),
            evidence_spans=[span],
        )

        # SABOTAGE GATE: every direct SQL mutation/deletion on kg_assertions or kg_evidence_spans MUST fail closed
        forbidden_statements = [
            f"UPDATE kg_assertions SET stance = 'REFUTES' WHERE assertion_id = '{a1}'",
            f"DELETE FROM kg_assertions WHERE assertion_id = '{a1}'",
            "TRUNCATE TABLE kg_assertions",
            "DROP TABLE kg_assertions",
            "ALTER TABLE kg_assertions ADD COLUMN hacked VARCHAR",
            "/* sneaky */ update main.kg_assertions set origin_cluster_id = 'evil'",
            "WITH x AS (SELECT 1) DELETE FROM kg_assertions",
            "INSERT OR REPLACE INTO kg_assertions SELECT * FROM kg_assertions",
            f"DELETE FROM kg_evidence_spans WHERE assertion_id = '{a1}'",
            f"UPDATE kg_evidence_spans SET quote_sha256 = '{'0' * 64}'",
        ]
        for bad_sql in forbidden_statements:
            with pytest.raises(ImmutableAssertionError) as exc:
                store.execute(bad_sql)
            assert exc.value.code == "immutable_assertion_error"

        # Audited supersession appends a new row and stamps superseded_at + superseded_by on prior row
        result = store.supersede_assertion(
            a1,
            AssertionInput(
                subject_id="ent_acme",
                predicate="headquartered_in",
                object_entity_id="ent_munich",
                origin_cluster_id="orig_filing_2",
                valid_from="2025-01-01T00:00:00Z",
                recorded_at="2025-02-01T00:00:00Z",
            ),
            superseded_at="2025-02-01T00:00:00Z",
        )
        assert result["prior_assertion_id"] == a1
        new_id = result["superseded_by"]
        assert new_id != a1

        # Both rows exist (append-only history preserved)
        counts = store.counts()
        assert counts["assertions"] == 2
        assert counts["active_assertions"] == 1
        assert counts["superseded_assertions"] == 1

        prior_row = store.fetchone(
            "SELECT superseded_at, superseded_by FROM kg_assertions WHERE assertion_id = ?",
            [a1],
        )
        assert prior_row is not None and prior_row[0] is not None and prior_row[1] == new_id

        # Cannot supersede the same assertion twice
        with pytest.raises(NoesisError, match="already_superseded"):
            store.supersede_assertion(
                a1,
                AssertionInput(
                    subject_id="ent_acme",
                    predicate="headquartered_in",
                    object_entity_id="ent_berlin",
                    origin_cluster_id="orig_filing_3",
                ),
            )

    status = registry.kb_status("research_a")
    assert status["counts"]["active_assertions"] == 1
    assert status["counts"]["superseded_assertions"] == 1
    verified = registry.kb_verify("research_a")
    assert verified["ok"] is True, verified


def test_custody_lattice_federation_and_sabotage(tmp_path: Path) -> None:
    registry = KbRegistry(tmp_path / "kbs")
    pub = registry.kb_create({"kb_id": "main", "title": "Global Ref", "custody_class": "public_reference"})
    topical = registry.kb_create(
        {
            "kb_id": "mev_hooks",
            "title": "MEV Hooks",
            "custody_class": "topical_corpus",
            "federation": {"attach_readonly_kbs": ["main"]},
        }
    )
    airgap_a = registry.kb_create(
        {
            "kb_id": "audit_alpha",
            "title": "Audit Alpha",
            "custody_class": "engagement_airgap",
            "federation": {"attach_readonly_kbs": ["main"]},
        }
    )
    airgap_b = registry.kb_create({"kb_id": "audit_beta", "title": "Audit Beta", "custody_class": "engagement_airgap"})
    priv_a = registry.kb_create(
        {
            "kb_id": "my_private",
            "title": "Owner Private",
            "custody_class": "owner_private",
            "federation": {"attach_readonly_kbs": ["main"]},
        }
    )

    with registry.open_store("main") as s_pub:
        s_pub.add_entity(
            EntityInput(
                entity_id="qid:Q156578",
                entity_kind="organization",
                canonical_name="Ethereum Foundation",
                decimal_division="005",
                wikidata_qid="Q156578",
            )
        )
    with registry.open_store("audit_alpha") as s_air:
        s_air.add_entity(
            EntityInput(
                entity_id="ent_client_vault",
                entity_kind="software_pkg",
                canonical_name="Client Vault Contract",
                decimal_division="005",
            )
        )

    # ALLOWED: public_reference attached READ_ONLY into topical_corpus, engagement_airgap, owner_private
    for host_id in ("mev_hooks", "audit_alpha", "my_private"):
        with FederatedKbSession(registry, host_id) as session:
            assert [a.kb_id for a in session.attached] == ["main"]
            resolved = session.resolve_entities("Q156578")
            assert len(resolved) == 1
            assert resolved[0]["kb_id"] == "main"
            assert resolved[0]["canonical_name"] == "Ethereum Foundation"

    # SABOTAGE GATE: engagement_airgap & owner_private CANNOT be attached into any other KB
    forbidden_pairs = [
        ("main", "audit_alpha"),  # engagement_airgap -> public_reference
        ("mev_hooks", "audit_alpha"),  # engagement_airgap -> topical_corpus
        ("audit_beta", "audit_alpha"),  # engagement_airgap -> different engagement_airgap
        ("my_private", "audit_alpha"),  # engagement_airgap -> owner_private
        ("main", "my_private"),  # owner_private -> public_reference
        ("mev_hooks", "my_private"),  # owner_private -> topical_corpus
        ("audit_alpha", "my_private"),  # owner_private -> engagement_airgap
        ("main", "mev_hooks"),  # topical_corpus -> public_reference
    ]
    for host_id, target_id in forbidden_pairs:
        with pytest.raises(CustodyLatticeViolation) as exc:
            FederatedKbSession(registry, host_id, attach_kb_ids=[target_id])
        assert exc.value.code == "custody_lattice_violation"

    # Direct lattice helper check
    check_attach_allowed(topical.manifest, pub.manifest)
    check_attach_allowed(airgap_a.manifest, pub.manifest)
    check_attach_allowed(priv_a.manifest, pub.manifest)
    with pytest.raises(CustodyLatticeViolation):
        check_attach_allowed(pub.manifest, airgap_b.manifest)


def test_snapshot_export_verify_and_tamper_sabotage(tmp_path: Path) -> None:
    registry = KbRegistry(tmp_path / "kbs")
    rec = registry.kb_create({"kb_id": "corpus_1", "title": "Corpus One", "custody_class": "topical_corpus"})
    (rec.capture_root / "doc1.txt").write_text("captured evidence payload\n", encoding="utf-8")

    priv = registry.kb_create({"kb_id": "priv_1", "title": "Private One", "custody_class": "owner_private"})
    assert priv.manifest.custody_class == "owner_private"

    # owner_private export fails closed without include_private=True
    with pytest.raises(NoesisError, match="private_export_blocked"):
        registry.kb_export_snapshot("priv_1", tmp_path / "priv_1.tar.gz")
    exported_priv = registry.kb_export_snapshot("priv_1", tmp_path / "priv_1.tar.gz", include_private=True)
    assert registry.kb_verify(Path(exported_priv["output"]))["ok"] is True

    # .tar.gz export & verify
    gz_path = tmp_path / "corpus_1.tar.gz"
    exported = registry.kb_export_snapshot("corpus_1", gz_path)
    assert exported["file_count"] == 3
    report = registry.kb_verify(gz_path)
    assert report["ok"] is True, report

    # Tamper with an archived capture file -> kb_verify MUST detect SHA-256 mismatch
    tampered_path = tmp_path / "corpus_1_tampered.tar.gz"
    with tarfile.open(gz_path, "r:gz") as src, tarfile.open(tampered_path, "w:gz") as dst:
        for member in src.getmembers():
            extracted = src.extractfile(member)
            assert extracted is not None
            data = extracted.read()
            if member.name == "capture/doc1.txt":
                data = b"tampered evidence payload\n"
            info = tarfile.TarInfo(name=member.name)
            info.size = len(data)
            dst.addfile(info, io.BytesIO(data))
    tampered_report = registry.kb_verify(tampered_path)
    assert tampered_report["ok"] is False
    assert any("sha256 mismatch" in err for err in tampered_report["errors"])

    # Also test .tar.zst when zstd CLI is available
    if shutil.which("zstd") is not None:
        zst_path = tmp_path / "corpus_1.tar.zst"
        registry.kb_export_snapshot("corpus_1", zst_path)
        assert registry.kb_verify(zst_path)["ok"] is True

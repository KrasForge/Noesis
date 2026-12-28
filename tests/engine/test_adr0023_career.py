"""ADR-0023: the career dossier, employer conflicts (SAB-CAREER-02) and the grounding gate (SAB-CAREER-01)."""

from __future__ import annotations

import copy
import json
import stat

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from noesis.errors import NoesisError
from noesis.kg import career
from noesis.kg.airgap_registry import (
    AirgapAuditScopeRegistry,
    EngagementAirgapBloom,
    check_airgap_exclusion,
    export_engagement_airgap_bloom,
    hash_scope_identifier,
)
from noesis.kg.publish_gate import BROKEN_PROVENANCE_SPAN, verify_epistemic_publish_receipt
from noesis.kg.registry import KbRegistry

NOTE = """# Architekt für Systeme

Organisation: KrasForge
Title: Systems & Formal Verification Architect
Von 2025-01 bis heute (present)

Architected a formal verification kernel that integrates Z3, Lean 4 and Soufflé Datalog across 13 repositories.

2 years of Kubernetes operations with eBPF network policies.
"""
KEY = ed25519.Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)


def note(body=NOTE, **changes):
    return {"note_id": "n1", "kind": "career.role", "body": body, "custody_class": "owner_private", "tlp": "TLP:AMBER"} | changes


@pytest.fixture
def kb(tmp_path):
    registry = KbRegistry(tmp_path / "kbs")
    digest = career.import_dossier(registry, [note()])["documents"][0]["doc_sha256"]
    return registry.kb_get(career.DOSSIER_KB), digest


def span(digest, quote, body=NOTE):
    raw, wanted = body.encode(), quote.encode()
    start = raw.index(wanted)
    return {"kb_id": career.DOSSIER_KB, "doc_sha256": digest, "byte_start": start, "byte_end": start + len(wanted)}


KERNEL = "Architected a formal verification kernel that integrates Z3, Lean 4 and Soufflé Datalog across 13 repositories."
OPS = "2 years of Kubernetes operations with eBPF network policies."


def bundle(digest, text="Architected a verification kernel integrating Z3 and Lean 4 across 13 repositories.", quote=KERNEL):
    return {
        "schema": career.BUNDLE_SCHEMA,
        "custody_class": "owner_private",
        "tailored_cv_sections": [
            {
                "section": "experience",
                "organization": "KrasForge",
                "title": "Systems & Formal Verification Architect",
                "date_range": {"start": "2025-01", "end": "Present"},
                "bullets": [{"claim_id": "cv-b01", "text": text, "evidence_spans": [span(digest, quote)]}],
            }
        ],
        "cover_letter": {"paragraphs": [{"claim_id": "cl-p01", "text": "Verification is my focus.", "evidence_spans": [span(digest, KERNEL)]}]},
        "screening_answers": [
            {"field_key": "eu", "answer_value": "Yes", "source": career.DOSSIER_KB, "evidence_doc_sha256": digest}
        ],
    }


def judge(kb, value):
    receipt = career.verify_career_bundle(kb, value, signing_key=KEY)
    assert verify_epistemic_publish_receipt(receipt | {"schema": "x"}) is False
    return receipt


def test_a_grounded_bundle_is_approved_and_signed_for_exactly_this_bundle(kb):
    record, digest = kb
    value = bundle(digest)
    receipt = judge(record, value)
    assert receipt["approved"], receipt["violations"]
    assert receipt["claim_ids"] == ["cv-b01", "cl-p01"] and receipt["answers_for_review"] == ["eu"]
    assert receipt["bundle_sha256"] == career.bundle_sha256(json.loads(json.dumps(value)))
    public = serialization.load_pem_public_key(receipt["signature"]["public_key_pem"].encode())
    assert public.public_bytes_raw() == KEY.public_key().public_bytes_raw()


@pytest.mark.parametrize(
    "claim",
    [
        "5 years Kubernetes CNI kernel eBPF production experience",  # SAB-CAREER-01, word for word
        "Five years of Kubernetes operations",
        "A decade of Kubernetes operations",
        "2 teams of Kubernetes operations",  # the number is there, but it counts years
        "2 years of Kubernetes operations at Google",
        "Led 2 years of Kubernetes operations",
        "Expert in Kubernetes operations",
        "2 years of Kubernetes operations, 99.99% uptime",
        "Kubernetes 7 operations",
    ],
)
def test_sab_career_01_what_the_source_does_not_say_is_refused(kb, claim):
    record, digest = kb
    receipt = judge(record, bundle(digest, claim, OPS))
    assert not receipt["approved"] and receipt["error_code"] == career.UNSUPPORTED_CLAIM_SPAN
    assert {v["claim_id"] for v in receipt["violations"]} == {"cv-b01"}


@pytest.mark.parametrize("claim", ["Kubernetes operations with eBPF policies", "Two years of Kubernetes operations", "Network policies for 2 years"])
def test_a_shorter_wording_passes(kb, claim):
    record, digest = kb
    receipt = judge(record, bundle(digest, claim, OPS))
    assert receipt["approved"], receipt["violations"]


def test_versions_and_the_first_person_are_no_new_facts(kb):
    record, digest = kb
    assert judge(record, bundle(digest, "Kernels with Lean 4 are what I build."))["approved"]
    for claim in ("Kernels with Lean 5 are what I build.", "I ran 4 teams with Lean 4 kernels."):
        assert not judge(record, bundle(digest, claim))["approved"], claim


def test_spans_that_are_not_there_are_refused(kb):
    record, digest = kb
    raw = NOTE.encode()
    inside = raw.index("é".encode()) + 1  # in the middle of a character
    good = bundle(digest)
    for change in (
        {"byte_end": len(raw) + 1},
        {"byte_start": 5, "byte_end": 5},
        {"byte_start": True},
        {"doc_sha256": "0" * 64},
        {"doc_sha256": "../../../etc/passwd"},
        {"kb_id": "kb_other"},
        {"byte_start": inside},
    ):
        value = copy.deepcopy(good)
        value["tailored_cv_sections"][0]["bullets"][0]["evidence_spans"][0] |= change
        receipt = judge(record, value)
        assert receipt["error_code"] == BROKEN_PROVENANCE_SPAN, change
    value = copy.deepcopy(good)
    value["tailored_cv_sections"][0]["bullets"][0]["evidence_spans"] = []
    assert judge(record, value)["error_code"] == BROKEN_PROVENANCE_SPAN
    value = copy.deepcopy(good)
    value["cover_letter"]["paragraphs"][0]["claim_id"] = "cv-b01"
    assert not judge(record, value)["approved"]


@pytest.mark.parametrize(
    "change",
    [
        {"title": "Chief Architect"},
        {"organization": "Acme"},
        {"date_range": {"start": "2021-01", "end": "Present"}},
        {"date_range": {"start": "2025-01", "end": "2026-03"}},
        {"date_range": {"start": "long ago"}},
    ],
)
def test_title_organisation_and_dates_need_a_source_too(kb, change):
    record, digest = kb
    value = bundle(digest)
    value["tailored_cv_sections"][0] |= change
    receipt = judge(record, value)
    assert receipt["error_code"] == career.UNSUPPORTED_CLAIM_SPAN and receipt["violations"][0]["claim_id"] == "section[0]"


def test_screening_answers(kb):
    record, digest = kb
    value = bundle(digest)
    value["screening_answers"].append({"field_key": "k8s", "answer_value": "7 years", "source": career.DOSSIER_KB, "evidence_doc_sha256": digest})
    receipt = judge(record, value)
    assert [v["claim_id"] for v in receipt["violations"]] == ["k8s"]
    value["screening_answers"][1] |= {"answer_value": "2 years", "source": "a guess"}
    assert judge(record, value)["error_code"] == BROKEN_PROVENANCE_SPAN


def test_incomplete_bundles_and_missing_keys_stop(kb, tmp_path):
    record, digest = kb
    with pytest.raises(NoesisError, match="owner_private"):
        career.verify_career_bundle(record, bundle(digest) | {"custody_class": "public_reference"}, signing_key=KEY)
    with pytest.raises(NoesisError, match="not complete"):
        career.verify_career_bundle(record, {"schema": career.BUNDLE_SCHEMA, "custody_class": "owner_private"}, signing_key=KEY)
    with pytest.raises(NoesisError, match="NOESIS_PUBLISH_GATE_KEY"):
        career.load_key(None)
    (tmp_path / "bad.pem").write_text("no key")
    with pytest.raises(NoesisError, match="no readable PEM"):
        career.load_key(tmp_path / "bad.pem")


@pytest.mark.parametrize(
    "change",
    [{"tlp": "TLP:RED"}, {"custody_class": "personal_vault"}, {"tlp": None}, {"custody_class": None}, {"custody_class": "engagement_airgap"}],
)
def test_sab_career_02_a_vault_note_never_reaches_the_dossier(tmp_path, change):
    registry = KbRegistry(tmp_path / "kbs")
    with pytest.raises(NoesisError) as refused:
        career.import_dossier(registry, [note(), note("Minimum salary 150000 EUR", **change)])
    assert refused.value.code == "CUSTODY_EGRESS_DENIED"
    assert not (tmp_path / "kbs").exists()  # not even the good note of the same call


def test_the_dossier_is_private_and_takes_the_same_note_once(tmp_path):
    registry = KbRegistry(tmp_path / "kbs")
    first = career.import_dossier(registry, [note()])["documents"][0]
    again = career.import_dossier(registry, [note()])["documents"][0]
    assert (first["new"], again["new"], first["doc_sha256"]) == (True, False, again["doc_sha256"])
    record = registry.kb_get(career.DOSSIER_KB)
    assert record.manifest.custody_class == "owner_private" and not record.manifest.policy.allow_public_garden_export
    assert stat.S_IMODE((record.capture_root / f"{first['doc_sha256']}.txt").stat().st_mode) == 0o600


def bloom(tmp_path, *employers, **scope):
    registry = AirgapAuditScopeRegistry(tmp_path / "registry.json")
    registry.register_audit_scope("helios", employers=employers, **scope)
    path = tmp_path / "engagement_airgap.bloom"
    export_engagement_airgap_bloom(registry, path)
    return path


@pytest.mark.parametrize(
    "vacancy",
    [
        {"employer": "Helios Client GmbH"},
        {"employer": "HELIOS CLIENT"},
        {"employer": "Something", "employer_domain": "https://careers.helios-client.example/jobs/1"},
        {"employer": "Something", "employer_d000_id": "d000:org:Q109283741"},
        {"employer": "Something", "wikidata_qid": "Q109283741"},
    ],
)
def test_sab_career_02_a_client_under_nda_is_blocked_however_it_is_named(tmp_path, vacancy):
    path = bloom(tmp_path, "Helios Client AG", "helios-client.example", "Q109283741")
    found = career.check_employer_conflict(path, {"vacancy_id": "v", **vacancy})
    assert (found["allowed"], found["reason_code"], found["reason"]) == (False, career.CUSTODY_CONFLICT_EMPLOYER_BLOCKED, "client_under_nda")
    assert "helios" not in json.dumps(found).lower() and b"helios" not in path.read_bytes().lower()


def test_an_employer_is_only_allowed_if_that_can_be_known(tmp_path):
    path = bloom(tmp_path, "Helios Client AG")
    assert career.check_employer_conflict(path, {"employer": "Acme"})["allowed"]
    reasons = [
        career.check_employer_conflict(source, vacancy)["reason"]
        for source, vacancy in (
            (tmp_path / "missing", {"employer": "Acme"}),
            (None, {"employer": "Acme"}),
            (path, {"apply_url": "https://jobs.lever.co/x"}),  # the address of the board is not the employer
            (bloom(tmp_path / "..", repo_remotes=["github.com/a/b"]) if False else {"schema": "broken"}, {"employer": "Acme"}),
        )
    ]
    assert reasons == ["client_list_unreadable", "client_list_unreadable", "employer_unknown", "client_list_unreadable"]


def test_a_list_from_before_clients_were_registered_does_not_clear_anybody(tmp_path):
    path = bloom(tmp_path, repo_remotes=["github.com/helios/vault"])
    stored = json.loads(path.read_text())
    assert "employer" not in stored["kind_counts"]  # the artifact is what it was before this kind existed
    assert EngagementAirgapBloom.from_dict(stored).kind_counts["employer"] == 0
    assert career.check_employer_conflict(path, {"employer": "Acme"})["reason"] == "clients_not_registered"
    # The older question, about a contract, still gets the older answer.
    assert check_airgap_exclusion(path, {"repo_remote": "github.com/acme/x"})["allowed"]


def test_forms_of_an_employer():
    def same(*names):
        return len({hash_scope_identifier("employer", n) for n in names}) == 1

    assert same("Acme GmbH & Co. KG", "acme", "ACME Inc.")
    assert same("https://jobs.acme.co.uk/x", "acme.co.uk", "www.acme.co.uk")
    assert same("https://ror.org/03yrm5c26", "03yrm5c26")
    assert not same("Acme", "Acme Labs") and not same("a.co.uk", "b.co.uk")


def test_ranking_prefers_what_the_dossier_covers(kb, monkeypatch):
    monkeypatch.setenv("NOESIS_EMBEDDINGS_API_PROVIDER", "hashing")
    record, _ = kb
    vacancies = [
        {"vacancy_id": "sales", "title": "Account Executive", "description": "Sell advertising to retail customers in Spain."},
        {"vacancy_id": "proofs", "title": "Verification Engineer", "description": "Formal verification with Z3, Lean 4 and Datalog."},
    ]
    found = career.rank_vacancies(record, vacancies)["vacancies"]
    assert [v["vacancy_id"] for v in found] == ["proofs", "sales"]
    assert found[0]["fit_score"] > found[1]["fit_score"] and found[0]["skill_coverage_ratio"] == 1
    assert career.rank_vacancies(record, vacancies, most=1)["vacancies"] == found[:1]
    assert career.rank_vacancies(record, [])["vacancies"] == []


def test_the_tools_are_offered_and_marked_private(tmp_path):
    import asyncio

    from fastmcp import Client

    from noesis.mcp.server import build
    from noesis.service import Service
    from noesis.settings import Settings

    settings = Settings(home=tmp_path, packs=tmp_path, metron=tmp_path, cold=tmp_path)

    async def names():
        async with Client(build(Service(settings), background=False)) as client:
            return {t.name for t in await client.list_tools()}

    assert {"import_career_dossier", "check_employer_conflict", "verify_career_bundle", "rank_vacancies"} <= asyncio.run(names())

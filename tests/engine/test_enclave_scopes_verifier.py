"""Regression tests for enclave namespace:* scopes, custody mapping, redaction, and offline export verification.

Covers WBS 1.3 (NOESIS-3205) / change ``enclave-scopes-verifier``:
- enclave-scopes-verifier/REQ-012
- enclave-scopes-verifier/REQ-013
- enclave-scopes-verifier/REQ-014
- enclave-scopes-verifier/REQ-015
- enclave-scopes-verifier/REQ-016
"""

from __future__ import annotations

import copy
import json
import socket
import urllib.request
from pathlib import Path

import pytest

from noesis.control import (
    EXPORT_CONTRACT,
    EXPORT_VERIFICATION_CONTRACT,
    Control,
    IntakeAuthorizationError,
    command_intake_mode,
    export_intake_mode,
    export_modulo_intake_handoff,
    inspect_intake_mode,
    list_intake_modes,
    start_intake_mode,
    verify_intake_mode_export,
)
from noesis.control.intake import _export_sha256
from noesis.mcp import auth, tracing
from src.kb.intake_modes import _hash as kb_hash
from src.kb.intake_modes import verify_export as kb_verify_export


def _span_with_custody(custody: str) -> tracing.SpanRecord:
    return tracing.SpanRecord(
        trace_id="1" * 32,
        span_id="2" * 16,
        parent_span_id=None,
        name="tools/call test",
        kind="SERVER",
        start_time_ns=100,
        end_time_ns=200,
        status="OK",
        status_message=None,
        attributes={
            "mcp.method": "tools/call",
            "mcp.tool.name": "test",
            "mcp.tool.outcome": "ok",
            "mcp.tool.args_sha256": "a" * 64,
            "aristoteles.custody.class": custody,
        },
    )


def _seed_cross_enclave_session(tmp_path: Path) -> tuple[Control, dict]:
    control = Control(tmp_path / "control_state.sqlite")
    session = start_intake_mode(
        control,
        mode="awareness",
        intent="Cross-enclave scan",
        namespace="internal_eng",
        owner="alice",
        references=[
            {"document_id": "doc:eng-1", "namespace": "internal_eng", "summary": "open eng note"},
            {
                "document_id": "doc:pdk-secret",
                "namespace": "pdk_nda_airgap",
                "custody_class": "pdk_nda_airgap",
                "summary": "CONFIDENTIAL PDK PARAMETER",
            },
        ],
        plugin_links=[
            {"system": "noesis", "namespace": "personal_vault", "ref": "vault:item-1"},
        ],
        metadata={"note": "SENSITIVE_META"},
    )
    return control, session


# enclave-scopes-verifier/REQ-012
def test_namespace_scopes_and_restricted_custody_classes():
    # pdk_nda_airgap and personal_vault must be in _RESTRICTED_CUSTODY
    assert "pdk_nda_airgap" in auth._RESTRICTED_CUSTODY
    assert "personal_vault" in auth._RESTRICTED_CUSTODY
    assert "engagement_airgap" in auth._RESTRICTED_CUSTODY
    assert "owner_private" in auth._RESTRICTED_CUSTODY

    # Legacy and public wildcard scopes MUST NOT grant access to pdk_nda_airgap or personal_vault
    for restricted in ("pdk_nda_airgap", "personal_vault", "engagement_airgap", "owner_private"):
        assert not auth.has_kb_scope([auth.READ], "public_doc", "read", custody_class=restricted)
        assert not auth.has_kb_scope([auth.KB_READ_LEGACY], "public_doc", "read", custody_class=restricted)
        assert not auth.has_kb_scope([auth.KB_PUBLIC_WILDCARD], "public_doc", "read", custody_class=restricted)

    # namespace:<enclave>:{read,write} scope evaluation
    assert auth.has_namespace_scope(["namespace:internal_eng:read"], "internal_eng", "read")
    assert not auth.has_namespace_scope(["namespace:internal_eng:read"], "internal_eng", "write")
    assert auth.has_namespace_scope(["namespace:internal_eng:write"], "internal_eng", "read")
    assert auth.has_namespace_scope(["namespace:internal_eng:write"], "internal_eng", "write")
    assert not auth.has_namespace_scope(["namespace:internal_eng:read"], "pdk_nda_airgap", "read")
    assert not auth.has_namespace_scope(["namespace:internal_eng:write"], "personal_vault", "write")

    # Invalid/injection namespace tokens and unknown actions fail closed
    assert not auth.has_namespace_scope(["namespace:admin"], "", "read")
    assert not auth.has_namespace_scope(["namespace:admin"], "a:read", "read")
    assert not auth.has_namespace_scope(["namespace:admin"], "public_*", "read")
    assert not auth.has_namespace_scope(["namespace:internal_eng:read"], "internal_eng", "delete")  # type: ignore[arg-type]

    # Admin/operator scopes grant access to valid enclaves
    for enclave in ("engagement_airgap", "pdk_nda_airgap", "personal_vault", "internal_eng"):
        assert auth.has_namespace_scope(["operator"], enclave, "write")
        assert auth.has_namespace_scope([auth.NAMESPACE_ADMIN], enclave, "read")

    # require_namespace_scope raises 403 NamespaceAuthorizationError
    with pytest.raises(auth.NamespaceAuthorizationError) as exc_info:
        auth.require_namespace_scope(["namespace:internal_eng:read"], "pdk_nda_airgap", "read")
    assert exc_info.value.status_code == 403
    assert "namespace:pdk_nda_airgap:read" in str(exc_info.value)


# enclave-scopes-verifier/REQ-012
def test_tracing_maps_all_four_modulo_enclaves_and_blocks_remote_otlp():
    expected_map = {
        "engagement_airgap": "engagement_airgap",
        "pdk_nda_airgap": "engagement_airgap",
        "personal_vault": "owner_private",
        "internal_eng": "topical_corpus",
    }
    assert set(tracing.MODULO_ENCLAVE_TO_CUSTODY_CLASS.keys()) == set(expected_map.keys())
    for enclave, expected_class in expected_map.items():
        assert expected_class in tracing.VALID_CUSTODY_CLASSES
        assert tracing.map_custody_class(enclave) == expected_class
        assert tracing.resolve_custody_class(enclave) == expected_class
        sanitized = tracing.sanitize_attributes({"aristoteles.custody.class": enclave})
        assert sanitized["aristoteles.custody.class"] == expected_class

    # Restricted enclaves never downgrade when combined with exportable classes
    assert tracing.resolve_custody_class("internal_eng", "pdk_nda_airgap") == "engagement_airgap"
    assert tracing.resolve_custody_class("public_reference", "personal_vault") == "owner_private"
    assert tracing.resolve_custody_class("topical_corpus", "engagement_airgap") == "engagement_airgap"

    # Remote OTLP export gate blocks all three restricted enclaves (both raw and mapped)
    for restricted in ("engagement_airgap", "pdk_nda_airgap", "personal_vault"):
        assert not tracing.is_remote_export_allowed(_span_with_custody(restricted))
        mapped = tracing.resolve_custody_class(restricted)
        assert not tracing.is_remote_export_allowed(_span_with_custody(mapped))

    # internal_eng maps to topical_corpus and remains remote-exportable
    assert tracing.is_remote_export_allowed(_span_with_custody("internal_eng"))
    assert tracing.is_remote_export_allowed(_span_with_custody("topical_corpus"))

    # Payload extraction maps enclave/custody_tier/namespace
    assert tracing._extract_custody_from_payload({"enclave": "pdk_nda_airgap"}) == "engagement_airgap"
    assert tracing._extract_custody_from_payload({"custody_tier": "personal_vault"}) == "owner_private"
    assert tracing._extract_custody_from_payload({"summary": {"namespace": "pdk_nda_airgap"}}) == "engagement_airgap"


# enclave-scopes-verifier/REQ-013
def test_inspect_and_list_redact_inaccessible_references_with_access_degraded(tmp_path: Path):
    control, session = _seed_cross_enclave_session(tmp_path)
    partial_scopes = ["namespace:internal_eng:read"]

    inspected = inspect_intake_mode(control, session["session_id"], scopes=partial_scopes)
    assert inspected["access_degraded"] is True
    assert inspected["references"][0]["document_id"] == "doc:eng-1"
    assert inspected["references"][1] == {"redacted": True}
    assert inspected["plugin_links"] == [{"redacted": True}]
    assert inspected["data"] == {"redacted": True}
    assert inspected["metadata"] == {"redacted": True}
    assert inspected["artifacts"] == {"redacted": True}
    assert "CONFIDENTIAL PDK PARAMETER" not in json.dumps(inspected)
    assert "SENSITIVE_META" not in json.dumps(inspected)

    listed = list_intake_modes(control, scopes=partial_scopes)
    assert len(listed) == 1
    assert listed[0]["access_degraded"] is True
    assert listed[0]["references"][1] == {"redacted": True}
    assert listed[0]["plugin_links"] == [{"redacted": True}]

    # With full read scopes, access_degraded is false and payloads remain intact
    full_scopes = [
        "namespace:internal_eng:read",
        "namespace:pdk_nda_airgap:read",
        "namespace:personal_vault:read",
    ]
    full_view = inspect_intake_mode(control, session["session_id"], scopes=full_scopes)
    assert full_view["access_degraded"] is False
    assert full_view["references"][1]["document_id"] == "doc:pdk-secret"
    assert full_view["plugin_links"][0]["namespace"] == "personal_vault"
    assert full_view["metadata"] == {"note": "SENSITIVE_META"}

    # Missing session namespace scope also degrades
    empty_view = inspect_intake_mode(control, session["session_id"], scopes=[])
    assert empty_view["access_degraded"] is True
    assert empty_view["references"] == [{"redacted": True}, {"redacted": True}]


# enclave-scopes-verifier/REQ-014
def test_complete_export_handoff_and_promote_fail_closed_403(tmp_path: Path):
    control, session = _seed_cross_enclave_session(tmp_path)
    sid = session["session_id"]
    partial_scopes = ["namespace:internal_eng:read"]
    full_scopes = [
        "namespace:internal_eng:read",
        "namespace:pdk_nda_airgap:read",
        "namespace:personal_vault:read",
    ]

    # complete must fail closed with 403 unauthorized without mutating revision
    with pytest.raises(IntakeAuthorizationError) as exc_complete:
        command_intake_mode(
            control,
            sid,
            "complete",
            artifact={"watermark_advanced": True, "promoted_items": [], "uncited_summaries": 0},
            scopes=partial_scopes,
        )
    assert exc_complete.value.status_code == 403
    assert exc_complete.value.code == "unauthorized"
    assert inspect_intake_mode(control, sid)["status"] == "active"

    # export_intake_mode must fail closed with 403 unauthorized
    with pytest.raises(IntakeAuthorizationError) as exc_export:
        export_intake_mode(control, sid, scopes=partial_scopes)
    assert exc_export.value.status_code == 403
    assert exc_export.value.code == "unauthorized"

    # export_modulo_intake_handoff must fail closed with 403 unauthorized
    with pytest.raises(IntakeAuthorizationError) as exc_handoff:
        export_modulo_intake_handoff(control, sid, scopes=partial_scopes)
    assert exc_handoff.value.status_code == 403
    assert exc_handoff.value.code == "unauthorized"

    # promote must fail closed with 403 unauthorized without creating a child session
    with pytest.raises(IntakeAuthorizationError) as exc_promote:
        command_intake_mode(
            control,
            sid,
            "promote",
            promote_to_mode="exploration",
            promote_intent="Follow up",
            scopes=partial_scopes,
        )
    assert exc_promote.value.status_code == 403
    assert exc_promote.value.code == "unauthorized"
    assert len(list_intake_modes(control)) == 1

    # All four succeed when caller holds read scope for every linked reference
    exported = export_intake_mode(control, sid, scopes=full_scopes)
    assert exported["contract"] == EXPORT_CONTRACT
    handoff = export_modulo_intake_handoff(control, sid, scopes=full_scopes)
    assert handoff["session_id"] == sid
    promoted = command_intake_mode(
        control,
        sid,
        "promote",
        promote_to_mode="exploration",
        promote_intent="Follow up",
        scopes=full_scopes,
    )
    assert promoted["child_session"]["origin_session_id"] == sid
    completed = command_intake_mode(
        control,
        sid,
        "complete",
        artifact={"watermark_advanced": True, "promoted_items": [], "uncited_summaries": 0},
        scopes=full_scopes,
    )
    assert completed["status"] == "completed"


# enclave-scopes-verifier/REQ-015
def test_verify_intake_mode_export_offline_contiguity_headers_and_chain(tmp_path: Path, monkeypatch):
    control, session = _seed_cross_enclave_session(tmp_path)
    sid = session["session_id"]
    command_intake_mode(control, sid, "pause", note="rev 2")
    command_intake_mode(control, sid, "resume", note="rev 3")
    bundle = export_intake_mode(control, sid)
    raw_bytes = json.dumps(bundle, sort_keys=True).encode("utf-8")

    # Block network access to prove offline execution
    def _deny_network(*args, **kwargs):
        raise AssertionError("network access attempted during offline export verification")

    monkeypatch.setattr(socket, "create_connection", _deny_network)
    monkeypatch.setattr(urllib.request, "urlopen", _deny_network)

    # Remove DB file before verifying offline
    control_db = tmp_path / "control_state.sqlite"
    control_db.unlink()

    res_dict = verify_intake_mode_export(bundle)
    assert res_dict["contract"] == EXPORT_VERIFICATION_CONTRACT
    assert res_dict["valid"] is True
    assert res_dict["reasons"] == []
    assert res_dict["revision_count"] == 3
    assert res_dict["error"] is None

    res_bytes = verify_intake_mode_export(raw_bytes)
    assert res_bytes["valid"] is True
    assert res_bytes["revision_count"] == 3

    # Non-contiguous revisions (gap 1 -> 3) fail
    gap = copy.deepcopy(bundle)
    gap["revisions"].pop(1)
    gap["sha256"] = _export_sha256(gap["revisions"])
    gap_payload = {k: v for k, v in gap.items() if k != "bundle_sha256"}
    gap["bundle_sha256"] = _export_sha256(gap_payload)
    gap_res = verify_intake_mode_export(gap)
    assert gap_res["valid"] is False
    assert "broken_revision_chain" in gap_res["reasons"]

    # Immutable header mutation (owner changed in rev 2) fails
    owner_flip = copy.deepcopy(bundle)
    owner_flip["revisions"][1]["owner"] = "mallory"
    owner_flip["revisions"][1]["entry_sha256"] = _export_sha256(
        {k: v for k, v in owner_flip["revisions"][1].items() if k != "entry_sha256"}
    )
    owner_flip["revisions"][2]["prev_sha256"] = owner_flip["revisions"][1]["entry_sha256"]
    owner_flip["revisions"][2]["entry_sha256"] = _export_sha256(
        {k: v for k, v in owner_flip["revisions"][2].items() if k != "entry_sha256"}
    )
    owner_flip["sha256"] = _export_sha256(owner_flip["revisions"])
    owner_flip["bundle_sha256"] = _export_sha256(
        {k: v for k, v in owner_flip.items() if k != "bundle_sha256"}
    )
    owner_res = verify_intake_mode_export(owner_flip)
    assert owner_res["valid"] is False
    assert "broken_revision_chain" in owner_res["reasons"]

    # Broken SHA-256 chain link fails even when entry_sha256 and top-level digests are recomputed
    bad_chain = copy.deepcopy(bundle)
    bad_chain["revisions"][1]["prev_sha256"] = "f" * 64
    bad_chain["revisions"][1]["entry_sha256"] = _export_sha256(
        {k: v for k, v in bad_chain["revisions"][1].items() if k != "entry_sha256"}
    )
    bad_chain["revisions"][2]["prev_sha256"] = bad_chain["revisions"][1]["entry_sha256"]
    bad_chain["revisions"][2]["entry_sha256"] = _export_sha256(
        {k: v for k, v in bad_chain["revisions"][2].items() if k != "entry_sha256"}
    )
    bad_chain["sha256"] = _export_sha256(bad_chain["revisions"])
    bad_chain["bundle_sha256"] = _export_sha256(
        {k: v for k, v in bad_chain.items() if k != "bundle_sha256"}
    )
    chain_res = verify_intake_mode_export(bad_chain)
    assert chain_res["valid"] is False
    assert "chain_digest_mismatch" in chain_res["reasons"]

    # Legacy 4-key bundle owner mismatch across revisions fails broken_revision_chain
    legacy_owner_revs = [
        {"contract": "noesis-intake-session-v1", "session_id": "intake:abc", "revision": 1, "namespace": "eng", "owner": "alice", "mode": "Awareness", "history": []},
        {"contract": "noesis-intake-session-v1", "session_id": "intake:abc", "revision": 2, "namespace": "eng", "owner": "mallory", "mode": "Awareness", "history": [{"revision": 2}]},
    ]
    legacy_owner = {
        "contract": EXPORT_CONTRACT,
        "session_id": "intake:abc",
        "revisions": legacy_owner_revs,
        "sha256": kb_hash(legacy_owner_revs),
    }
    legacy_owner_res = verify_intake_mode_export(legacy_owner)
    assert legacy_owner_res["valid"] is False
    assert "broken_revision_chain" in legacy_owner_res["reasons"]

    # Legacy 4-key kb/intake_modes.py bundle compatibility
    legacy_revisions = [
        {"contract": "noesis-intake-session-v1", "session_id": "intake:abc", "revision": 1, "namespace": "eng", "owner": "alice", "mode": "Awareness", "history": []}
    ]
    legacy = {
        "contract": EXPORT_CONTRACT,
        "session_id": "intake:abc",
        "revisions": legacy_revisions,
        "sha256": kb_hash(legacy_revisions),
    }
    assert verify_intake_mode_export(legacy)["valid"] is True
    assert kb_verify_export(legacy)["valid"] is True


# enclave-scopes-verifier/REQ-016
def test_verify_intake_mode_export_detects_single_byte_tampering(tmp_path: Path):
    control, session = _seed_cross_enclave_session(tmp_path)
    sid = session["session_id"]
    command_intake_mode(control, sid, "pause", note="checkpoint")
    bundle = export_intake_mode(control, sid)

    # 1. Flip a byte inside a revision field -> deterministic mismatch error
    tampered_rev = copy.deepcopy(bundle)
    tampered_rev["revisions"][0]["intent"] = "Cross-enclave scao"
    r1 = verify_intake_mode_export(tampered_rev)
    r2 = verify_intake_mode_export(tampered_rev)
    assert r1["valid"] is False
    assert "digest_mismatch" in r1["reasons"]
    assert r1["error"] == r2["error"]  # deterministic
    assert "digest_mismatch" in (r1["error"] or "")

    # 2. Flip a byte inside header field (namespace) -> fails deterministically
    tampered_hdr = copy.deepcopy(bundle)
    tampered_hdr["namespace"] = "internal_enh"
    rh = verify_intake_mode_export(tampered_hdr)
    assert rh["valid"] is False
    assert "digest_mismatch" in rh["reasons"]

    # 3. Flip a byte inside sha256 or bundle_sha256 -> fails deterministically
    tampered_sha = copy.deepcopy(bundle)
    c = "0" if tampered_sha["bundle_sha256"][0] != "0" else "1"
    tampered_sha["bundle_sha256"] = c + tampered_sha["bundle_sha256"][1:]
    rs = verify_intake_mode_export(tampered_sha)
    assert rs["valid"] is False
    assert "digest_mismatch" in rs["reasons"]

    # 4. Drop bundle_sha256 -> fails deterministically
    dropped_sha = copy.deepcopy(bundle)
    dropped_sha.pop("bundle_sha256")
    rd = verify_intake_mode_export(dropped_sha)
    assert rd["valid"] is False
    assert "digest_mismatch" in rd["reasons"]

    # 5. Inject an extra key -> fails deterministically (both control & legacy verifiers)
    injected = copy.deepcopy(bundle)
    injected["extra"] = "x"
    ri = verify_intake_mode_export(injected)
    assert ri["valid"] is False
    assert "digest_mismatch" in ri["reasons"]

    legacy_revisions = [
        {"contract": "noesis-intake-session-v1", "session_id": "intake:abc", "revision": 1, "namespace": "eng", "owner": "alice", "mode": "Awareness", "history": []}
    ]
    legacy_extra = {
        "contract": EXPORT_CONTRACT,
        "session_id": "intake:abc",
        "revisions": legacy_revisions,
        "sha256": kb_hash(legacy_revisions),
        "extra": True,
    }
    assert verify_intake_mode_export(legacy_extra)["valid"] is False
    assert kb_verify_export(legacy_extra)["reasons"] == ["digest_mismatch"]

    # 6. Serialized JSON bytes: flip a byte inside a value or break JSON syntax
    raw = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    target_idx = raw.index(b"Cross-enclave scan")
    flipped = bytearray(raw)
    flipped[target_idx] = ord("d")
    rf = verify_intake_mode_export(bytes(flipped))
    assert rf["valid"] is False
    assert "digest_mismatch" in rf["reasons"]

    malformed = raw[:-1] + b"!"
    rm = verify_intake_mode_export(malformed)
    assert rm["valid"] is False
    assert "digest_mismatch" in rm["reasons"]

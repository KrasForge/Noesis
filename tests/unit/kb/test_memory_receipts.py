"""NOESIS-02: agent writes to memory need a verified Praxis receipt or a quarantine namespace."""

from __future__ import annotations

import duckdb
import pytest

from src.kb.artifacts import ArtifactGraph
from src.kb.memory_ledger import LedgerError, MemoryLedger
from src.kb.memory_receipts import FIELDS, AGENT_SCOPE, ReceiptError, assertions_digest, sign, verify

KEY = b"shared-praxis-noesis-receipt-key"
AGENT = {"knowledge:memory:read", "knowledge:memory:write", AGENT_SCOPE, "namespace:owner:write",
         "namespace:quarantine:owner:write"}
EXPLORER = {"knowledge:memory:read", AGENT_SCOPE, "namespace:owner:read"}
READER = {"knowledge:memory:read", "namespace:owner:read"}
ASSERTIONS = [{"subject_entity": "project:modulo", "predicate": "status", "object_value": "shipping",
               "source_locator": "noesis:doc/42#p3"}]


def receipt(process_id="praxis-p1", assertions=ASSERTIONS, key=KEY, namespace="owner"):
    body = {"process_id": process_id, "attempt_id": "a1", "namespace": namespace, "contract_hash": "c" * 64, "snapshot_digest": "s" * 64,
            "assertions_digest": assertions_digest(assertions), "issued_at_ms": 1_000}
    return {**body, "signature": sign(body, key)}


def batch(namespace="owner", praxis_receipt=None, process_id="praxis-p1", batch_id="b1"):
    envelope = {"namespace": namespace, "batch_id": batch_id, "idempotency_key": "k-" + batch_id,
                "praxis_process_id": process_id, "assertions": ASSERTIONS}
    if praxis_receipt is not None:
        envelope["praxis_receipt"] = praxis_receipt
    return envelope


def commit(ledger, envelope, scopes=AGENT):
    preview = ledger.preview(envelope, scopes=scopes)
    return ledger.commit(envelope, preview["approval_hash"], scopes=scopes, recorded_at_ms=5_000)


@pytest.fixture
def ledger():
    return MemoryLedger(duckdb.connect(":memory:"), receipt_key=KEY)


def rows(ledger, namespace="owner"):
    scopes = {"knowledge:memory:read", f"namespace:{namespace}:read"}
    return ledger.query(namespace, scopes=scopes)["assertions"]


def test_an_agent_without_a_receipt_cannot_write_the_owner_namespace(ledger):
    with pytest.raises(LedgerError) as caught:
        commit(ledger, batch())
    assert caught.value.code == "praxis_receipt_required"
    assert rows(ledger) == []


def test_a_read_or_explore_agent_token_cannot_write_at_all(ledger):
    with pytest.raises(LedgerError) as caught:
        commit(ledger, batch(praxis_receipt=receipt()), scopes=EXPLORER)
    assert caught.value.code == "unauthorized"
    assert rows(ledger) == []


def test_unverified_agent_work_lands_in_quarantine(ledger):
    result = commit(ledger, batch(namespace="quarantine:owner"))
    assert len(result["assertions"]) == 1 and "lineage_artifact_id" not in result
    assert rows(ledger) == [] and len(rows(ledger, "quarantine:owner")) == 1


def test_a_verified_receipt_promotes_into_the_owner_namespace_with_lineage(ledger):
    result = commit(ledger, batch(praxis_receipt=receipt()))
    stored = rows(ledger)
    assert [r["object_value"] for r in stored] == ["shipping"] and stored[0]["praxis_process_id"] == "praxis-p1"
    upstream = ArtifactGraph(ledger.conn, initialize=False).upstream(result["lineage_artifact_id"])
    sources = {edge.get("dependency_id") for edge in upstream["edges"]}
    assert {"praxis:praxis-p1", "noesis:doc/42#p3"} <= sources


@pytest.mark.parametrize("bad, code", [
    (lambda r: {**r, "signature": "0" * 64}, "praxis_receipt_signature_invalid"),
    (lambda r: receipt(assertions=[{**ASSERTIONS[0], "object_value": "cancelled"}]), "praxis_receipt_batch_mismatch"),
    (lambda r: receipt(process_id="praxis-other"), "praxis_receipt_process_mismatch"),
    (lambda r: receipt(key=b"attacker-key"), "praxis_receipt_signature_invalid"),
    (lambda r: {k: v for k, v in r.items() if k != "snapshot_digest"}, "invalid_praxis_receipt"),
    (lambda r: {**r, "namespace": "intruder"}, "praxis_receipt_signature_invalid"),
    (lambda r: {k: v for k, v in r.items() if k != "namespace"}, "invalid_praxis_receipt"),
    (lambda r: {**r, "namespace": ""}, "invalid_praxis_receipt"),
])
def test_a_receipt_that_does_not_authorize_this_batch_fails_closed(ledger, bad, code):
    with pytest.raises(LedgerError) as caught:
        commit(ledger, batch(praxis_receipt=bad(receipt())))
    assert caught.value.code == code
    assert rows(ledger) == []


def test_without_a_configured_key_receipts_cannot_be_verified(monkeypatch):
    monkeypatch.delenv("NOESIS_PRAXIS_RECEIPT_KEY", raising=False)
    ledger = MemoryLedger(duckdb.connect(":memory:"))
    with pytest.raises(LedgerError) as caught:
        commit(ledger, batch(praxis_receipt=receipt()))
    assert caught.value.code == "praxis_receipt_key_unconfigured"


def test_people_and_operators_are_unaffected(ledger):
    person = {"knowledge:memory:read", "knowledge:memory:write", "namespace:owner:write"}
    commit(ledger, batch(process_id=None, batch_id="b2"), scopes=person)
    assert len(rows(ledger)) == 1


# --- Praxis 1.3.0 (ADR 0008): the receipt binds the namespace. Vector generated by Praxis 1.3.0. ---

VECTOR_KEY = b"test-receipt-key"


def vector():
    return {
        "namespace": "owner",
        "batch_id": "praxis-4e64a27c98dd9e743201dd32d1905d4c",
        "idempotency_key": "praxis-4e64a27c98dd9e743201dd32d1905d4c",
        "praxis_process_id": "p-1",
        "assertions": [{"subject_entity": "acme", "predicate": "founded_in", "object_value": 1999}],
        "praxis_receipt": {
            "process_id": "p-1",
            "attempt_id": "a-1",
            "namespace": "owner",
            "contract_hash": "34c5e1ff70ccd645453d83f67431bc88921854a51e998b26f598d7b248633413",
            "snapshot_digest": "snap-1",
            "assertions_digest": "c21c66fca13eda6fd38d3df064dbab640f6071c570b8dae5521b8dd10ed5f730",
            "issued_at_ms": 1784700000000,
            "signature": "ce394cf86d303d51fb851990108c3e855affa3d07bcd46f1afe3aeaa22593fff",
        },
    }


def verify_vector(envelope):
    return verify(envelope["praxis_receipt"], envelope, VECTOR_KEY)


def legacy_six_field_receipt():
    """A Praxis 1.2.0 receipt: the same fields, signed without ``namespace``."""
    import hashlib
    import hmac

    from src.kb.memory_receipts import canonical

    body = {k: v for k, v in vector()["praxis_receipt"].items() if k not in ("namespace", "signature")}
    return {**body, "signature": hmac.new(VECTOR_KEY, canonical(body), hashlib.sha256).hexdigest()}


def test_the_signed_fields_match_praxis_1_3_0():
    assert FIELDS == ("process_id", "attempt_id", "namespace", "contract_hash", "snapshot_digest",
                      "assertions_digest", "issued_at_ms")


def test_the_praxis_1_3_0_vector_verifies():
    envelope = vector()
    assert assertions_digest(envelope["assertions"]) == envelope["praxis_receipt"]["assertions_digest"]
    assert sign(envelope["praxis_receipt"], VECTOR_KEY) == envelope["praxis_receipt"]["signature"]
    assert verify_vector(envelope) == envelope["praxis_receipt"]


def test_the_praxis_1_3_0_vector_commits_into_its_namespace():
    ledger = MemoryLedger(duckdb.connect(":memory:"), receipt_key=VECTOR_KEY)
    result = commit(ledger, vector())
    assert result["namespace"] == "owner" and "lineage_artifact_id" in result
    assert [r["object_value"] for r in rows(ledger)] == [1999]


def _receipt_namespace_intruder(envelope):
    envelope["praxis_receipt"]["namespace"] = "intruder"


def _batch_namespace_intruder(envelope):
    envelope["namespace"] = "intruder"


def _namespace_removed(envelope):
    del envelope["praxis_receipt"]["namespace"]


def _legacy_receipt(envelope):
    envelope["praxis_receipt"] = legacy_six_field_receipt()


def _legacy_receipt_with_namespace(envelope):
    # The 1.2.0 signature with the namespace field added back: the signature no longer covers it.
    envelope["praxis_receipt"] = {**legacy_six_field_receipt(), "namespace": "owner"}


VECTOR_TAMPERING = [
    (_receipt_namespace_intruder, "praxis_receipt_signature_invalid"),
    (_batch_namespace_intruder, "praxis_receipt_namespace_mismatch"),
    (_namespace_removed, "invalid_praxis_receipt"),
    (_legacy_receipt, "invalid_praxis_receipt"),
    (_legacy_receipt_with_namespace, "praxis_receipt_signature_invalid"),
]


@pytest.mark.parametrize("tamper, code", VECTOR_TAMPERING, ids=lambda v: getattr(v, "__name__", v))
def test_a_vector_receipt_not_bound_to_this_namespace_is_rejected(tamper, code):
    envelope = vector()
    tamper(envelope)
    with pytest.raises(ReceiptError) as caught:
        verify_vector(envelope)
    assert caught.value.code == code


@pytest.mark.parametrize("tamper, code", VECTOR_TAMPERING, ids=lambda v: getattr(v, "__name__", v))
def test_the_ledger_refuses_a_vector_receipt_not_bound_to_this_namespace(tamper, code):
    ledger = MemoryLedger(duckdb.connect(":memory:"), receipt_key=VECTOR_KEY)
    envelope = vector()
    tamper(envelope)
    # The agent may write both namespaces, so only the receipt stands between it and "intruder".
    scopes = AGENT | {"namespace:intruder:write"}
    with pytest.raises(LedgerError) as caught:
        commit(ledger, envelope, scopes=scopes)
    assert caught.value.code == code
    assert rows(ledger) == [] and rows(ledger, "intruder") == []

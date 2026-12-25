"""Steganos (Stage 1 Folded) cryptographic verification & sabotage tests (STEGANOS-101)."""

from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from support import CLAIM, REPORTS, two_reports, world

from noesis import cli
from noesis.errors import NoesisError
from noesis.kg import AssertionInput, EntityInput, EvidenceSpanInput, KbRegistry
from noesis.verifier import (
    BUNDLE_MODE_REDACTED_ATTESTED,
    ERR_EXPIRED_SERVER_CERT,
    ERR_SELF_SIGNED_NOTARY_REFUSED,
    ERR_TLP_LEAK_REFUSED,
    ERR_UNATTESTED_MEASUREMENT,
    ERR_UNPINNED_NOTARY_KEY,
    ERR_UNTRUSTED_CERT_CHAIN,
    ERR_ZKTLS_SIGNATURE_INVALID,
    ERR_ZKTLS_TRANSCRIPT_MISMATCH,
    ZKTLS_LOCATOR_KIND,
    RedactedSourceRecord,
    SteganosError,
    TrustedKey,
    ZkTlsPresentation,
    build_attestation_quote,
    build_zktls_presentation,
    bundle,
    export_redacted_attested_bundle,
    public_key_pem,
    verify_attestation_quote,
    verify_redacted_attested_bundle,
    verify_zktls_presentation,
)
from noesis.verifier.engine import identify
from noesis.verifier.steganos import compute_inputs_commitment, compute_verdict_digest


def _cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _build_pki(
    server_san: str = "api.exchange.example",
    *,
    not_before_offset: datetime.timedelta = datetime.timedelta(hours=-1),
    not_after_offset: datetime.timedelta = datetime.timedelta(days=30),
    with_intermediate: bool = False,
) -> dict[str, Any]:
    """Generate ephemeral X.509 Root CA -> [Intermediate CA ->] Server cert chain with zero hardcoded keys."""
    now_dt = datetime.datetime.now(datetime.UTC)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Steganos Test Root CA")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_dt - datetime.timedelta(days=365))
        .not_valid_after(now_dt + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )

    issuer_key = root_key
    issuer_name = root_name
    intermediates: list[str] = []

    if with_intermediate:
        inter_key = ec.generate_private_key(ec.SECP256R1())
        inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Steganos Test Intermediate CA")])
        inter_cert = (
            x509.CertificateBuilder()
            .subject_name(inter_name)
            .issuer_name(root_name)
            .public_key(inter_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now_dt - datetime.timedelta(days=30))
            .not_valid_after(now_dt + datetime.timedelta(days=180))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
            .sign(root_key, hashes.SHA256())
        )
        intermediates.append(_cert_pem(inter_cert))
        issuer_key = inter_key
        issuer_name = inter_name

    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_san)])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(issuer_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_dt + not_before_offset)
        .not_valid_after(now_dt + not_after_offset)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=False,
                crl_sign=False,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(server_san)]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
        .sign(issuer_key, hashes.SHA256())
    )
    return {
        "root_pem": _cert_pem(root_cert),
        "chain_pem": [_cert_pem(srv_cert), *intermediates],
        "now_dt": now_dt,
    }


def _sample_http_response() -> tuple[bytes, list[tuple[int, int]]]:
    raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: session=SUPER_SECRET_COOKIE_9999; HttpOnly\r\n"
        b"Authorization: Bearer TOP_SECRET_BEARER_TOKEN\r\n"
        b"Content-Type: application/json\r\n\r\n"
        b'{"account_secret":"ACCT-0001-HIDDEN","verified_balance_eur":"1250000.00","status":"SETTLED"}'
    )
    needle = b'"verified_balance_eur":"1250000.00","status":"SETTLED"'
    start = raw.index(needle)
    end = start + len(needle)
    return raw, [(start, end)]


def _pinned_oikos_measurement(label: str = "noesis-v2.2.0-tdx") -> str:
    return hashlib.sha256(f"oikos:publish-image:{label}".encode()).hexdigest()


def _make_three_red_records() -> list[RedactedSourceRecord]:
    return [
        RedactedSourceRecord(
            source_id="inc-red-001",
            body="TLP:RED SOC-ALPHA observed indicator CVE-2026-9999 on host alpha-core-01 (victim: Meridian Bank).",
            source_tlp="TLP:RED",
            origin_id="soc-alpha",
            quotes=("SOC-ALPHA observed indicator CVE-2026-9999 on host alpha-core-01",),
            predicate_satisfied=True,
        ),
        RedactedSourceRecord(
            source_id="inc-red-002",
            body="TLP:RED CERT-BETA confirmed indicator CVE-2026-9999 in telemetry from turbine-west-04.",
            source_tlp="TLP:RED",
            origin_id="cert-beta",
            quotes=("CERT-BETA confirmed indicator CVE-2026-9999 in telemetry from turbine-west-04",),
            predicate_satisfied=True,
        ),
        RedactedSourceRecord(
            source_id="inc-red-003",
            body="TLP:RED IR-GAMMA extracted indicator CVE-2026-9999 during forensic dump of vault-south-09.",
            source_tlp="TLP:RED",
            origin_id="ir-gamma",
            quotes=("IR-GAMMA extracted indicator CVE-2026-9999 during forensic dump of vault-south-09",),
            predicate_satisfied=True,
        ),
    ]


# ---------------------------------------------------------------------------
# 1. Valid zkTLS presentation & revealed span extraction
# ---------------------------------------------------------------------------


def test_valid_zktls_presentation_ed25519_and_intermediate_ca() -> None:
    pki = _build_pki("api.exchange.example", with_intermediate=True)
    notary_key = ed25519.Ed25519PrivateKey.generate()
    raw, ranges = _sample_http_response()

    pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=pki["chain_pem"],
        notary_key_id="notary-eu-prod-1",
        notary_private_key=notary_key,
    )

    # Secrets in redacted chunks MUST NOT appear anywhere in serialized presentation JSON.
    serialized = json.dumps(pres.as_dict())
    assert "SUPER_SECRET_COOKIE_9999" not in serialized
    assert "TOP_SECRET_BEARER_TOKEN" not in serialized
    assert "ACCT-0001-HIDDEN" not in serialized

    pinned_notaries = {"notary-eu-prod-1": TrustedKey("notary-eu-prod-1", public_key_pem(notary_key))}
    result = verify_zktls_presentation(
        pres.as_dict(),
        pinned_notary_keys=pinned_notaries,
        pinned_root_certs=[pki["root_pem"]],
        verified_at=pki["now_dt"],
    )
    assert result.valid is True
    assert result.status == "VERIFIED"
    assert result.verdict == "SUPPORTED"
    assert result.locator_kind == ZKTLS_LOCATOR_KIND
    assert len(result.revealed_spans) == 1
    span = result.revealed_spans[0]
    assert span.locator_kind == "zktls_presentation"
    assert span.text == '"verified_balance_eur":"1250000.00","status":"SETTLED"'
    assert (span.start_offset, span.end_offset) == ranges[0]
    assert span.artifact_sha256 == pres.transcript_sha256


def test_valid_zktls_presentation_ecdsa_p256() -> None:
    pki = _build_pki("portal.vendor.example")
    notary_key = ec.generate_private_key(ec.SECP256R1())
    raw, ranges = _sample_http_response()

    pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="portal.vendor.example",
        cert_chain_pem=pki["chain_pem"],
        notary_key_id="notary-ecdsa-1",
        notary_private_key=notary_key,
    )
    result = verify_zktls_presentation(
        pres,
        pinned_notary_keys={"notary-ecdsa-1": public_key_pem(notary_key)},
        pinned_root_certs=[pki["root_pem"]],
        verified_at=pki["now_dt"],
    )
    assert result.valid is True
    assert result.verdict == "SUPPORTED"


# ---------------------------------------------------------------------------
# 2. SABOTAGE GATE 1: Mutate 1 byte of revealed zkTLS HTTP response body
# ---------------------------------------------------------------------------


def test_sabotage_gate_1_mutate_one_byte_zktls_body_fails_closed() -> None:
    pki = _build_pki("api.exchange.example")
    notary_key = ed25519.Ed25519PrivateKey.generate()
    raw, ranges = _sample_http_response()

    pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=pki["chain_pem"],
        notary_key_id="notary-eu-prod-1",
        notary_private_key=notary_key,
    )
    tampered = copy.deepcopy(pres.as_dict())
    revealed_chunk = next(c for c in tampered["chunks"] if not c["redacted"])
    mutated = bytearray(base64.b64decode(revealed_chunk["revealed_b64"]))
    # Flip 1 byte: change '1250000.00' -> '9250000.00'
    idx = mutated.index(b"1250000.00")
    mutated[idx] = ord("9")
    revealed_chunk["revealed_b64"] = base64.b64encode(bytes(mutated)).decode("ascii")

    pinned_notaries = {"notary-eu-prod-1": TrustedKey("notary-eu-prod-1", public_key_pem(notary_key))}

    with pytest.raises(SteganosError) as exc:
        verify_zktls_presentation(
            tampered,
            pinned_notary_keys=pinned_notaries,
            pinned_root_certs=[pki["root_pem"]],
            verified_at=pki["now_dt"],
        )
    assert exc.value.code == ERR_ZKTLS_TRANSCRIPT_MISMATCH
    assert exc.value.status == "INVALID_DOCUMENT"
    assert exc.value.verdict == "REFUTED"

    # Non-raising inspection mode MUST also never return SUPPORTED.
    report = verify_zktls_presentation(
        tampered,
        pinned_notary_keys=pinned_notaries,
        pinned_root_certs=[pki["root_pem"]],
        verified_at=pki["now_dt"],
        raise_on_error=False,
    )
    assert report.valid is False
    assert report.error_code == ERR_ZKTLS_TRANSCRIPT_MISMATCH
    assert report.status == "INVALID_DOCUMENT"
    assert report.verdict == "REFUTED"
    assert report.revealed_spans == ()

    # Even if an attacker also recomputes chunk_sha256 & transcript_sha256 without the notary key,
    # signature verification still fails closed (NEVER SUPPORTED).
    revealed_chunk["chunk_sha256"] = hashlib.sha256(bytes(mutated)).hexdigest()
    tampered_parsed = ZkTlsPresentation.from_dict(tampered)
    from noesis.verifier.steganos import compute_transcript_commitment

    tampered["transcript_sha256"] = compute_transcript_commitment(tampered_parsed.chunks)
    with pytest.raises(SteganosError) as sig_exc:
        verify_zktls_presentation(
            tampered,
            pinned_notary_keys=pinned_notaries,
            pinned_root_certs=[pki["root_pem"]],
            verified_at=pki["now_dt"],
        )
    assert sig_exc.value.code == ERR_ZKTLS_SIGNATURE_INVALID
    assert sig_exc.value.verdict == "REFUTED"


# ---------------------------------------------------------------------------
# 3. Production fail-closed notary rules (unpinned, self-signed, local-test)
# ---------------------------------------------------------------------------


def test_sabotage_unpinned_self_signed_and_local_test_notary_refused() -> None:
    pki = _build_pki("api.exchange.example")
    prod_notary_key = ed25519.Ed25519PrivateKey.generate()
    rogue_notary_key = ed25519.Ed25519PrivateKey.generate()
    raw, ranges = _sample_http_response()

    pinned_notaries = {"notary-eu-prod-1": TrustedKey("notary-eu-prod-1", public_key_pem(prod_notary_key))}

    # 1. Unpinned notary_key_id
    unpinned_pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=pki["chain_pem"],
        notary_key_id="rogue-notary-99",
        notary_private_key=rogue_notary_key,
    )
    with pytest.raises(SteganosError) as exc:
        verify_zktls_presentation(
            unpinned_pres,
            pinned_notary_keys=pinned_notaries,
            pinned_root_certs=[pki["root_pem"]],
            verified_at=pki["now_dt"],
        )
    assert exc.value.code == ERR_UNPINNED_NOTARY_KEY
    assert exc.value.verdict == "REFUTED"

    # 2. Self-signed notary presentation flag in production profile
    self_signed_pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=pki["chain_pem"],
        notary_key_id="notary-eu-prod-1",
        notary_private_key=prod_notary_key,
        notary_self_signed=True,
    )
    with pytest.raises(SteganosError) as exc:
        verify_zktls_presentation(
            self_signed_pres,
            pinned_notary_keys=pinned_notaries,
            pinned_root_certs=[pki["root_pem"]],
            verified_at=pki["now_dt"],
        )
    assert exc.value.code == ERR_SELF_SIGNED_NOTARY_REFUSED
    assert exc.value.verdict == "REFUTED"

    # 3. is_local_test=True in pinned trust store in production profile
    local_test_key = ed25519.Ed25519PrivateKey.generate()
    local_pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=pki["chain_pem"],
        notary_key_id="notary-dev-local",
        notary_private_key=local_test_key,
    )
    local_store = {
        "notary-dev-local": TrustedKey("notary-dev-local", public_key_pem(local_test_key), is_local_test=True)
    }
    with pytest.raises(SteganosError) as exc:
        verify_zktls_presentation(
            local_pres,
            pinned_notary_keys=local_store,
            pinned_root_certs=[pki["root_pem"]],
            verified_at=pki["now_dt"],
            production_profile=True,
        )
    assert exc.value.code == ERR_SELF_SIGNED_NOTARY_REFUSED
    assert exc.value.verdict == "REFUTED"

    # 4. Presentation claiming prod key_id but embedding a mismatched public key PEM
    spoof_key_pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=pki["chain_pem"],
        notary_key_id="notary-eu-prod-1",
        notary_private_key=rogue_notary_key,
        include_notary_public_key_pem=True,
    )
    with pytest.raises(SteganosError) as exc:
        verify_zktls_presentation(
            spoof_key_pres,
            pinned_notary_keys=pinned_notaries,
            pinned_root_certs=[pki["root_pem"]],
            verified_at=pki["now_dt"],
        )
    assert exc.value.code == ERR_UNPINNED_NOTARY_KEY


# ---------------------------------------------------------------------------
# 4. Server X.509 cert chain: expired cert, future cert, wrong SAN, rogue CA
# ---------------------------------------------------------------------------


def test_sabotage_expired_cert_wrong_san_and_untrusted_ca_refused() -> None:
    notary_key = ed25519.Ed25519PrivateKey.generate()
    pinned_notaries = {"notary-eu-prod-1": TrustedKey("notary-eu-prod-1", public_key_pem(notary_key))}
    raw, ranges = _sample_http_response()

    # 1. Expired server certificate
    expired_pki = _build_pki(
        "api.exchange.example",
        not_before_offset=datetime.timedelta(days=-30),
        not_after_offset=datetime.timedelta(seconds=-10),
    )
    expired_pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=expired_pki["chain_pem"],
        notary_key_id="notary-eu-prod-1",
        notary_private_key=notary_key,
    )
    with pytest.raises(SteganosError) as exc:
        verify_zktls_presentation(
            expired_pres,
            pinned_notary_keys=pinned_notaries,
            pinned_root_certs=[expired_pki["root_pem"]],
            verified_at=expired_pki["now_dt"],
        )
    assert exc.value.code == ERR_EXPIRED_SERVER_CERT
    assert exc.value.status == "INVALID_DOCUMENT"
    assert exc.value.verdict == "REFUTED"

    # 2. Not-yet-valid (future) server certificate
    future_pki = _build_pki(
        "api.exchange.example",
        not_before_offset=datetime.timedelta(days=2),
        not_after_offset=datetime.timedelta(days=30),
    )
    future_pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=future_pki["chain_pem"],
        notary_key_id="notary-eu-prod-1",
        notary_private_key=notary_key,
    )
    with pytest.raises(SteganosError) as exc:
        verify_zktls_presentation(
            future_pres,
            pinned_notary_keys=pinned_notaries,
            pinned_root_certs=[future_pki["root_pem"]],
            verified_at=future_pki["now_dt"],
        )
    assert exc.value.code == ERR_EXPIRED_SERVER_CERT

    # 3. Wrong SAN hostname
    wrong_san_pki = _build_pki("evil.phishing.example")
    wrong_san_pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=wrong_san_pki["chain_pem"],
        notary_key_id="notary-eu-prod-1",
        notary_private_key=notary_key,
    )
    with pytest.raises(SteganosError) as exc:
        verify_zktls_presentation(
            wrong_san_pres,
            pinned_notary_keys=pinned_notaries,
            pinned_root_certs=[wrong_san_pki["root_pem"]],
            verified_at=wrong_san_pki["now_dt"],
        )
    assert exc.value.code == ERR_UNTRUSTED_CERT_CHAIN
    assert exc.value.verdict == "REFUTED"

    # 4. Signed by untrusted root CA (not in pinned_root_certs)
    trusted_pki = _build_pki("api.exchange.example")
    rogue_pki = _build_pki("api.exchange.example")
    rogue_pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=rogue_pki["chain_pem"],
        notary_key_id="notary-eu-prod-1",
        notary_private_key=notary_key,
    )
    with pytest.raises(SteganosError) as exc:
        verify_zktls_presentation(
            rogue_pres,
            pinned_notary_keys=pinned_notaries,
            pinned_root_certs=[trusted_pki["root_pem"]],
            verified_at=rogue_pki["now_dt"],
        )
    assert exc.value.code == ERR_UNTRUSTED_CERT_CHAIN


# ---------------------------------------------------------------------------
# 5. Valid redacted_attested TLP:GREEN bundle over 3 TLP:RED records
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("attestation_kind", ["intel_tdx", "amd_sev_snp", "zk_receipt"])
def test_valid_redacted_attested_green_bundle_over_three_red_records(attestation_kind: Any) -> None:
    attester_key = ed25519.Ed25519PrivateKey.generate()
    measurement = _pinned_oikos_measurement(f"noesis-{attestation_kind}")
    pinned_measurements = [f"sha256:{measurement}"]
    pinned_attesters = {"oikos-tee-pck-1": TrustedKey("oikos-tee-pck-1", public_key_pem(attester_key))}

    records = _make_three_red_records()
    made = export_redacted_attested_bundle(
        records=records,
        claim="At least 3 independent TLP:RED incident records observe indicator CVE-2026-9999.",
        target_tlp="TLP:GREEN",
        min_independent_origins=3,
        attestation_kind=attestation_kind,
        measurement_digest=measurement,
        attester_key_id="oikos-tee-pck-1",
        attester_private_key=attester_key,
        image_ref=f"ghcr.io/krasforge/noesis@sha256:{measurement}",
        pinned_measurements=pinned_measurements,
        pinned_attester_keys=pinned_attesters,
    )

    assert made["bundle_mode"] == BUNDLE_MODE_REDACTED_ATTESTED
    assert made["target_tlp"] == "TLP:GREEN"
    assert made["documents"] == []
    assert len(made["redacted_commitments"]) == 3
    assert made["answer"]["verdict"] == "SUPPORTED"
    assert made["answer"]["effective_origins"] == 3

    # ZERO TLP:RED plaintext anywhere in serialized JSON!
    serialized = json.dumps(made, sort_keys=True, ensure_ascii=False)
    for forbidden in (
        "SOC-ALPHA",
        "Meridian Bank",
        "alpha-core-01",
        "CERT-BETA",
        "turbine-west-04",
        "IR-GAMMA",
        "vault-south-09",
        "inc-red-001",
        "inc-red-002",
        "inc-red-003",
    ):
        assert forbidden not in serialized

    # Verify offline via both steganos.verify_redacted_attested_bundle and bundle.verify.
    verified = bundle.verify(
        made,
        pinned_measurements=pinned_measurements,
        pinned_attester_keys=pinned_attesters,
    )
    assert verified["valid"] is True
    assert verified["status"] == "VERIFIED"
    assert verified["verdict"] == "SUPPORTED"
    assert verified["effective_origins"] == 3
    assert verified["redacted_commitments"] == 3
    assert verified["attestation_kind"] == attestation_kind
    assert verified["measurement_digest"] == measurement


# ---------------------------------------------------------------------------
# 6. SABOTAGE GATE 2: Unrecognized TEE/ZK image measurement digest
# ---------------------------------------------------------------------------


def test_sabotage_gate_2_unrecognized_tee_measurement_refused() -> None:
    attester_key = ed25519.Ed25519PrivateKey.generate()
    good_measurement = _pinned_oikos_measurement("noesis-good")
    rogue_measurement = _pinned_oikos_measurement("noesis-backdoored-image")
    pinned_measurements = [good_measurement]
    pinned_attesters = {"oikos-tee-pck-1": TrustedKey("oikos-tee-pck-1", public_key_pem(attester_key))}

    # Direct attestation quote verification fails closed with UNATTESTED_MEASUREMENT
    rogue_quote = build_attestation_quote(
        attestation_kind="intel_tdx",
        measurement_digest=rogue_measurement,
        inputs_commitment_sha256="a" * 64,
        verdict_digest="b" * 64,
        attester_key_id="oikos-tee-pck-1",
        attester_private_key=attester_key,
    )
    with pytest.raises(SteganosError) as exc:
        verify_attestation_quote(
            rogue_quote,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attesters,
        )
    assert exc.value.code == ERR_UNATTESTED_MEASUREMENT
    assert exc.value.status == "REFUTED"
    assert exc.value.verdict == "REFUTED"

    # Exporting a bundle with an unrecognized measurement fails closed
    with pytest.raises(SteganosError) as exp_exc:
        export_redacted_attested_bundle(
            records=_make_three_red_records(),
            claim="At least 3 independent TLP:RED incident records observe indicator CVE-2026-9999.",
            target_tlp="TLP:GREEN",
            min_independent_origins=3,
            attestation_kind="amd_sev_snp",
            measurement_digest=rogue_measurement,
            attester_key_id="oikos-tee-pck-1",
            attester_private_key=attester_key,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attesters,
        )
    assert exp_exc.value.code == ERR_UNATTESTED_MEASUREMENT
    assert exp_exc.value.verdict == "REFUTED"

    # Supplying a bundle signed with a rogue measurement to bundle.verify fails closed
    rogue_bundle = export_redacted_attested_bundle(
        records=_make_three_red_records(),
        claim="At least 3 independent TLP:RED incident records observe indicator CVE-2026-9999.",
        target_tlp="TLP:GREEN",
        min_independent_origins=3,
        attestation_kind="intel_tdx",
        measurement_digest=rogue_measurement,
        attester_key_id="oikos-tee-pck-1",
        attester_private_key=attester_key,
        pinned_measurements=[rogue_measurement],  # attacker pins their own rogue digest locally
        pinned_attester_keys=pinned_attesters,
    )
    with pytest.raises(SteganosError) as ver_exc:
        bundle.verify(
            rogue_bundle,
            pinned_measurements=pinned_measurements,  # verifier enforces Oikos pinned measurements
            pinned_attester_keys=pinned_attesters,
        )
    assert ver_exc.value.code == ERR_UNATTESTED_MEASUREMENT
    assert ver_exc.value.verdict == "REFUTED"


# ---------------------------------------------------------------------------
# 7. SABOTAGE GATE 3: TLP:RED span body inside TLP:GREEN/TLP:CLEAR bundle
# ---------------------------------------------------------------------------


def test_sabotage_gate_3_tlp_red_leak_in_green_or_clear_bundle_refused() -> None:
    attester_key = ed25519.Ed25519PrivateKey.generate()
    measurement = _pinned_oikos_measurement("noesis-good")
    pinned_measurements = [measurement]
    pinned_attesters = {"oikos-tee-pck-1": TrustedKey("oikos-tee-pck-1", public_key_pem(attester_key))}

    # Case A: allow_unredacted_restricted=True -> TLP_LEAK_REFUSED
    with pytest.raises(SteganosError) as exc:
        export_redacted_attested_bundle(
            records=_make_three_red_records(),
            claim="3 independent TLP:RED incident records observe indicator CVE-2026-9999.",
            target_tlp="TLP:GREEN",
            measurement_digest=measurement,
            attester_key_id="oikos-tee-pck-1",
            attester_private_key=attester_key,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attesters,
            allow_unredacted_restricted=True,
        )
    assert exc.value.code == ERR_TLP_LEAK_REFUSED
    assert exc.value.verdict == "REFUTED"

    # Case B: record explicitly sets include_plaintext=True for a TLP:RED source -> TLP_LEAK_REFUSED
    leaky_records = _make_three_red_records()
    leaky_records[0] = RedactedSourceRecord(
        source_id="inc-red-001",
        body=leaky_records[0].body,
        source_tlp="TLP:RED",
        origin_id="soc-alpha",
        include_plaintext=True,
    )
    with pytest.raises(SteganosError) as exc:
        export_redacted_attested_bundle(
            records=leaky_records,
            claim="3 independent TLP:RED incident records observe indicator CVE-2026-9999.",
            target_tlp="TLP:GREEN",
            measurement_digest=measurement,
            attester_key_id="oikos-tee-pck-1",
            attester_private_key=attester_key,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attesters,
        )
    assert exc.value.code == ERR_TLP_LEAK_REFUSED

    # Case C: attempting to attach a TLP:RED span body via extra_spans -> TLP_LEAK_REFUSED
    with pytest.raises(SteganosError) as exc:
        export_redacted_attested_bundle(
            records=_make_three_red_records(),
            claim="3 independent TLP:RED incident records observe indicator CVE-2026-9999.",
            target_tlp="TLP:CLEAR",
            measurement_digest=measurement,
            attester_key_id="oikos-tee-pck-1",
            attester_private_key=attester_key,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attesters,
            extra_spans=[{"source_tlp": "TLP:RED", "quote": "SOC-ALPHA raw incident body"}],
        )
    assert exc.value.code == ERR_TLP_LEAK_REFUSED

    # Case D: leaking a TLP:RED quote directly into the claim text -> caught by final leak scan
    with pytest.raises(SteganosError) as exc:
        export_redacted_attested_bundle(
            records=_make_three_red_records(),
            claim="SOC-ALPHA observed indicator CVE-2026-9999 on host alpha-core-01",
            target_tlp="TLP:GREEN",
            measurement_digest=measurement,
            attester_key_id="oikos-tee-pck-1",
            attester_private_key=attester_key,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attesters,
        )
    assert exc.value.code == ERR_TLP_LEAK_REFUSED

    # Case E: Verification-time TLP leak detection (injecting TLP:RED plaintext into a valid TLP:GREEN bundle)
    good = export_redacted_attested_bundle(
        records=_make_three_red_records(),
        claim="At least 3 independent TLP:RED incident records observe indicator CVE-2026-9999.",
        target_tlp="TLP:GREEN",
        min_independent_origins=3,
        measurement_digest=measurement,
        attester_key_id="oikos-tee-pck-1",
        attester_private_key=attester_key,
        pinned_measurements=pinned_measurements,
        pinned_attester_keys=pinned_attesters,
    )

    # E1: plaintext quote injected into answer.citations
    leak_citation = copy.deepcopy(good)
    leak_citation["answer"]["citations"][0]["quote"] = "SOC-ALPHA leaked span"
    with pytest.raises(SteganosError) as exc:
        bundle.verify(leak_citation, pinned_measurements=pinned_measurements, pinned_attester_keys=pinned_attesters)
    assert exc.value.code == ERR_TLP_LEAK_REFUSED

    # E2: plaintext body injected into redacted_commitments
    leak_commitment = copy.deepcopy(good)
    leak_commitment["redacted_commitments"][0]["body"] = "TLP:RED leaked body"
    with pytest.raises(SteganosError) as exc:
        verify_redacted_attested_bundle(
            leak_commitment,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attesters,
        )
    assert exc.value.code == ERR_TLP_LEAK_REFUSED

    # E3: TLP:RED document injected into documents[]
    leak_doc = copy.deepcopy(good)
    leak_doc["documents"].append(
        {
            "doc_sha256": leak_doc["redacted_commitments"][0]["doc_sha256"],
            "text": _make_three_red_records()[0].body,
            "source_tlp": "TLP:RED",
        }
    )
    with pytest.raises(SteganosError) as exc:
        verify_redacted_attested_bundle(
            leak_doc,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attesters,
        )
    assert exc.value.code == ERR_TLP_LEAK_REFUSED


# ---------------------------------------------------------------------------
# 8. Service & CLI integration (`noesis export --redacted-attested` / `verify-bundle`)
# ---------------------------------------------------------------------------


def test_service_and_cli_redacted_attested_export_and_verify(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    svc = world(tmp_path)
    two_reports(svc)
    attester_key = ed25519.Ed25519PrivateKey.generate()
    measurement = _pinned_oikos_measurement("noesis-cli-test")
    pinned_measurements = [measurement]
    pinned_attesters = {"oikos-tee-cli-1": TrustedKey("oikos-tee-cli-1", public_key_pem(attester_key))}

    # Service-level redacted_attested export over ingested warehouse reports
    svc_bundle = svc.export_redacted_attested_bundle(
        CLAIM,
        target_tlp="TLP:GREEN",
        default_source_tlp="TLP:RED",
        measurement_digest=measurement,
        attester_key_id="oikos-tee-cli-1",
        attester_private_key=attester_key,
        pinned_measurements=pinned_measurements,
        pinned_attester_keys=pinned_attesters,
    )
    assert svc_bundle["bundle_mode"] == "redacted_attested"
    assert svc_bundle["documents"] == []
    assert len(svc_bundle["redacted_commitments"]) == 2
    serialized = json.dumps(svc_bundle)
    assert "signed contract in the land registry" not in serialized
    assert "works council confirmed it to us" not in serialized

    # Prepare deterministic salts + pre-signed TEE attestation quote for CLI `noesis export --redacted-attested`
    from noesis.times import now as noesis_now

    fixed_ts = noesis_now()
    found = svc.evidence(CLAIM, valid_at=fixed_ts, recorded_at=fixed_ts)
    salts = {doc_hash: f"deterministic-salt-{idx:02d}" for idx, doc_hash in enumerate(sorted(found.bodies))}
    # Compute expected inputs_commitment and verdict_digest via a dry export at the pinned bitemporal timestamp
    dry = svc.export_redacted_attested_bundle(
        CLAIM,
        valid_at=fixed_ts,
        recorded_at=fixed_ts,
        target_tlp="TLP:GREEN",
        default_source_tlp="TLP:RED",
        commitment_salts=salts,
        measurement_digest=measurement,
        attester_key_id="oikos-tee-cli-1",
        attester_private_key=attester_key,
        pinned_measurements=pinned_measurements,
        pinned_attester_keys=pinned_attesters,
    )
    assert compute_inputs_commitment(dry["redacted_commitments"], dry["documents"]) == dry["inputs_commitment_sha256"]
    assert compute_verdict_digest(dry["answer"], dry["predicate_summary"], "TLP:GREEN") == dry["verdict_digest"]
    svc.close()

    quote_path = tmp_path / "quote.json"
    salts_path = tmp_path / "salts.json"
    measurements_path = tmp_path / "measurements.json"
    keys_path = tmp_path / "attester_keys.json"
    out_bundle_path = tmp_path / "redacted_bundle.json"

    quote_path.write_text(json.dumps(dry["attestation"]), encoding="utf-8")
    salts_path.write_text(json.dumps(salts), encoding="utf-8")
    measurements_path.write_text(json.dumps(pinned_measurements), encoding="utf-8")
    keys_path.write_text(json.dumps({"oikos-tee-cli-1": public_key_pem(attester_key)}), encoding="utf-8")

    for name, place in (("PACKS_ROOT", "packs"), ("METRON_ROOT", "metron"), ("COLD_ROOT", "cold")):
        monkeypatch.setenv(f"NOESIS_{name}", str(tmp_path / place))
    monkeypatch.setenv("NOESIS_AREAS", "all")

    capsys.readouterr()
    rc = cli.main(
        [
            "--home",
            str(tmp_path / "home"),
            "export",
            CLAIM,
            "--valid-at",
            fixed_ts,
            "--recorded-at",
            fixed_ts,
            "--output",
            str(out_bundle_path),
            "--redacted-attested",
            "--target-tlp",
            "TLP:GREEN",
            "--source-tlp",
            "TLP:RED",
            "--attestation-quote",
            str(quote_path),
            "--commitment-salts",
            str(salts_path),
            "--pinned-measurements",
            str(measurements_path),
            "--pinned-attester-keys",
            str(keys_path),
        ]
    )
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["bundle_mode"] == "redacted_attested"
    assert cli_out["verdict"] == "SUPPORTED"

    # Verify offline via `noesis verify-bundle`
    rc_verify = cli.main(
        [
            "verify-bundle",
            str(out_bundle_path),
            "--pinned-measurements",
            str(measurements_path),
            "--pinned-attester-keys",
            str(keys_path),
        ]
    )
    assert rc_verify == 0
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["valid"] is True
    assert verify_out["bundle_mode"] == "redacted_attested"
    assert verify_out["verdict"] == "SUPPORTED"

    # Fail-closed CLI verify-bundle with wrong pinned measurements -> exit code 1 + UNATTESTED_MEASUREMENT
    bad_measurements_path = tmp_path / "bad_measurements.json"
    bad_measurements_path.write_text(json.dumps(["0" * 64]), encoding="utf-8")
    rc_bad = cli.main(
        [
            "verify-bundle",
            str(out_bundle_path),
            "--pinned-measurements",
            str(bad_measurements_path),
            "--pinned-attester-keys",
            str(keys_path),
        ]
    )
    assert rc_bad == 1
    err_payload = json.loads(capsys.readouterr().err)
    assert err_payload["error"] == ERR_UNATTESTED_MEASUREMENT

    # Ensure standard non-redacted export still works identically
    plain_path = tmp_path / "plain_bundle.json"
    assert cli.main(["--home", str(tmp_path / "home"), "export", CLAIM, "--output", str(plain_path)]) == 0
    capsys.readouterr()
    assert cli.main(["verify-bundle", str(plain_path)]) == 0
    plain_verified = json.loads(capsys.readouterr().out)
    assert plain_verified["valid"] is True and plain_verified["verdict"] == "SUPPORTED"
    assert REPORTS[0] in plain_path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 9. KgStore accepts locator_kind = "zktls_presentation" cleanly (INV-01)
# ---------------------------------------------------------------------------


def test_kg_store_accepts_zktls_presentation_locator_kind(tmp_path: Path) -> None:
    pki = _build_pki("api.exchange.example")
    notary_key = ed25519.Ed25519PrivateKey.generate()
    raw, ranges = _sample_http_response()

    pres = build_zktls_presentation(
        raw,
        ranges,
        server_name="api.exchange.example",
        cert_chain_pem=pki["chain_pem"],
        notary_key_id="notary-kg-1",
        notary_private_key=notary_key,
    )
    verified = verify_zktls_presentation(
        pres,
        pinned_notary_keys={"notary-kg-1": TrustedKey("notary-kg-1", public_key_pem(notary_key))},
        pinned_root_certs=[pki["root_pem"]],
        verified_at=pki["now_dt"],
    )
    kg_span = verified.revealed_spans[0].to_kg_span_input()
    assert kg_span.locator_kind == "zktls_presentation"

    registry = KbRegistry(tmp_path / "kbs")
    registry.kb_create(
        {
            "kb_id": "steganos_kb",
            "title": "Steganos zkTLS Grounding KB",
            "custody_class": "topical_corpus",
        }
    )
    with registry.open_store("steganos_kb") as store:
        store.add_entity(
            EntityInput(
                entity_id="ent_exchange",
                entity_kind="organization",
                canonical_name="Example Exchange AG",
                wiki_slug="example-exchange-ag",
                decimal_division="330",
            )
        )
        assertion_id = store.add_assertion(
            AssertionInput(
                subject_id="ent_exchange",
                predicate="reported_metric",
                literal_num=1250000.0,
                unit_ucum="EUR",
                origin_cluster_id="orig_zktls_1",
            ),
            evidence_spans=[kg_span],
        )
        rows = store.execute(
            "SELECT span_id, locator_kind, artifact_sha256, start_offset, end_offset, quote_sha256 "
            "FROM kg_evidence_spans WHERE assertion_id = ?",
            [assertion_id],
        ).fetchall()
        assert len(rows) == 1
        assert rows[0] == (
            kg_span.span_id,
            "zktls_presentation",
            pres.transcript_sha256,
            ranges[0][0],
            ranges[0][1],
            kg_span.quote_sha256,
        )

        # Unrecognized locator_kind still fails closed
        with pytest.raises(NoesisError) as bad_err:
            store.add_evidence_span(
                assertion_id,
                EvidenceSpanInput(
                    span_id="sp_invalid",
                    artifact_sha256=pres.transcript_sha256,
                    locator_kind="unknown_locator",
                    quote_sha256=kg_span.quote_sha256,
                ),
            )
        assert bad_err.value.code == "invalid_span"


# ---------------------------------------------------------------------------
# 10. Tampered bundle digest / re-sealed without hardware attester key fails closed
# ---------------------------------------------------------------------------


def test_tampered_redacted_bundle_fails_closed() -> None:
    attester_key = ed25519.Ed25519PrivateKey.generate()
    measurement = _pinned_oikos_measurement("noesis-good")
    pinned_measurements = [measurement]
    pinned_attesters = {"oikos-tee-pck-1": TrustedKey("oikos-tee-pck-1", public_key_pem(attester_key))}

    made = export_redacted_attested_bundle(
        records=_make_three_red_records(),
        claim="At least 3 independent TLP:RED incident records observe indicator CVE-2026-9999.",
        target_tlp="TLP:GREEN",
        min_independent_origins=3,
        measurement_digest=measurement,
        attester_key_id="oikos-tee-pck-1",
        attester_private_key=attester_key,
        pinned_measurements=pinned_measurements,
        pinned_attester_keys=pinned_attesters,
    )

    # Forger flips verdict from SUPPORTED to REFUTED and re-seals bundle_sha256, but cannot forge TEE signature
    forged = copy.deepcopy(made)
    forged["answer"]["verdict"] = "REFUTED"
    forged["verdict_digest"] = compute_verdict_digest(forged["answer"], forged["predicate_summary"], "TLP:GREEN")
    rest = {k: v for k, v in forged.items() if k != "bundle_sha256"}
    forged["bundle_sha256"] = identify(rest)

    with pytest.raises(SteganosError) as exc:
        bundle.verify(forged, pinned_measurements=pinned_measurements, pinned_attester_keys=pinned_attesters)
    assert exc.value.verdict == "REFUTED"

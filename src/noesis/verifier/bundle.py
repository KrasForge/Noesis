"""An answer with everything it rests on, as one JSON document that can be checked without this warehouse (NOESIS-206).

The digest shows that a bundle was not damaged. It does not show who made it: compare it with one from a trusted place.
A bundle has the whole text of each cited document, because digest and offsets are those of the whole text.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from ..errors import NoesisError
from ..kb.store import Publication
from ..kb.text import sha256
from ..origins import OriginRegistry
from ..schemas import problems
from ..times import AsOf, now
from . import steganos
from .engine import Evidence, conclude, identify

SCHEMA = "noesis.evidence-bundle-v1"


def make(found: Evidence) -> dict[str, Any]:
    bundle = {
        "schema": SCHEMA,
        "created_at": now(),
        "answer": found.answer,
        "publications": [one.as_dict() for one in found.publications],
        "lineage": [one.as_dict() for one in found.lineage],
        "documents": [{"doc_sha256": digest, "text": body} for digest, body in sorted(found.bodies.items())],
    }
    return bundle | {"bundle_sha256": identify(bundle)}


def make_redacted_attested(
    found: Evidence,
    *,
    target_tlp: str = "TLP:GREEN",
    default_source_tlp: str = "TLP:RED",
    source_tlp_by_doc: Mapping[str, str] | None = None,
    commitment_salts: Mapping[str, str] | None = None,
    predicate_summary: Mapping[str, Any] | None = None,
    attestation_quote: steganos.AttestationQuote | Mapping[str, Any] | None = None,
    attestation_kind: steganos.AttestationKind = "intel_tdx",
    measurement_digest: str | None = None,
    attester_key_id: str | None = None,
    attester_private_key: steganos.SigningPrivateKey | None = None,
    image_ref: str | None = None,
    pinned_measurements: Sequence[str] = (),
    pinned_attester_keys: Mapping[str, steganos.TrustedKey | Mapping[str, Any] | str] | None = None,
    allow_unredacted_restricted: bool = False,
    production_profile: bool = True,
) -> dict[str, Any]:
    """Emit a Steganos ``redacted_attested`` bundle replacing restricted bodies with commitments + TEE/ZK quote."""
    return steganos.export_redacted_attested_bundle(
        found=found,
        target_tlp=target_tlp,
        default_source_tlp=default_source_tlp,
        source_tlp_by_doc=source_tlp_by_doc,
        commitment_salts=commitment_salts,
        predicate_summary=predicate_summary,
        attestation_quote=attestation_quote,
        attestation_kind=attestation_kind,
        measurement_digest=measurement_digest,
        attester_key_id=attester_key_id,
        attester_private_key=attester_private_key,
        image_ref=image_ref,
        pinned_measurements=pinned_measurements,
        pinned_attester_keys=pinned_attester_keys,
        allow_unredacted_restricted=allow_unredacted_restricted,
        production_profile=production_profile,
    )


def verify(
    bundle: Any,
    *,
    registry: OriginRegistry | None = None,
    pinned_measurements: Sequence[str] | None = None,
    pinned_attester_keys: Mapping[str, steganos.TrustedKey | Mapping[str, Any] | str] | None = None,
    forbidden_plaintexts: Sequence[str] = (),
    production_profile: bool = True,
) -> dict[str, Any]:
    """Raises if anything is not right. Uses nothing but the bundle."""
    if isinstance(bundle, Mapping) and bundle.get("bundle_mode") == steganos.BUNDLE_MODE_REDACTED_ATTESTED:
        return steganos.verify_redacted_attested_bundle(
            bundle,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attester_keys,
            forbidden_plaintexts=forbidden_plaintexts,
            production_profile=production_profile,
            raise_on_error=True,
        )
    if wrong := problems("noesis.evidence-bundle-v1", bundle):
        raise NoesisError("invalid_bundle", "; ".join(wrong[:5]))
    if identify({key: value for key, value in bundle.items() if key != "bundle_sha256"}) != bundle["bundle_sha256"]:
        raise NoesisError("bundle_digest_mismatch", "the bundle was changed after it was made")
    answer = bundle["answer"]
    if wrong := problems("noesis.answer-v1", answer):
        raise NoesisError("invalid_bundle", "; ".join(wrong[:5]))
    bodies = {one["doc_sha256"]: one["text"] for one in bundle["documents"]}
    if bad := [digest for digest, body in bodies.items() if sha256(body) != digest]:
        raise NoesisError("document_digest_mismatch", f"the text of {bad[0]} is another one")
    publications = {one["pub_id"]: Publication.from_dict(one) for one in bundle["publications"]}
    lineage = [Publication.from_dict(one) for one in bundle["lineage"]]
    if any(one.withdrawn for one in (*publications.values(), *lineage)):
        raise NoesisError("superseded_evidence", "the bundle cites a source that was withdrawn")
    table = answer["table"]
    if table:
        for name, source in table["statistics"].items():
            stated = source["is"] if isinstance(source, dict) else table["row"].get(source)
            if table["figure"].get(name) != stated:
                raise NoesisError("figure_mismatch", f"{name} is not what the row says")
        if table["figure"].get("snapshot_id") != table["citation"]["snapshot_id"] or any(
            str(table["row"].get(name)) != str(value) for name, value in table["where"].items()
        ):
            raise NoesisError("figure_mismatch", "the row is not the one the claim is about")
    gaps = [one for one in answer["ledger"]["missing"] if one.startswith("more than ")]
    again = conclude(
        answer["claim"],
        AsOf(**answer["as_of"]),
        answer["area"],
        answer["min_independent_origins"],
        [*answer["citations"], *answer["ledger"]["undecided"]],
        publications,
        lineage,
        bodies,
        table,
        gaps,
        registry=registry,
    )
    if again != answer:
        differ = sorted(key for key in again if again[key] != answer.get(key))
        raise NoesisError("answer_mismatch", f"the evidence leads to another answer; different: {', '.join(differ)}")
    return {
        "valid": True,
        "bundle_sha256": bundle["bundle_sha256"],
        "answer_id": answer["answer_id"],
        "claim": answer["claim"],
        "verdict": answer["verdict"],
        "effective_origins": answer["effective_origins"],
        "documents": len(bodies),
        "citations": len(answer["citations"]),
        "note": "the bundle is consistent; its digest does not say who made it",
    }

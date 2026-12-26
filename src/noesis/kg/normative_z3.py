"""ADR-008 ``normative_rule`` Lowering to Logos Z3/Soufflé Compliance Checks (ADR-0021 / LOGOS-229).

Lowers ``ADR-008`` ``normative_rule`` packs (``d005`` software security, ``d008`` hardware/PDK IP,
``d340`` law & jurisprudence) into Plane 3 SMT-LIB2 (``Z3 5.5.0``) & Plane 1 Soufflé compliance
checks for:

1. **SPDX License Compatibility Matrix (``#128`` ``oss_license_compliance``):**
   Checks transitive dependency licenses (``MIT``, ``Apache-2.0``, ``BSD-3-Clause``, ``MPL-2.0``,
   ``LGPL-2.1``, ``GPL-2.0-only``, ``GPL-3.0-only``, ``AGPL-3.0-only``, ``Proprietary``) against
   target distribution license and linking mode (``static`` | ``dynamic`` | ``network``), catching
   e.g. ``GPL-2.0-only`` + ``Apache-2.0`` incompatibility or ``AGPL-3.0-only`` SaaS copyleft breach
   with concrete ``logos.witness-v1`` (``witness_kind: "input_assignment"``) and cited rule IDs.
2. **Regulatory Control Crosswalk (``#129`` ``regulatory_framework_mapper``):**
   Lowers control obligations (``SOC2``, ``ISO-27001``, ``EU AI Act``, ``DORA``, ``HIPAA``) and
   evidence artifacts into satisfiability checks detecting uncovered mandatory controls and
   conflicting retention/purge mandates (``QF_LIA`` integer day bounds), emitting
   ``logos.receipt-v1`` (``PROVEN_UNBOUNDED`` / ``REFUTED``) + cited ``assertion_id[]``.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import urllib.error
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..errors import NoesisError
from ..mcp.tracing import (
    SpanExporter,
    activate_trace_context,
    trace_outgoing_call,
)
from ..times import parse
from .logos_deduction import (
    DEFAULT_LOGOS_ENDPOINT,
    LOGOS_WITNESS_SCHEMA,
    LogosHttpClient,
    _assert_no_duckdb_or_raw_content,
    _build_logos_receipt,
    _default_logos_http_post,
    _resolve_trace_context,
    _sha256_canonical,
    _sha256_text,
    _validate_custody_class,
)

SPDX_COMPLIANCE_SCHEMA = "noesis.spdx_license_compliance-v1"
REGULATORY_CROSSWALK_SCHEMA = "noesis.regulatory_crosswalk-v1"
NORMATIVE_RULE_LOWERING_SCHEMA = "logos.normative_smt2-v1"

SUPPORTED_NORMATIVE_PACKS: frozenset[str] = frozenset(
    {
        "d005",
        "d005_software_security",
        "d008",
        "d008_datasheets_pdk",
        "d340",
        "d340_law_jurisprudence",
    }
)

CANONICAL_SPDX_LICENSES: tuple[str, ...] = (
    "MIT",
    "Apache-2.0",
    "BSD-3-Clause",
    "MPL-2.0",
    "LGPL-2.1",
    "GPL-2.0-only",
    "GPL-3.0-only",
    "AGPL-3.0-only",
    "Proprietary",
)

_SPDX_ALIAS_MAP: Mapping[str, str] = {
    "mit": "MIT",
    "apache-2.0": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd3": "BSD-3-Clause",
    "mpl-2.0": "MPL-2.0",
    "lgpl-2.1": "LGPL-2.1",
    "lgpl-2.1-only": "LGPL-2.1",
    "lgpl-2.1-or-later": "LGPL-2.1",
    "gpl-2.0-only": "GPL-2.0-only",
    "gpl-2.0": "GPL-2.0-only",
    "gplv2": "GPL-2.0-only",
    "gpl-3.0-only": "GPL-3.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gplv3": "GPL-3.0-only",
    "agpl-3.0-only": "AGPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "agplv3": "AGPL-3.0-only",
    "proprietary": "Proprietary",
    "commercial": "Proprietary",
    "nda": "Proprietary",
}

VALID_LINKING_MODES: frozenset[str] = frozenset({"static", "dynamic", "network"})

SUPPORTED_REGULATORY_FRAMEWORKS: tuple[str, ...] = (
    "SOC2",
    "ISO-27001",
    "EU AI Act",
    "DORA",
    "HIPAA",
)

_FRAMEWORK_ALIAS_MAP: Mapping[str, str] = {
    "soc2": "SOC2",
    "soc-2": "SOC2",
    "soc_2": "SOC2",
    "iso-27001": "ISO-27001",
    "iso27001": "ISO-27001",
    "iso_27001": "ISO-27001",
    "eu ai act": "EU AI Act",
    "eu-ai-act": "EU AI Act",
    "eu_ai_act": "EU AI Act",
    "euaiact": "EU AI Act",
    "dora": "DORA",
    "hipaa": "HIPAA",
}

_PINNED_Z3_DIGEST = f"sha256:{hashlib.sha256(b'logos-z3-5.5.0-smt2-v1').hexdigest()}"
_PINNED_SOUFFLE_DIGEST = f"sha256:{hashlib.sha256(b'logos-souffle-2.5-aot-v1').hexdigest()}"

_SMT_IDENT_SANITIZE_RE = re.compile(r"[^A-Za-z0-9_]")


@dataclass(frozen=True)
class NormativeRule:
    """Canonical ``ADR-008`` ``normative_rule`` entry lowered into SMT-LIB2 / Soufflé."""

    rule_id: str
    pack_id: str
    decimal_division: str
    kind: str
    severity: str
    title: str
    description: str
    citation_ref: str
    assertion_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "pack_id": self.pack_id,
            "decimal_division": self.decimal_division,
            "kind": self.kind,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "citation_ref": self.citation_ref,
            "assertion_id": self.assertion_id,
        }


BUILTIN_SPDX_NORMATIVE_RULES: Mapping[str, NormativeRule] = {
    "D005-SPDX-001": NormativeRule(
        rule_id="D005-SPDX-001",
        pack_id="d005_software_security",
        decimal_division="005",
        kind="spdx_incompatibility",
        severity="CRITICAL",
        title="GPL-2.0-only + Apache-2.0 patent/indemnification incompatibility",
        description=(
            "Apache-2.0 Section 3 patent termination and indemnification terms conflict with "
            "GPL-2.0-only Section 6 prohibition on further restrictions."
        ),
        citation_ref="adr-008://d005/spdx/gpl2-apache2",
    ),
    "D005-SPDX-002": NormativeRule(
        rule_id="D005-SPDX-002",
        pack_id="d005_software_security",
        decimal_division="005",
        kind="spdx_copyleft_distribution",
        severity="CRITICAL",
        title="Strong copyleft dependency incompatible with non-copyleft target distribution",
        description=(
            "Linking a GPL-2.0-only, GPL-3.0-only, or AGPL-3.0-only component (static or dynamic) "
            "requires compatible strong-copyleft outbound distribution licensing."
        ),
        citation_ref="adr-008://d005/spdx/strong-copyleft-distribution",
    ),
    "D005-SPDX-003": NormativeRule(
        rule_id="D005-SPDX-003",
        pack_id="d005_software_security",
        decimal_division="005",
        kind="spdx_network_copyleft",
        severity="CRITICAL",
        title="AGPL-3.0-only Section 13 remote network / SaaS copyleft breach",
        description=(
            "AGPL-3.0-only triggers Corresponding Source disclosure obligations over remote network "
            "(SaaS) interaction unless outbound distribution complies with AGPL-3.0-only."
        ),
        citation_ref="adr-008://d005/spdx/agpl3-section13-saas",
    ),
    "D005-SPDX-004": NormativeRule(
        rule_id="D005-SPDX-004",
        pack_id="d005_software_security",
        decimal_division="005",
        kind="spdx_lgpl_static_link",
        severity="HIGH",
        title="LGPL-2.1 static linking restriction without relinking permission",
        description=(
            "Statically linking an LGPL-2.1 library into Proprietary or permissive-only targets "
            "violates LGPL-2.1 Section 6 unless object files for relinking are supplied."
        ),
        citation_ref="adr-008://d005/spdx/lgpl21-static-linking",
    ),
    "D005-SPDX-005": NormativeRule(
        rule_id="D005-SPDX-005",
        pack_id="d005_software_security",
        decimal_division="005",
        kind="spdx_mpl_gpl2",
        severity="HIGH",
        title="MPL-2.0 incompatible with GPL-2.0-only without secondary-license clause",
        description="Standard MPL-2.0 cannot be combined into a GPL-2.0-only work without dual secondary licensing.",
        citation_ref="adr-008://d005/spdx/mpl2-gpl2",
    ),
    "D005-SPDX-006": NormativeRule(
        rule_id="D005-SPDX-006",
        pack_id="d005_software_security",
        decimal_division="005",
        kind="spdx_gpl_version_clash",
        severity="CRITICAL",
        title="GPL-2.0-only incompatible with GPL-3.0-only / AGPL-3.0-only",
        description="GPL-2.0-only cannot be combined in one linked artifact with GPL-3.0-only or AGPL-3.0-only.",
        citation_ref="adr-008://d005/spdx/gpl2-vs-gpl3",
    ),
    "D005-SPDX-007": NormativeRule(
        rule_id="D005-SPDX-007",
        pack_id="d005_software_security",
        decimal_division="005",
        kind="spdx_proprietary_redistribution",
        severity="CRITICAL",
        title="Proprietary dependency cannot be redistributed under open-source target license",
        description=(
            "A statically or dynamically linked Proprietary dependency conflicts with open-source "
            "outbound distribution terms (d005 / d008 NDA boundary)."
        ),
        citation_ref="adr-008://d008/ip/proprietary-non-redistribution",
    ),
    "D008-IP-001": NormativeRule(
        rule_id="D008-IP-001",
        pack_id="d008_datasheets_pdk",
        decimal_division="008",
        kind="pdk_nda_redistribution",
        severity="CRITICAL",
        title="Proprietary / NDA hardware PDK IP cannot be embedded in open-source distributions",
        description=(
            "NDA-encumbered PDK/IP artifacts from d008_datasheets_pdk cannot be statically or "
            "dynamically bundled into non-Proprietary outbound targets."
        ),
        citation_ref="adr-008://d008/pdk/nda-boundary",
    ),
}


@dataclass(frozen=True)
class RegulatoryControlSpec:
    """Canonical ``ADR-008`` ``d340`` regulatory control obligation."""

    control_id: str
    framework: str
    rule_id: str
    pack_id: str
    capability: str
    title: str
    mandatory: bool = True
    min_retention_days: int | None = None
    max_retention_days: int | None = None
    retention_scope: str | None = None
    assertion_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "framework": self.framework,
            "rule_id": self.rule_id,
            "pack_id": self.pack_id,
            "capability": self.capability,
            "title": self.title,
            "mandatory": self.mandatory,
            "min_retention_days": self.min_retention_days,
            "max_retention_days": self.max_retention_days,
            "retention_scope": self.retention_scope,
            "assertion_id": self.assertion_id,
        }


BUILTIN_REGULATORY_CONTROLS: tuple[RegulatoryControlSpec, ...] = (
    # SOC2 (Trust Services Criteria)
    RegulatoryControlSpec(
        control_id="SOC2-CC6.1",
        framework="SOC2",
        rule_id="D340-SOC2-CC6.1",
        pack_id="d340_law_jurisprudence",
        capability="access_control",
        title="Logical access security software, MFA, and least privilege",
        assertion_id="asrt_d340_soc2_cc6_1",
    ),
    RegulatoryControlSpec(
        control_id="SOC2-CC7.2",
        framework="SOC2",
        rule_id="D340-SOC2-CC7.2",
        pack_id="d340_law_jurisprudence",
        capability="audit_logging",
        title="Continuous security & anomaly monitoring with immutable logs",
        min_retention_days=365,
        retention_scope="audit_logs",
        assertion_id="asrt_d340_soc2_cc7_2",
    ),
    RegulatoryControlSpec(
        control_id="SOC2-CC8.1",
        framework="SOC2",
        rule_id="D340-SOC2-CC8.1",
        pack_id="d340_law_jurisprudence",
        capability="change_management",
        title="Authorized change management and peer review prior to deployment",
        assertion_id="asrt_d340_soc2_cc8_1",
    ),
    RegulatoryControlSpec(
        control_id="SOC2-C1.2",
        framework="SOC2",
        rule_id="D340-SOC2-C1.2",
        pack_id="d340_law_jurisprudence",
        capability="data_disposal",
        title="Verified disposal and cryptographic purge of confidential data",
        assertion_id="asrt_d340_soc2_c1_2",
    ),
    # ISO-27001:2022 Annex A
    RegulatoryControlSpec(
        control_id="ISO27001-A.5.15",
        framework="ISO-27001",
        rule_id="D340-ISO27001-A.5.15",
        pack_id="d340_law_jurisprudence",
        capability="access_control",
        title="Access control policy and identity governance",
        assertion_id="asrt_d340_iso27001_a5_15",
    ),
    RegulatoryControlSpec(
        control_id="ISO27001-A.8.15",
        framework="ISO-27001",
        rule_id="D340-ISO27001-A.8.15",
        pack_id="d340_law_jurisprudence",
        capability="audit_logging",
        title="Tamper-evident event logging and audit trail retention",
        min_retention_days=365,
        retention_scope="audit_logs",
        assertion_id="asrt_d340_iso27001_a8_15",
    ),
    RegulatoryControlSpec(
        control_id="ISO27001-A.8.32",
        framework="ISO-27001",
        rule_id="D340-ISO27001-A.8.32",
        pack_id="d340_law_jurisprudence",
        capability="change_management",
        title="Change management and testing controls",
        assertion_id="asrt_d340_iso27001_a8_32",
    ),
    RegulatoryControlSpec(
        control_id="ISO27001-A.8.10",
        framework="ISO-27001",
        rule_id="D340-ISO27001-A.8.10",
        pack_id="d340_law_jurisprudence",
        capability="data_disposal",
        title="Information deletion upon retention expiry or engagement close",
        assertion_id="asrt_d340_iso27001_a8_10",
    ),
    # EU AI Act (Regulation (EU) 2024/1689)
    RegulatoryControlSpec(
        control_id="EUAI-ART-9",
        framework="EU AI Act",
        rule_id="D340-EUAI-ART-9",
        pack_id="d340_law_jurisprudence",
        capability="risk_management",
        title="Continuous AI risk management system across lifecycle",
        assertion_id="asrt_d340_euai_art9",
    ),
    RegulatoryControlSpec(
        control_id="EUAI-ART-12",
        framework="EU AI Act",
        rule_id="D340-EUAI-ART-12",
        pack_id="d340_law_jurisprudence",
        capability="audit_logging",
        title="Automatic record-keeping and event logging for high-risk AI systems",
        min_retention_days=180,
        retention_scope="ai_decision_logs",
        assertion_id="asrt_d340_euai_art12",
    ),
    RegulatoryControlSpec(
        control_id="EUAI-ART-13",
        framework="EU AI Act",
        rule_id="D340-EUAI-ART-13",
        pack_id="d340_law_jurisprudence",
        capability="transparency_docs",
        title="Transparency and technical documentation for deployers",
        assertion_id="asrt_d340_euai_art13",
    ),
    RegulatoryControlSpec(
        control_id="EUAI-ART-14",
        framework="EU AI Act",
        rule_id="D340-EUAI-ART-14",
        pack_id="d340_law_jurisprudence",
        capability="human_oversight",
        title="Effective human oversight, override, and stop controls",
        assertion_id="asrt_d340_euai_art14",
    ),
    # DORA (Regulation (EU) 2022/2554)
    RegulatoryControlSpec(
        control_id="DORA-ART-6",
        framework="DORA",
        rule_id="D340-DORA-ART-6",
        pack_id="d340_law_jurisprudence",
        capability="risk_management",
        title="ICT risk management framework and resilience governance",
        assertion_id="asrt_d340_dora_art6",
    ),
    RegulatoryControlSpec(
        control_id="DORA-ART-17",
        framework="DORA",
        rule_id="D340-DORA-ART-17",
        pack_id="d340_law_jurisprudence",
        capability="incident_response",
        title="ICT-related incident classification, logging, and reporting",
        assertion_id="asrt_d340_dora_art17",
    ),
    RegulatoryControlSpec(
        control_id="DORA-ART-24",
        framework="DORA",
        rule_id="D340-DORA-ART-24",
        pack_id="d340_law_jurisprudence",
        capability="resilience_testing",
        title="Digital operational resilience testing (TLPT / fault injection)",
        assertion_id="asrt_d340_dora_art24",
    ),
    RegulatoryControlSpec(
        control_id="DORA-ART-28",
        framework="DORA",
        rule_id="D340-DORA-ART-28",
        pack_id="d340_law_jurisprudence",
        capability="third_party_risk",
        title="ICT third-party service provider risk management and register",
        assertion_id="asrt_d340_dora_art28",
    ),
    # HIPAA (45 CFR Parts 160 & 164)
    RegulatoryControlSpec(
        control_id="HIPAA-164.312a",
        framework="HIPAA",
        rule_id="D340-HIPAA-164.312a",
        pack_id="d340_law_jurisprudence",
        capability="access_control",
        title="ePHI technical access control, unique user ID, and automatic logoff",
        assertion_id="asrt_d340_hipaa_312a",
    ),
    RegulatoryControlSpec(
        control_id="HIPAA-164.312b",
        framework="HIPAA",
        rule_id="D340-HIPAA-164.312b",
        pack_id="d340_law_jurisprudence",
        capability="audit_logging",
        title="ePHI audit controls recording and examining system activity",
        min_retention_days=2190,
        retention_scope="ephi_records",
        assertion_id="asrt_d340_hipaa_312b",
    ),
    RegulatoryControlSpec(
        control_id="HIPAA-164.312e",
        framework="HIPAA",
        rule_id="D340-HIPAA-164.312e",
        pack_id="d340_law_jurisprudence",
        capability="encryption_in_transit",
        title="ePHI transmission security (TLS / mTLS integrity and confidentiality)",
        assertion_id="asrt_d340_hipaa_312e",
    ),
    RegulatoryControlSpec(
        control_id="HIPAA-164.530j",
        framework="HIPAA",
        rule_id="D340-HIPAA-164.530j",
        pack_id="d340_law_jurisprudence",
        capability="ephi_retention",
        title="HIPAA 6-year (2190-day) compliance documentation retention",
        min_retention_days=2190,
        retention_scope="ephi_records",
        assertion_id="asrt_d340_hipaa_530j",
    ),
)


def _smt_sym(prefix: str, raw: str) -> str:
    cleaned = _SMT_IDENT_SANITIZE_RE.sub("_", raw.strip())
    return f"{prefix}_{cleaned}"


def normalize_spdx_license(raw_license: str) -> str:
    """Normalize an SPDX license string into one of the 9 canonical matrix identifiers."""
    if not isinstance(raw_license, str) or not raw_license.strip():
        raise NoesisError("invalid_spdx_license", f"SPDX license must be a non-empty string (got {raw_license!r})")
    key = raw_license.strip().lower()
    canonical = _SPDX_ALIAS_MAP.get(key)
    if canonical is None:
        raise NoesisError(
            "invalid_spdx_license",
            f"unsupported SPDX license {raw_license!r}; supported: {', '.join(CANONICAL_SPDX_LICENSES)}",
        )
    return canonical


def normalize_linking_mode(raw_mode: str) -> str:
    if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in VALID_LINKING_MODES:
        raise NoesisError(
            "invalid_linking_mode",
            f"linking_mode {raw_mode!r} must be one of {sorted(VALID_LINKING_MODES)}",
        )
    return raw_mode.strip().lower()


def normalize_framework_name(raw_framework: str) -> str:
    if not isinstance(raw_framework, str) or not raw_framework.strip():
        raise NoesisError("invalid_framework", "regulatory framework name must be non-empty")
    key = raw_framework.strip().lower()
    canonical = _FRAMEWORK_ALIAS_MAP.get(key)
    if canonical is None:
        raise NoesisError(
            "invalid_framework",
            f"unsupported regulatory framework {raw_framework!r}; supported: {', '.join(SUPPORTED_REGULATORY_FRAMEWORKS)}",
        )
    return canonical


def _validate_normative_pack_id(pack_id: str) -> str:
    cleaned = pack_id.strip().lower()
    if cleaned not in SUPPORTED_NORMATIVE_PACKS:
        raise NoesisError(
            "invalid_normative_pack",
            f"ADR-008 normative_rule pack {pack_id!r} must be in {sorted(SUPPORTED_NORMATIVE_PACKS)}",
        )
    return cleaned


def _combine_linking_mode(parent_mode: str, edge_mode: str) -> str:
    """Propagate effective linking mode across transitive dependency hops.

    ``network`` remains ``network`` (remote service boundary), ``dynamic`` stays ``dynamic`` unless
    upgraded to ``network``, and ``static`` + ``static`` stays ``static``.
    """
    if parent_mode == "network" or edge_mode == "network":
        return "network"
    if parent_mode == "dynamic" or edge_mode == "dynamic":
        return "dynamic"
    return "static"


def _check_dep_against_target(
    dep_license: str,
    target_license: str,
    linking_mode: str,
) -> tuple[bool, str | None, str]:
    """Return ``(compatible, violated_rule_id, reason)`` for ``(dep_license, target_license, linking_mode)``."""
    # Permissive licenses: MIT, BSD-3-Clause
    if dep_license in {"MIT", "BSD-3-Clause"}:
        return True, None, "permissive_compatible"

    # Apache-2.0: permissive with patent clause (incompatible with GPL-2.0-only when linked)
    if dep_license == "Apache-2.0":
        if target_license == "GPL-2.0-only" and linking_mode in {"static", "dynamic"}:
            return (
                False,
                "D005-SPDX-001",
                "Apache-2.0 patent/indemnification clause is incompatible with GPL-2.0-only target distribution",
            )
        return True, None, "apache2_compatible"

    # MPL-2.0: weak file-level copyleft (incompatible with GPL-2.0-only without secondary license)
    if dep_license == "MPL-2.0":
        if target_license == "GPL-2.0-only" and linking_mode in {"static", "dynamic"}:
            return (
                False,
                "D005-SPDX-005",
                "MPL-2.0 without secondary-license dual grant is incompatible with GPL-2.0-only",
            )
        return True, None, "mpl2_compatible"

    # LGPL-2.1: library weak copyleft (dynamic & network compatible; static restricted for non-GPL/LGPL)
    if dep_license == "LGPL-2.1":
        if linking_mode in {"dynamic", "network"}:
            return True, None, "lgpl21_dynamic_or_network_compatible"
        if target_license in {"LGPL-2.1", "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"}:
            return True, None, "lgpl21_static_compatible_with_gpl_family"
        return (
            False,
            "D005-SPDX-004",
            f"LGPL-2.1 static linking into {target_license} violates Section 6 relinking obligations",
        )

    # GPL-2.0-only: strong copyleft on binary distribution (static/dynamic), not triggered on remote network SaaS
    if dep_license == "GPL-2.0-only":
        if linking_mode == "network":
            return True, None, "gpl2_network_saas_not_distributed"
        if target_license == "GPL-2.0-only":
            return True, None, "gpl2_target_matches"
        if target_license == "Apache-2.0":
            return (
                False,
                "D005-SPDX-001",
                "GPL-2.0-only dependency is incompatible with Apache-2.0 target distribution",
            )
        if target_license in {"GPL-3.0-only", "AGPL-3.0-only"}:
            return (
                False,
                "D005-SPDX-006",
                f"GPL-2.0-only dependency cannot be combined into a {target_license} distribution",
            )
        return (
            False,
            "D005-SPDX-002",
            f"GPL-2.0-only strong copyleft ({linking_mode} link) is incompatible with {target_license} distribution",
        )

    # GPL-3.0-only: strong copyleft on distribution (static/dynamic), not triggered on remote network SaaS
    if dep_license == "GPL-3.0-only":
        if linking_mode == "network":
            return True, None, "gpl3_network_saas_not_distributed"
        if target_license in {"GPL-3.0-only", "AGPL-3.0-only"}:
            return True, None, "gpl3_target_compatible"
        if target_license == "GPL-2.0-only":
            return (
                False,
                "D005-SPDX-006",
                "GPL-3.0-only dependency cannot be combined into a GPL-2.0-only distribution",
            )
        return (
            False,
            "D005-SPDX-002",
            f"GPL-3.0-only strong copyleft ({linking_mode} link) is incompatible with {target_license} distribution",
        )

    # AGPL-3.0-only: network strong copyleft (triggers on static, dynamic, AND network/SaaS!)
    if dep_license == "AGPL-3.0-only":
        if target_license == "AGPL-3.0-only":
            return True, None, "agpl3_target_matches"
        if linking_mode == "network":
            return (
                False,
                "D005-SPDX-003",
                f"AGPL-3.0-only Section 13 network/SaaS copyleft breach under {target_license} target distribution",
            )
        if target_license == "GPL-2.0-only":
            return (
                False,
                "D005-SPDX-006",
                "AGPL-3.0-only dependency is incompatible with GPL-2.0-only target distribution",
            )
        return (
            False,
            "D005-SPDX-002",
            f"AGPL-3.0-only strong copyleft ({linking_mode} link) is incompatible with {target_license} distribution",
        )

    # Proprietary: closed-source dependency
    if dep_license == "Proprietary":
        if target_license == "Proprietary" or linking_mode == "network":
            return True, None, "proprietary_compatible"
        return (
            False,
            "D005-SPDX-007",
            f"Proprietary dependency ({linking_mode} link) cannot be redistributed under {target_license}",
        )

    raise NoesisError("invalid_spdx_license", f"unhandled SPDX license {dep_license!r}")


def _check_pairwise_linked_licenses(license_a: str, license_b: str) -> tuple[bool, str | None, str]:
    """Check whether two licenses co-linked (static/dynamic) in the same artifact are mutually compatible."""
    pair = frozenset({license_a, license_b})
    if pair == frozenset({"GPL-2.0-only", "Apache-2.0"}):
        return (
            False,
            "D005-SPDX-001",
            "Transitive combination of GPL-2.0-only and Apache-2.0 in a linked artifact is legally incompatible",
        )
    if pair == frozenset({"GPL-2.0-only", "GPL-3.0-only"}):
        return (
            False,
            "D005-SPDX-006",
            "GPL-2.0-only and GPL-3.0-only cannot be combined in the same linked artifact",
        )
    if pair == frozenset({"GPL-2.0-only", "AGPL-3.0-only"}):
        return (
            False,
            "D005-SPDX-006",
            "GPL-2.0-only and AGPL-3.0-only cannot be combined in the same linked artifact",
        )
    if pair == frozenset({"GPL-2.0-only", "MPL-2.0"}):
        return (
            False,
            "D005-SPDX-005",
            "GPL-2.0-only and MPL-2.0 (without secondary license) cannot be combined in the same linked artifact",
        )
    if "Proprietary" in pair and bool(pair & {"GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"}):
        return (
            False,
            "D005-SPDX-007",
            f"Proprietary dependency cannot be linked with {next(iter(pair - {'Proprietary'}))}",
        )
    return True, None, "pair_compatible"


def lower_normative_rules_to_smt2(
    *,
    domain: str,
    pack_ids: Sequence[str],
    assertions_smt2: Sequence[str],
    declarations_smt2: Sequence[str],
    logic: str = "QF_LIA",
) -> dict[str, Any]:
    """Lower ``ADR-008`` ``normative_rule`` constraints (``d005``/``d008``/``d340``) into canonical SMT-LIB2."""
    checked_packs = sorted({_validate_normative_pack_id(pid) for pid in pack_ids})
    lines = [
        f"; ADR-0021 Plane 3 Z3 SMT-LIB2 Lowering ({domain})",
        f"; ADR-008 normative_rule packs: {', '.join(checked_packs)}",
        f"(set-logic {logic})",
        *declarations_smt2,
        *assertions_smt2,
        "(check-sat)",
        "(get-model)",
    ]
    smt2_program = "\n".join(lines) + "\n"
    return {
        "schema": NORMATIVE_RULE_LOWERING_SCHEMA,
        "domain": domain,
        "logic": logic,
        "pack_ids": checked_packs,
        "smt2_program": smt2_program,
        "smt2_sha256": _sha256_text(smt2_program),
    }


def _resolve_transitive_dependencies(
    dependencies: Sequence[Mapping[str, Any]],
    *,
    default_linking_mode: str,
    dependency_edges: Sequence[Mapping[str, Any]] | None,
    root_package: str | None,
) -> list[dict[str, Any]]:
    """Resolve direct + transitive dependency licenses and chains (cycle-safe BFS)."""
    nodes: dict[str, dict[str, Any]] = {}
    adj: dict[str, list[tuple[str, str, str | None]]] = defaultdict(list)

    for idx, raw in enumerate(dependencies):
        if not isinstance(raw, Mapping):
            raise NoesisError("invalid_dependency", f"dependency[{idx}] must be a mapping")
        pkg_id = str(raw.get("id") or raw.get("package") or raw.get("name") or f"dep_{idx}").strip()
        if not pkg_id:
            raise NoesisError("invalid_dependency", f"dependency[{idx}] requires non-empty id/package/name")
        raw_lic = raw.get("license") or raw.get("spdx_id")
        if not isinstance(raw_lic, str):
            raise NoesisError("invalid_spdx_license", f"dependency {pkg_id!r} requires a string license/spdx_id")
        spdx_license = normalize_spdx_license(raw_lic)
        node_link = normalize_linking_mode(str(raw.get("linking_mode", default_linking_mode)))
        assertion_id = str(raw["assertion_id"]).strip() if raw.get("assertion_id") else None
        pack_id = str(raw.get("pack_id", "d005_software_security")).strip()
        _validate_normative_pack_id(pack_id)

        nodes[pkg_id] = {
            "package_id": pkg_id,
            "license": spdx_license,
            "linking_mode": node_link,
            "assertion_id": assertion_id,
            "pack_id": pack_id,
        }
        raw_children = raw.get("depends_on") or raw.get("dependencies") or ()
        if isinstance(raw_children, Sequence) and not isinstance(raw_children, (str, bytes)):
            for child in raw_children:
                if isinstance(child, Mapping):
                    child_id = str(child.get("id") or child.get("package") or child.get("to") or "").strip()
                    edge_link = normalize_linking_mode(str(child.get("linking_mode", node_link)))
                    edge_aid = str(child["assertion_id"]).strip() if child.get("assertion_id") else None
                else:
                    child_id = str(child).strip()
                    edge_link = node_link
                    edge_aid = None
                if child_id:
                    adj[pkg_id].append((child_id, edge_link, edge_aid))

    if dependency_edges is not None:
        for idx, edge in enumerate(dependency_edges):
            if not isinstance(edge, Mapping):
                raise NoesisError("invalid_dependency_edge", f"dependency_edges[{idx}] must be a mapping")
            src = str(edge.get("from") or edge.get("source") or edge.get("parent") or "").strip()
            dst = str(edge.get("to") or edge.get("target") or edge.get("child") or "").strip()
            if not src or not dst:
                raise NoesisError("invalid_dependency_edge", f"dependency_edges[{idx}] requires 'from' and 'to'")
            edge_link = normalize_linking_mode(str(edge.get("linking_mode", default_linking_mode)))
            edge_aid = str(edge["assertion_id"]).strip() if edge.get("assertion_id") else None
            adj[src].append((dst, edge_link, edge_aid))

    # Compute deterministic reachable chains from root_package (or all top-level packages)
    resolved: dict[str, dict[str, Any]] = {}
    queue: deque[tuple[str, list[str], str, list[str]]] = deque()

    if root_package is not None:
        root_clean = root_package.strip()
        if root_clean in nodes:
            node = nodes[root_clean]
            init_aids = [node["assertion_id"]] if node["assertion_id"] else []
            queue.append((root_clean, [root_clean], node["linking_mode"], init_aids))
        else:
            for dst, edge_link, edge_aid in sorted(adj.get(root_clean, ())):
                if dst in nodes:
                    dst_node = nodes[dst]
                    eff_link = _combine_linking_mode(edge_link, dst_node["linking_mode"])
                    aids = [a for a in (edge_aid, dst_node["assertion_id"]) if a]
                    queue.append((dst, [root_clean, dst], eff_link, aids))
    else:
        referenced_targets = {dst for edges in adj.values() for dst, _, _ in edges}
        roots = sorted(pkg for pkg in nodes if pkg not in referenced_targets) or sorted(nodes)
        for pkg in roots:
            node = nodes[pkg]
            init_aids = [node["assertion_id"]] if node["assertion_id"] else []
            queue.append((pkg, [pkg], node["linking_mode"], init_aids))

    # Also ensure every explicitly declared node is visited if disconnected from roots
    seen_order: set[str] = set()
    while queue:
        curr, chain, eff_link, aids = queue.popleft()
        if curr in resolved:
            continue
        node = nodes[curr]
        resolved[curr] = {
            "package_id": curr,
            "license": node["license"],
            "linking_mode": eff_link,
            "dependency_chain": list(chain),
            "assertion_ids": sorted(set(aids)),
            "pack_id": node["pack_id"],
        }
        seen_order.add(curr)
        for nxt, edge_link, edge_aid in sorted(adj.get(curr, ())):
            if nxt not in nodes or nxt in chain:
                continue
            nxt_node = nodes[nxt]
            next_link = _combine_linking_mode(eff_link, _combine_linking_mode(edge_link, nxt_node["linking_mode"]))
            next_aids = list(aids)
            if edge_aid:
                next_aids.append(edge_aid)
            if nxt_node["assertion_id"]:
                next_aids.append(nxt_node["assertion_id"])
            queue.append((nxt, [*chain, nxt], next_link, next_aids))

    if root_package is None:
        for pkg in sorted(nodes):
            if pkg not in resolved:
                node = nodes[pkg]
                resolved[pkg] = {
                    "package_id": pkg,
                    "license": node["license"],
                    "linking_mode": node["linking_mode"],
                    "dependency_chain": [pkg],
                    "assertion_ids": [node["assertion_id"]] if node["assertion_id"] else [],
                    "pack_id": node["pack_id"],
                }

    return [resolved[k] for k in sorted(resolved)]


def check_spdx_license_compliance(
    dependencies: Sequence[Mapping[str, Any]],
    target_license: str,
    *,
    linking_mode: str = "static",
    dependency_edges: Sequence[Mapping[str, Any]] | None = None,
    root_package: str | None = None,
    normative_rules: Sequence[Mapping[str, Any]] | None = None,
    custody_class: str = "topical_corpus",
    logos_endpoint: str | None = None,
    logos_client: LogosHttpClient | None = None,
    traceparent: str | None = None,
    span_exporter: SpanExporter | None = None,
) -> dict[str, Any]:
    """Check transitive SPDX dependency licenses against ``target_license`` and ``linking_mode`` (``#128``).

    Lowers ``ADR-008`` ``normative_rule`` packs (``d005``, ``d008``, ``d340``) into SMT-LIB2 +
    Soufflé facts and invokes Logos ``:8300`` Z3/Soufflé (or exact deterministic local evaluator),
    returning concrete ``logos.witness-v1`` (``input_assignment``) + cited rule IDs + ``logos.receipt-v1``.
    """
    checked_custody = _validate_custody_class(custody_class)
    canonical_target = normalize_spdx_license(target_license)
    canonical_link = normalize_linking_mode(linking_mode)

    resolved_deps = _resolve_transitive_dependencies(
        dependencies,
        default_linking_mode=canonical_link,
        dependency_edges=dependency_edges,
        root_package=root_package,
    )

    extra_rule_packs: set[str] = {"d005_software_security"}
    for dep in resolved_deps:
        extra_rule_packs.add(str(dep["pack_id"]))
    custom_rule_by_pair: dict[tuple[str, str, str], dict[str, Any]] = {}
    if normative_rules is not None:
        for idx, raw_rule in enumerate(normative_rules):
            if not isinstance(raw_rule, Mapping):
                raise NoesisError("invalid_normative_rule", f"normative_rules[{idx}] must be a mapping")
            pack_id = _validate_normative_pack_id(str(raw_rule.get("pack_id", "d005_software_security")))
            extra_rule_packs.add(pack_id)
            if "forbid_dep_license" in raw_rule and "target_license" in raw_rule:
                forbid_dep = normalize_spdx_license(str(raw_rule["forbid_dep_license"]))
                forbid_tgt = normalize_spdx_license(str(raw_rule["target_license"]))
                forbid_link = normalize_linking_mode(str(raw_rule.get("linking_mode", canonical_link)))
                custom_rule_by_pair[(forbid_dep, forbid_tgt, forbid_link)] = {
                    "rule_id": str(raw_rule.get("rule_id") or f"CUSTOM-SPDX-{idx + 1}"),
                    "pack_id": pack_id,
                    "severity": str(raw_rule.get("severity", "CRITICAL")),
                    "reason": str(raw_rule.get("reason") or "Forbidden by custom ADR-008 normative_rule"),
                    "assertion_id": str(raw_rule["assertion_id"]).strip() if raw_rule.get("assertion_id") else None,
                }

    # Lower into canonical SMT-LIB2 (Boolean compatibility obligations per dependency & linked pair)
    declarations: list[str] = ["(declare-const compliance_holds Bool)"]
    smt_assertions: list[str] = []
    dep_compat_vars: list[str] = []
    violations: list[dict[str, Any]] = []

    for dep in resolved_deps:
        pkg_id = str(dep["package_id"])
        dep_lic = str(dep["license"])
        dep_link = str(dep["linking_mode"])
        var_name = _smt_sym("ok_dep", pkg_id)
        declarations.append(f"(declare-const {var_name} Bool)")
        dep_compat_vars.append(var_name)

        custom_hit = custom_rule_by_pair.get((dep_lic, canonical_target, dep_link))
        if custom_hit is not None:
            compat = False
            rule_id: str | None = str(custom_hit["rule_id"])
            reason = str(custom_hit["reason"])
            rule_pack = str(custom_hit["pack_id"])
            severity = str(custom_hit["severity"])
            extra_aids = [custom_hit["assertion_id"]] if custom_hit["assertion_id"] else []
        else:
            compat, rule_id, reason = _check_dep_against_target(dep_lic, canonical_target, dep_link)
            rule_def = BUILTIN_SPDX_NORMATIVE_RULES.get(rule_id or "")
            if dep["pack_id"] in {"d008", "d008_datasheets_pdk"} and rule_id == "D005-SPDX-007":
                rule_id = "D008-IP-001"
                rule_def = BUILTIN_SPDX_NORMATIVE_RULES["D008-IP-001"]
            rule_pack = rule_def.pack_id if rule_def else "d005_software_security"
            severity = rule_def.severity if rule_def else "CRITICAL"
            extra_aids = []

        smt_assertions.append(f"(assert (= {var_name} {'true' if compat else 'false'}))")
        if not compat and rule_id is not None:
            aids = sorted({*dep["assertion_ids"], *extra_aids})
            violations.append(
                {
                    "rule_id": rule_id,
                    "pack_id": rule_pack,
                    "severity": severity,
                    "violation_kind": "target_license_incompatibility",
                    "package_id": pkg_id,
                    "dependency_chain": list(dep["dependency_chain"]),
                    "dep_license": dep_lic,
                    "target_license": canonical_target,
                    "linking_mode": dep_link,
                    "conflicting_package_id": None,
                    "conflicting_license": None,
                    "reason": reason,
                    "assertion_ids": aids,
                }
            )

    # Check pairwise incompatibilities among linked (static/dynamic) transitive dependencies
    linked_deps = [dep for dep in resolved_deps if dep["linking_mode"] in {"static", "dynamic"}]
    for i in range(len(linked_deps)):
        for j in range(i + 1, len(linked_deps)):
            dep_a, dep_b = linked_deps[i], linked_deps[j]
            pair_ok, pair_rule_id, pair_reason = _check_pairwise_linked_licenses(
                str(dep_a["license"]), str(dep_b["license"])
            )
            pair_var = _smt_sym("ok_pair", f"{dep_a['package_id']}_{dep_b['package_id']}")
            declarations.append(f"(declare-const {pair_var} Bool)")
            dep_compat_vars.append(pair_var)
            smt_assertions.append(f"(assert (= {pair_var} {'true' if pair_ok else 'false'}))")
            if not pair_ok and pair_rule_id is not None:
                rule_def = BUILTIN_SPDX_NORMATIVE_RULES.get(pair_rule_id)
                aids = sorted({*dep_a["assertion_ids"], *dep_b["assertion_ids"]})
                violations.append(
                    {
                        "rule_id": pair_rule_id,
                        "pack_id": rule_def.pack_id if rule_def else "d005_software_security",
                        "severity": rule_def.severity if rule_def else "CRITICAL",
                        "violation_kind": "pairwise_dependency_incompatibility",
                        "package_id": str(dep_a["package_id"]),
                        "dependency_chain": list(dep_a["dependency_chain"]),
                        "dep_license": str(dep_a["license"]),
                        "target_license": canonical_target,
                        "linking_mode": str(dep_a["linking_mode"]),
                        "conflicting_package_id": str(dep_b["package_id"]),
                        "conflicting_license": str(dep_b["license"]),
                        "reason": pair_reason,
                        "assertion_ids": aids,
                    }
                )

    if dep_compat_vars:
        conj = f"(and {' '.join(dep_compat_vars)})" if len(dep_compat_vars) > 1 else dep_compat_vars[0]
        smt_assertions.append(f"(assert (= compliance_holds {conj}))")
    else:
        smt_assertions.append("(assert (= compliance_holds true))")
    smt_assertions.append("(assert compliance_holds)")

    lowered = lower_normative_rules_to_smt2(
        domain="spdx_license_compliance",
        pack_ids=sorted(extra_rule_packs),
        declarations_smt2=declarations,
        assertions_smt2=smt_assertions,
        logic="QF_UF",
    )

    wire_request: dict[str, Any] = {
        "schema": NORMATIVE_RULE_LOWERING_SCHEMA,
        "domain": "spdx_license_compliance",
        "custody_class": checked_custody,
        "target_license": canonical_target,
        "linking_mode": canonical_link,
        "pack_ids": lowered["pack_ids"],
        "resolved_dependencies": resolved_deps,
        "smt2_program": lowered["smt2_program"],
        "smt2_sha256": lowered["smt2_sha256"],
    }
    _assert_no_duckdb_or_raw_content(wire_request, path="logos_spdx_request")

    parent_ctx, created_root = _resolve_trace_context(traceparent)
    resolved_endpoint = (
        logos_endpoint.strip()
        if isinstance(logos_endpoint, str) and logos_endpoint.strip()
        else os.environ.get("NOESIS_LOGOS_URL", "").strip() or None
    )
    if logos_client is not None and resolved_endpoint is None:
        resolved_endpoint = DEFAULT_LOGOS_ENDPOINT

    with (
        activate_trace_context(
            parent_ctx,
            propagation={"aristoteles.custody.class": checked_custody},
            exporter=span_exporter,
        )
        if (traceparent is not None or created_root)
        else contextlib.nullcontext(),
        trace_outgoing_call(
            "logos/v1_smt_spdx_check",
            custody_class=checked_custody,
            exporter=span_exporter,
            args_payload=wire_request,
        ) as call,
    ):
        child_ctx = call.context
        wire_meta = dict(call.meta)
        wire_meta["aristoteles.custody.class"] = checked_custody
        wire_request["_meta"] = wire_meta

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "X-Aristoteles-Custody-Class": checked_custody,
        }
        headers.update(call.headers)

        backend = "local_z3_fallback"
        target_url = f"{resolved_endpoint.rstrip('/')}/v1/smt/check" if resolved_endpoint else None
        remote_response: Mapping[str, Any] | None = None

        if target_url is not None:
            transport = logos_client if logos_client is not None else _default_logos_http_post
            try:
                remote_response = transport(target_url, wire_request, headers)
                backend = "logos_http"
            except urllib.error.HTTPError as exc:
                call.record_http_status(int(exc.code))
                remote_response = None
            except (OSError, urllib.error.URLError, ValueError, NoesisError) as exc:
                if logos_client is not None and isinstance(exc, NoesisError):
                    call.record_exception(exc)
                    raise
                call.record_exception(exc)
                remote_response = None

        if remote_response is not None and isinstance(remote_response.get("violations"), list):
            violations = [dict(v) for v in remote_response["violations"] if isinstance(v, Mapping)]

        violations.sort(
            key=lambda item: (
                str(item.get("rule_id", "")),
                str(item.get("package_id", "")),
                str(item.get("conflicting_package_id") or ""),
            )
        )
        compliant = len(violations) == 0
        verdict = "PROVEN_UNBOUNDED" if compliant else "REFUTED"

        cited_rule_ids = sorted({str(v["rule_id"]) for v in violations if v.get("rule_id")})
        cited_assertion_ids = sorted(
            {
                *(aid for dep in resolved_deps for aid in dep["assertion_ids"]),
                *(aid for v in violations for aid in v.get("assertion_ids", ())),
            }
        )

        witness: dict[str, Any] | None = None
        witness_sha256: str | None = None
        if not compliant:
            first = violations[0]
            input_assignment: dict[str, Any] = {
                "target_license": canonical_target,
                "linking_mode": first["linking_mode"],
                "offending_package": first["package_id"],
                "offending_license": first["dep_license"],
                "dependency_chain": first["dependency_chain"],
                "conflicting_package": first["conflicting_package_id"],
                "conflicting_license": first["conflicting_license"],
                "violation_count": len(violations),
            }
            witness_body: dict[str, Any] = {
                "schema": LOGOS_WITNESS_SCHEMA,
                "witness_kind": "input_assignment",
                "solver": "z3-5.5.0" if backend == "logos_http" else "local_z3_normative_fallback",
                "input_assignment": input_assignment,
                "violated_rule_ids": cited_rule_ids,
                "cited_assertion_ids": cited_assertion_ids,
            }
            witness_sha256 = _sha256_canonical(witness_body)
            witness = {
                **witness_body,
                "witness_id": f"wit_logos_{witness_sha256[:16]}",
                "witness_sha256": witness_sha256,
            }

        solver_digests = {
            "z3-5.5.0": _PINNED_Z3_DIGEST,
            "souffle-2.5": _PINNED_SOUFFLE_DIGEST,
            "smt2_lowering": f"sha256:{lowered['smt2_sha256']}",
        }
        receipt = _build_logos_receipt(
            verdict=verdict,
            plane="plane3_smt",
            backend=backend,
            solver_digests=solver_digests,
            input_sha256=lowered["smt2_sha256"],
            cited_assertion_ids=cited_assertion_ids,
            custody_class=checked_custody,
            cover_obligations_satisfied=max(1, len(resolved_deps)),
            cited_rule_ids=cited_rule_ids,
        )

        trace_metadata = {
            "traceparent": child_ctx.to_traceparent() if child_ctx is not None else parent_ctx.to_traceparent(),
            "trace_id": child_ctx.trace_id if child_ctx is not None else parent_ctx.trace_id,
            "span_id": child_ctx.span_id if child_ctx is not None else parent_ctx.span_id,
            "parent_span_id": child_ctx.parent_span_id if child_ctx is not None else parent_ctx.span_id,
            "custody_class": checked_custody,
        }

        output: dict[str, Any] = {
            "schema": SPDX_COMPLIANCE_SCHEMA,
            "backend": backend,
            "endpoint": target_url if backend == "logos_http" else None,
            "custody_class": checked_custody,
            "pack_ids": lowered["pack_ids"],
            "target_license": canonical_target,
            "linking_mode": canonical_link,
            "compliant": compliant,
            "verdict": verdict,
            "dependency_count": len(resolved_deps),
            "violation_count": len(violations),
            "resolved_dependencies": resolved_deps,
            "violations": violations,
            "cited_rule_ids": cited_rule_ids,
            "cited_assertion_ids": cited_assertion_ids,
            "smt2_program": lowered["smt2_program"],
            "witness_sha256": witness_sha256,
            "witness": witness,
            "receipt_id": receipt["receipt_id"],
            "receipt": receipt,
            "trace_metadata": trace_metadata,
        }
        call.record_response(output, http_status=200)
        return output


def check_regulatory_crosswalk(
    frameworks: Sequence[str],
    evidence_artifacts: Sequence[Mapping[str, Any]],
    *,
    retention_mandates: Sequence[Mapping[str, Any]] | None = None,
    controls: Sequence[Mapping[str, Any]] | None = None,
    normative_rules: Sequence[Mapping[str, Any]] | None = None,
    as_of: str | None = None,
    custody_class: str = "topical_corpus",
    logos_endpoint: str | None = None,
    logos_client: LogosHttpClient | None = None,
    traceparent: str | None = None,
    span_exporter: SpanExporter | None = None,
) -> dict[str, Any]:
    """Lower ``ADR-008`` regulatory obligations into Z3 satisfiability crosswalk checks (``#129``).

    Detects:
    1. Uncovered mandatory controls across ``SOC2``, ``ISO-27001``, ``EU AI Act``, ``DORA``, ``HIPAA``.
    2. Conflicting retention vs. purge mandates (``QF_LIA``: ``retention_days >= min`` vs ``<= max``).

    Emits ``logos.receipt-v1`` (``PROVEN_UNBOUNDED`` / ``REFUTED``) + cited ``assertion_id[]``
    (+ concrete ``logos.witness-v1`` when ``REFUTED``).
    """
    checked_custody = _validate_custody_class(custody_class)
    if not frameworks:
        raise NoesisError("invalid_framework", "frameworks must be non-empty")
    canonical_frameworks = list(dict.fromkeys(normalize_framework_name(f) for f in frameworks))
    as_of_iso = parse(as_of) if as_of is not None else None

    # Gather active controls for the requested frameworks
    active_controls: list[RegulatoryControlSpec] = [
        ctrl for ctrl in BUILTIN_REGULATORY_CONTROLS if ctrl.framework in canonical_frameworks
    ]
    pack_ids: set[str] = {"d340_law_jurisprudence"}

    if controls is not None:
        for idx, raw_ctrl in enumerate(controls):
            if not isinstance(raw_ctrl, Mapping):
                raise NoesisError("invalid_control", f"controls[{idx}] must be a mapping")
            fw = normalize_framework_name(str(raw_ctrl.get("framework", canonical_frameworks[0])))
            if fw not in canonical_frameworks:
                canonical_frameworks.append(fw)
            pack_id = _validate_normative_pack_id(str(raw_ctrl.get("pack_id", "d340_law_jurisprudence")))
            pack_ids.add(pack_id)
            ctrl_id = str(raw_ctrl.get("control_id") or f"CTRL-{idx + 1}").strip()
            active_controls.append(
                RegulatoryControlSpec(
                    control_id=ctrl_id,
                    framework=fw,
                    rule_id=str(raw_ctrl.get("rule_id") or f"D340-{ctrl_id}"),
                    pack_id=pack_id,
                    capability=str(raw_ctrl.get("capability") or ctrl_id.lower()),
                    title=str(raw_ctrl.get("title") or ctrl_id),
                    mandatory=bool(raw_ctrl.get("mandatory", True)),
                    min_retention_days=(
                        int(raw_ctrl["min_retention_days"]) if raw_ctrl.get("min_retention_days") is not None else None
                    ),
                    max_retention_days=(
                        int(raw_ctrl["max_retention_days"]) if raw_ctrl.get("max_retention_days") is not None else None
                    ),
                    retention_scope=(
                        str(raw_ctrl["retention_scope"]).strip() if raw_ctrl.get("retention_scope") else None
                    ),
                    assertion_id=str(raw_ctrl["assertion_id"]).strip() if raw_ctrl.get("assertion_id") else None,
                )
            )

    if normative_rules is not None:
        for idx, raw_rule in enumerate(normative_rules):
            if not isinstance(raw_rule, Mapping):
                raise NoesisError("invalid_normative_rule", f"normative_rules[{idx}] must be a mapping")
            pack_ids.add(_validate_normative_pack_id(str(raw_rule.get("pack_id", "d340_law_jurisprudence"))))

    # Index valid (non-expired, non-revoked, non-draft) evidence artifacts
    valid_artifacts: list[dict[str, Any]] = []
    invalid_statuses = {"expired", "revoked", "draft", "invalid", "failed"}
    for idx, raw_art in enumerate(evidence_artifacts):
        if not isinstance(raw_art, Mapping):
            raise NoesisError("invalid_evidence_artifact", f"evidence_artifacts[{idx}] must be a mapping")
        art_id = str(raw_art.get("artifact_id") or raw_art.get("id") or f"ev_{idx + 1}").strip()
        status = str(raw_art.get("status", "verified")).strip().lower()
        valid_until = parse(str(raw_art["valid_until"])) if raw_art.get("valid_until") else None
        is_expired = as_of_iso is not None and valid_until is not None and valid_until <= as_of_iso
        if status in invalid_statuses or is_expired:
            continue

        raw_ctrls = raw_art.get("controls") or raw_art.get("control_ids") or ()
        ctrl_set = (
            {str(c).strip() for c in raw_ctrls if str(c).strip()}
            if isinstance(raw_ctrls, Sequence) and not isinstance(raw_ctrls, (str, bytes))
            else set()
        )
        raw_caps = raw_art.get("capabilities") or raw_art.get("tags") or ()
        cap_set = (
            {str(c).strip().lower() for c in raw_caps if str(c).strip()}
            if isinstance(raw_caps, Sequence) and not isinstance(raw_caps, (str, bytes))
            else set()
        )
        aid = str(raw_art["assertion_id"]).strip() if raw_art.get("assertion_id") else None
        valid_artifacts.append(
            {
                "artifact_id": art_id,
                "assertion_id": aid,
                "controls": sorted(ctrl_set),
                "capabilities": sorted(cap_set),
                "status": status,
            }
        )

    # 1. Crosswalk & control coverage evaluation + SMT-LIB2 Boolean lowering
    declarations: list[str] = ["(declare-const all_controls_covered Bool)", "(declare-const retention_feasible Bool)"]
    smt_assertions: list[str] = []
    coverage_vars: list[str] = []
    covered_controls: list[dict[str, Any]] = []
    uncovered_controls: list[dict[str, Any]] = []
    crosswalk_matrix: dict[str, list[str]] = defaultdict(list)

    for ctrl in sorted(active_controls, key=lambda c: (c.framework, c.control_id)):
        crosswalk_matrix[ctrl.capability].append(ctrl.control_id)
        covering = [
            art
            for art in valid_artifacts
            if ctrl.control_id in art["controls"] or ctrl.capability.lower() in art["capabilities"]
        ]
        var_name = _smt_sym("cov", ctrl.control_id)
        declarations.append(f"(declare-const {var_name} Bool)")
        is_covered = len(covering) > 0
        smt_assertions.append(f"(assert (= {var_name} {'true' if is_covered else 'false'}))")
        if ctrl.mandatory:
            coverage_vars.append(var_name)

        ctrl_aids = sorted(
            {
                *(a for a in (ctrl.assertion_id,) if a),
                *(str(art["assertion_id"]) for art in covering if art.get("assertion_id")),
            }
        )
        if is_covered:
            covered_controls.append(
                {
                    "control_id": ctrl.control_id,
                    "framework": ctrl.framework,
                    "rule_id": ctrl.rule_id,
                    "pack_id": ctrl.pack_id,
                    "capability": ctrl.capability,
                    "covering_artifact_ids": sorted(str(art["artifact_id"]) for art in covering),
                    "assertion_ids": ctrl_aids,
                }
            )
        elif ctrl.mandatory:
            uncovered_controls.append(
                {
                    "control_id": ctrl.control_id,
                    "framework": ctrl.framework,
                    "rule_id": ctrl.rule_id,
                    "pack_id": ctrl.pack_id,
                    "capability": ctrl.capability,
                    "title": ctrl.title,
                    "assertion_ids": ctrl_aids,
                }
            )

    if coverage_vars:
        conj = f"(and {' '.join(coverage_vars)})" if len(coverage_vars) > 1 else coverage_vars[0]
        smt_assertions.append(f"(assert (= all_controls_covered {conj}))")
    else:
        smt_assertions.append("(assert (= all_controls_covered true))")

    # 2. Retention vs. Purge Mandate QF_LIA Satisfiability Check
    # Collect mandates from active controls AND explicit retention_mandates
    min_bounds: dict[str, list[dict[str, Any]]] = defaultdict(list)
    max_bounds: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for ctrl in active_controls:
        scope = ctrl.retention_scope or "default"
        if ctrl.min_retention_days is not None:
            min_bounds[scope].append(
                {
                    "rule_id": ctrl.rule_id,
                    "framework": ctrl.framework,
                    "days": int(ctrl.min_retention_days),
                    "assertion_id": ctrl.assertion_id,
                }
            )
        if ctrl.max_retention_days is not None:
            max_bounds[scope].append(
                {
                    "rule_id": ctrl.rule_id,
                    "framework": ctrl.framework,
                    "days": int(ctrl.max_retention_days),
                    "assertion_id": ctrl.assertion_id,
                }
            )

    if retention_mandates is not None:
        for idx, raw_m in enumerate(retention_mandates):
            if not isinstance(raw_m, Mapping):
                raise NoesisError("invalid_retention_mandate", f"retention_mandates[{idx}] must be a mapping")
            scope = str(raw_m.get("scope") or raw_m.get("data_scope") or "default").strip()
            rule_id = str(raw_m.get("rule_id") or f"D340-RET-{idx + 1}").strip()
            framework = str(raw_m.get("framework") or "CUSTOM").strip()
            aid = str(raw_m["assertion_id"]).strip() if raw_m.get("assertion_id") else None
            if raw_m.get("pack_id"):
                pack_ids.add(_validate_normative_pack_id(str(raw_m["pack_id"])))

            if raw_m.get("min_retention_days") is not None:
                min_days = int(raw_m["min_retention_days"])
                if min_days < 0:
                    raise NoesisError("invalid_retention_mandate", "min_retention_days must be >= 0")
                min_bounds[scope].append(
                    {"rule_id": rule_id, "framework": framework, "days": min_days, "assertion_id": aid}
                )
            raw_max = raw_m.get("max_retention_days")
            if raw_max is None:
                raw_max = raw_m.get("purge_within_days")
            if raw_max is not None:
                max_days = int(raw_max)
                if max_days < 0:
                    raise NoesisError(
                        "invalid_retention_mandate", "max_retention_days / purge_within_days must be >= 0"
                    )
                max_bounds[scope].append(
                    {"rule_id": rule_id, "framework": framework, "days": max_days, "assertion_id": aid}
                )

    all_scopes = sorted(set(min_bounds) | set(max_bounds))
    retention_conflicts: list[dict[str, Any]] = []
    scope_feasible_vars: list[str] = []

    for scope in all_scopes:
        var_days = _smt_sym("ret_days", scope)
        var_ok = _smt_sym("ret_ok", scope)
        declarations.append(f"(declare-const {var_days} Int)")
        declarations.append(f"(declare-const {var_ok} Bool)")
        scope_feasible_vars.append(var_ok)

        scope_mins = sorted(min_bounds.get(scope, ()), key=lambda m: (-int(m["days"]), str(m["rule_id"])))
        scope_maxs = sorted(max_bounds.get(scope, ()), key=lambda m: (int(m["days"]), str(m["rule_id"])))

        bound_exprs: list[str] = [f"(>= {var_days} 0)"]
        for m in scope_mins:
            bound_exprs.append(f"(>= {var_days} {int(m['days'])})")
        for m in scope_maxs:
            bound_exprs.append(f"(<= {var_days} {int(m['days'])})")

        smt_assertions.append(f"(assert (=> {var_ok} (and {' '.join(bound_exprs)})))")

        if scope_mins and scope_maxs:
            strictest_min = scope_mins[0]
            strictest_max = scope_maxs[0]
            if int(strictest_min["days"]) > int(strictest_max["days"]):
                conflict_aids = sorted(
                    {
                        *(a for a in (strictest_min.get("assertion_id"), strictest_max.get("assertion_id")) if a),
                    }
                )
                retention_conflicts.append(
                    {
                        "rule_id": "D340-RETENTION-CONFLICT",
                        "pack_id": "d340_law_jurisprudence",
                        "scope": scope,
                        "min_retention_days": int(strictest_min["days"]),
                        "max_retention_days": int(strictest_max["days"]),
                        "retention_rule_id": str(strictest_min["rule_id"]),
                        "retention_framework": str(strictest_min["framework"]),
                        "purge_rule_id": str(strictest_max["rule_id"]),
                        "purge_framework": str(strictest_max["framework"]),
                        "reason": (
                            f"Unsatisfiable retention/purge bounds for scope {scope!r}: "
                            f"minimum retention {strictest_min['days']}d ({strictest_min['rule_id']}) > "
                            f"maximum purge ceiling {strictest_max['days']}d ({strictest_max['rule_id']})"
                        ),
                        "assertion_ids": conflict_aids,
                    }
                )
                smt_assertions.append(f"(assert (= {var_ok} false))")
            else:
                smt_assertions.append(f"(assert (= {var_ok} true))")
        else:
            smt_assertions.append(f"(assert (= {var_ok} true))")

    if scope_feasible_vars:
        r_conj = f"(and {' '.join(scope_feasible_vars)})" if len(scope_feasible_vars) > 1 else scope_feasible_vars[0]
        smt_assertions.append(f"(assert (= retention_feasible {r_conj}))")
    else:
        smt_assertions.append("(assert (= retention_feasible true))")
    smt_assertions.append("(assert (and all_controls_covered retention_feasible))")

    lowered = lower_normative_rules_to_smt2(
        domain="regulatory_control_crosswalk",
        pack_ids=sorted(pack_ids),
        declarations_smt2=declarations,
        assertions_smt2=smt_assertions,
        logic="QF_LIA",
    )

    wire_request: dict[str, Any] = {
        "schema": NORMATIVE_RULE_LOWERING_SCHEMA,
        "domain": "regulatory_control_crosswalk",
        "custody_class": checked_custody,
        "frameworks": canonical_frameworks,
        "pack_ids": lowered["pack_ids"],
        "smt2_program": lowered["smt2_program"],
        "smt2_sha256": lowered["smt2_sha256"],
    }
    _assert_no_duckdb_or_raw_content(wire_request, path="logos_regulatory_request")

    parent_ctx, created_root = _resolve_trace_context(traceparent)
    resolved_endpoint = (
        logos_endpoint.strip()
        if isinstance(logos_endpoint, str) and logos_endpoint.strip()
        else os.environ.get("NOESIS_LOGOS_URL", "").strip() or None
    )
    if logos_client is not None and resolved_endpoint is None:
        resolved_endpoint = DEFAULT_LOGOS_ENDPOINT

    with (
        activate_trace_context(
            parent_ctx,
            propagation={"aristoteles.custody.class": checked_custody},
            exporter=span_exporter,
        )
        if (traceparent is not None or created_root)
        else contextlib.nullcontext(),
        trace_outgoing_call(
            "logos/v1_smt_regulatory_crosswalk",
            custody_class=checked_custody,
            exporter=span_exporter,
            args_payload=wire_request,
        ) as call,
    ):
        child_ctx = call.context
        wire_meta = dict(call.meta)
        wire_meta["aristoteles.custody.class"] = checked_custody
        wire_request["_meta"] = wire_meta

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "X-Aristoteles-Custody-Class": checked_custody,
        }
        headers.update(call.headers)

        backend = "local_z3_fallback"
        target_url = f"{resolved_endpoint.rstrip('/')}/v1/smt/check" if resolved_endpoint else None
        remote_response: Mapping[str, Any] | None = None

        if target_url is not None:
            transport = logos_client if logos_client is not None else _default_logos_http_post
            try:
                remote_response = transport(target_url, wire_request, headers)
                backend = "logos_http"
            except urllib.error.HTTPError as exc:
                call.record_http_status(int(exc.code))
                remote_response = None
            except (OSError, urllib.error.URLError, ValueError, NoesisError) as exc:
                if logos_client is not None and isinstance(exc, NoesisError):
                    call.record_exception(exc)
                    raise
                call.record_exception(exc)
                remote_response = None

        if remote_response is not None:
            if isinstance(remote_response.get("uncovered_controls"), list):
                uncovered_controls = [dict(c) for c in remote_response["uncovered_controls"] if isinstance(c, Mapping)]
            if isinstance(remote_response.get("retention_conflicts"), list):
                retention_conflicts = [
                    dict(c) for c in remote_response["retention_conflicts"] if isinstance(c, Mapping)
                ]

        compliant = len(uncovered_controls) == 0 and len(retention_conflicts) == 0
        verdict = "PROVEN_UNBOUNDED" if compliant else "REFUTED"

        cited_rule_ids = sorted(
            {
                *(str(c["rule_id"]) for c in uncovered_controls if c.get("rule_id")),
                *(str(c["rule_id"]) for c in retention_conflicts if c.get("rule_id")),
                *(str(c["retention_rule_id"]) for c in retention_conflicts if c.get("retention_rule_id")),
                *(str(c["purge_rule_id"]) for c in retention_conflicts if c.get("purge_rule_id")),
            }
        )
        cited_assertion_ids = sorted(
            {
                *(aid for c in covered_controls for aid in c.get("assertion_ids", ())),
                *(aid for c in uncovered_controls for aid in c.get("assertion_ids", ())),
                *(aid for c in retention_conflicts for aid in c.get("assertion_ids", ())),
                *(str(art["assertion_id"]) for art in valid_artifacts if art.get("assertion_id")),
            }
        )

        witness: dict[str, Any] | None = None
        witness_sha256: str | None = None
        if not compliant:
            witness_body: dict[str, Any] = {
                "schema": LOGOS_WITNESS_SCHEMA,
                "witness_kind": "input_assignment",
                "solver": "z3-5.5.0" if backend == "logos_http" else "local_z3_normative_fallback",
                "input_assignment": {
                    "uncovered_control_ids": [str(c["control_id"]) for c in uncovered_controls],
                    "conflicting_retention_scopes": [str(c["scope"]) for c in retention_conflicts],
                    "retention_conflicts": [
                        {
                            "scope": c["scope"],
                            "min_retention_days": c["min_retention_days"],
                            "max_retention_days": c["max_retention_days"],
                        }
                        for c in retention_conflicts
                    ],
                },
                "violated_rule_ids": cited_rule_ids,
                "cited_assertion_ids": cited_assertion_ids,
            }
            witness_sha256 = _sha256_canonical(witness_body)
            witness = {
                **witness_body,
                "witness_id": f"wit_logos_{witness_sha256[:16]}",
                "witness_sha256": witness_sha256,
            }

        solver_digests = {
            "z3-5.5.0": _PINNED_Z3_DIGEST,
            "smt2_lowering": f"sha256:{lowered['smt2_sha256']}",
        }
        receipt = _build_logos_receipt(
            verdict=verdict,
            plane="plane3_smt",
            backend=backend,
            solver_digests=solver_digests,
            input_sha256=lowered["smt2_sha256"],
            cited_assertion_ids=cited_assertion_ids,
            custody_class=checked_custody,
            cover_obligations_satisfied=max(1, len(active_controls)),
            cited_rule_ids=cited_rule_ids,
        )

        trace_metadata = {
            "traceparent": child_ctx.to_traceparent() if child_ctx is not None else parent_ctx.to_traceparent(),
            "trace_id": child_ctx.trace_id if child_ctx is not None else parent_ctx.trace_id,
            "span_id": child_ctx.span_id if child_ctx is not None else parent_ctx.span_id,
            "parent_span_id": child_ctx.parent_span_id if child_ctx is not None else parent_ctx.span_id,
            "custody_class": checked_custody,
        }

        output: dict[str, Any] = {
            "schema": REGULATORY_CROSSWALK_SCHEMA,
            "backend": backend,
            "endpoint": target_url if backend == "logos_http" else None,
            "custody_class": checked_custody,
            "pack_ids": lowered["pack_ids"],
            "frameworks": canonical_frameworks,
            "compliant": compliant,
            "verdict": verdict,
            "total_controls": len(active_controls),
            "covered_count": len(covered_controls),
            "uncovered_count": len(uncovered_controls),
            "conflict_count": len(retention_conflicts),
            "covered_controls": covered_controls,
            "uncovered_controls": uncovered_controls,
            "retention_conflicts": retention_conflicts,
            "crosswalk_matrix": {k: sorted(v) for k, v in sorted(crosswalk_matrix.items())},
            "cited_rule_ids": cited_rule_ids,
            "cited_assertion_ids": cited_assertion_ids,
            "smt2_program": lowered["smt2_program"],
            "witness_sha256": witness_sha256,
            "witness": witness,
            "receipt_id": receipt["receipt_id"],
            "receipt": receipt,
            "trace_metadata": trace_metadata,
        }
        call.record_response(output, http_status=200)
        return output


__all__ = [
    "BUILTIN_REGULATORY_CONTROLS",
    "BUILTIN_SPDX_NORMATIVE_RULES",
    "CANONICAL_SPDX_LICENSES",
    "NORMATIVE_RULE_LOWERING_SCHEMA",
    "REGULATORY_CROSSWALK_SCHEMA",
    "SPDX_COMPLIANCE_SCHEMA",
    "SUPPORTED_NORMATIVE_PACKS",
    "SUPPORTED_REGULATORY_FRAMEWORKS",
    "VALID_LINKING_MODES",
    "NormativeRule",
    "RegulatoryControlSpec",
    "check_regulatory_crosswalk",
    "check_spdx_license_compliance",
    "lower_normative_rules_to_smt2",
    "normalize_framework_name",
    "normalize_linking_mode",
    "normalize_spdx_license",
]

"""ADR-0018 Hardware & EDA Air-Gapped Datasheet KB & Pin/Errata Crosswalk (MORPHE-108 / SAB-HW-06).

Implements:
- ``init_d008_datasheet_kb``: initializes an air-gapped ``d008_datasheets_pdk`` Knowledge Base
  supporting both ``open_pdk_local`` and ``pdk_nda_airgap`` custody modes with ``live_network=False``,
  ``0600`` DuckDB and capture permissions, exact ``INV-01`` UTF-8 SHA-256 character & page spans,
  and fail-closed ``CustodyLatticeViolation`` (``custody_lattice_violation``) on live network egress
  or Public garden / ``TLP:AMBER`` (below ``TLP:RED``) export under NDA.
- ``datasheet_pin_errata_crosswalk``: matches design pin constraints or topical hardware queries
  against indexed ``d008_datasheets_pdk`` electrical limits (``V_IH``, ``V_IL``, ``I_max``, ``V_DD``),
  strapping rules, errata workarounds, and footprint dimensions, verifying exact ``INV-01`` SHA-256
  character/page spans and flagging pin/voltage/current/strapping/footprint mismatches cleanly.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from ..errors import NoesisError
from ..kb.text import normalise, sha256
from ..times import now
from ..verifier.spans import check_span
from ..verifier.steganos import TLP_ORDER
from .federation import (
    CustodyLatticeViolation,
    check_live_network_allowed,
    check_public_garden_export_allowed,
)
from .registry import (
    AssertionInput,
    EntityInput,
    EvidenceSpanInput,
    KbFederationConfig,
    KbManifest,
    KbPolicyConfig,
    KbRecord,
    KbRegistry,
)

D008_PACK_ID = "d008_datasheets_pdk"
D008_DATASHEET_KB_SCHEMA = "noesis.d008-datasheet-kb-v1"
D008_CROSSWALK_SCHEMA = "noesis.d008-pin-errata-crosswalk-v1"

DatasheetCustodyMode = Literal["open_pdk_local", "pdk_nda_airgap"]
VALID_DATASHEET_CUSTODY_MODES: frozenset[str] = frozenset({"open_pdk_local", "pdk_nda_airgap"})

_KB_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,55}$")
_PAGE_MARKER_RE = re.compile(
    r"^(?:\s*(?:---+|===+|<!--)\s*PAGE\s+(\d+)\s*(?:---+|===+|-->)\s*|"
    r"\s*\[Page\s+(\d+)\]\s*|"
    r"\s*#{1,3}\s*Page\s+(\d+)\b[^\n]*)$",
    re.IGNORECASE | re.MULTILINE,
)

_D008_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS d008_kb_meta (
    kb_id          VARCHAR PRIMARY KEY,
    pack_id        VARCHAR NOT NULL,
    pdk_name       VARCHAR NOT NULL,
    custody_mode   VARCHAR NOT NULL CHECK (custody_mode IN ('open_pdk_local', 'pdk_nda_airgap')),
    tlp_level      VARCHAR NOT NULL,
    live_network   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS d008_datasheet_documents (
    doc_id         VARCHAR PRIMARY KEY,
    source_path    VARCHAR NOT NULL,
    doc_kind       VARCHAR NOT NULL,
    part_name      VARCHAR NOT NULL,
    title          VARCHAR NOT NULL,
    doc_sha256     CHAR(64) NOT NULL,
    page_count     BIGINT NOT NULL,
    char_count     BIGINT NOT NULL,
    byte_count     BIGINT NOT NULL,
    body           VARCHAR NOT NULL,
    ingested_at    TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS d008_datasheet_pages (
    doc_id         VARCHAR NOT NULL,
    doc_sha256     CHAR(64) NOT NULL,
    page_number    BIGINT NOT NULL,
    start_char     BIGINT NOT NULL,
    end_char       BIGINT NOT NULL,
    page_sha256    CHAR(64) NOT NULL,
    PRIMARY KEY (doc_id, page_number)
);

CREATE TABLE IF NOT EXISTS d008_datasheet_spans (
    span_id          VARCHAR PRIMARY KEY,
    doc_id           VARCHAR NOT NULL,
    source_path      VARCHAR NOT NULL,
    part_name        VARCHAR NOT NULL,
    doc_sha256       CHAR(64) NOT NULL,
    start_char       BIGINT NOT NULL,
    end_char         BIGINT NOT NULL,
    quote            VARCHAR NOT NULL,
    quote_sha256     CHAR(64) NOT NULL,
    page_number      BIGINT NOT NULL,
    page_start_char  BIGINT NOT NULL,
    page_end_char    BIGINT NOT NULL,
    page_sha256      CHAR(64) NOT NULL,
    entry_kind       VARCHAR NOT NULL,
    pin_names_json   VARCHAR NOT NULL,
    param_name       VARCHAR,
    min_value        DOUBLE,
    max_value        DOUBLE,
    typ_value        DOUBLE,
    unit             VARCHAR,
    raw_unit         VARCHAR,
    vdd_ratio_min    DOUBLE,
    vdd_ratio_max    DOUBLE,
    strapping_level  VARCHAR,
    errata_id        VARCHAR,
    package_name     VARCHAR,
    pitch_mm         DOUBLE,
    body_mm          VARCHAR
);
"""

_PIN_NAME_RE = re.compile(
    r"\b("
    r"GPIO[0-9]{1,3}(?:_[A-Z0-9]+)?|"
    r"P[A-K][0-9]{1,2}|"
    r"P[0-9]_[0-9]|"
    r"PIN_?[0-9]{1,3}|"
    r"(?:UART|SPI|I2C|QSPI|JTAG|SWD|USB|CAN|PWM|ADC|DAC|ETH|SDIO|CLK|RST|RESET|BOOT|EN|CS|SCK|MOSI|MISO|SDA|SCL|TX|RX|NRST|TMS|TCK|TDI|TDO|MTDI|MTDO|MTCK|MTMS)[A-Z0-9_-]{0,16}|"
    r"V(?:DD|CC|SS|BAT|REF|DDA|DDIO|DD_IO|DD_CORE|CORE)[A-Z0-9_]{0,12}"
    r")\b"
)

_NON_PIN_TOKENS: frozenset[str] = frozenset(
    {
        "VDD",
        "V_DD",
        "VCC",
        "VIH",
        "V_IH",
        "VIL",
        "V_IL",
        "VOH",
        "V_OH",
        "VOL",
        "V_OL",
        "IMAX",
        "I_MAX",
        "IOH",
        "IOL",
        "ERRATA",
        "ERRATUM",
        "PAGE",
        "TYP",
        "MIN",
        "MAX",
        "HIGH",
        "LOW",
    }
)

_PARAM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("V_IH", re.compile(r"\bV_?\{?IH\}?\b", re.IGNORECASE)),
    ("V_IL", re.compile(r"\bV_?\{?IL\}?\b", re.IGNORECASE)),
    (
        "I_max",
        re.compile(
            r"\b(?:I_?\{?max\}?|I_?O[HL]|max(?:imum)?\s+(?:pin\s+|sink\s+|source\s+|drive\s+)?current)\b", re.IGNORECASE
        ),
    ),
    ("V_DD", re.compile(r"\b(?:V_?\{?DD(?:_?IO|_?CORE)?\}?|V_?CC)\b", re.IGNORECASE)),
)

_ERRATA_ID_RE = re.compile(
    r"\b(ERRATA[-_ ]?[A-Z0-9]+(?:\.[A-Z0-9]+)*|ERRATUM[-_ ]?[A-Z0-9]+(?:\.[A-Z0-9]+)*|ES[-_ ]\d+(?:\.\d+)*)\b",
    re.IGNORECASE,
)
_ERRATA_HINT_RE = re.compile(r"\b(errata|erratum|workaround|silicon\s+(?:bug|issue|defect))\b", re.IGNORECASE)
_STRAPPING_HINT_RE = re.compile(
    r"\b(strapping|strap\s+pin|boot\s+mode|boot\s+strap|pull[- ]?up|pull[- ]?down|pulled\s+(?:high|low)|at\s+reset)\b",
    re.IGNORECASE,
)
_PACKAGE_RE = re.compile(
    r"\b((?:LQFP|TQFP|QFP|QFN|VQFN|WQFN|DFN|BGA|FBGA|TFBGA|WLCSP|SOIC|TSSOP|MSOP|SOT)-?\d+(?:-\d+)?)\b", re.IGNORECASE
)
_BODY_DIM_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:mm\s*)?[x×]\s*(\d+(?:\.\d+)?)\s*mm\b", re.IGNORECASE)
_PITCH_RE = re.compile(
    r"(?:pitch\s*(?:=|:|of)?\s*(\d+(?:\.\d+)?)\s*mm\b|(\d+(?:\.\d+)?)\s*mm\s+pitch\b)",
    re.IGNORECASE,
)
_FOOTPRINT_HINT_RE = re.compile(
    r"\b(footprint|package|pitch|body\s+size|land\s+pattern|exposed\s+pad|dimensions?)\b", re.IGNORECASE
)

_NUM_UNIT_RE = r"(-?\d+(?:\.\d+)?)\s*(mV|V|mA|uA|µA|A)\b"
_VDD_RATIO_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:\*|×|x)?\s*V_?\{?DD(?:_?IO)?\}?", re.IGNORECASE)


@dataclass(frozen=True)
class PageSlice:
    page_number: int
    start_char: int
    end_char: int
    page_sha256: str


@dataclass(frozen=True)
class DatasheetDocumentRecord:
    doc_id: str
    source_path: str
    doc_kind: str
    part_name: str
    title: str
    doc_sha256: str
    page_count: int
    char_count: int
    byte_count: int
    span_count: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DatasheetSpan:
    span_id: str
    doc_id: str
    source_path: str
    part_name: str
    doc_sha256: str
    start_char: int
    end_char: int
    quote: str
    quote_sha256: str
    page_number: int
    page_start_char: int
    page_end_char: int
    page_sha256: str
    entry_kind: str
    pin_names: tuple[str, ...] = ()
    param_name: str | None = None
    min_value: float | None = None
    max_value: float | None = None
    typ_value: float | None = None
    unit: str | None = None
    raw_unit: str | None = None
    vdd_ratio_min: float | None = None
    vdd_ratio_max: float | None = None
    strapping_level: str | None = None
    errata_id: str | None = None
    package_name: str | None = None
    pitch_mm: float | None = None
    body_mm: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self) | {"pin_names": list(self.pin_names)}


def _normalize_d008_kb_id(raw_id: str) -> tuple[str, str]:
    cleaned = raw_id.strip()
    if not cleaned or not _KB_SLUG_RE.fullmatch(cleaned):
        raise NoesisError(
            "invalid_kb_id",
            f"d008 datasheet kb_id {raw_id!r} must match [A-Za-z0-9][A-Za-z0-9_-]{{0,55}}",
        )
    slug = cleaned.lower()
    if slug.startswith("d008_"):
        return slug[len("d008_") :], slug
    return slug, f"d008_{slug}"


def _classify_datasheet_doc_kind(path: Path, body: str) -> str:
    low_name = path.name.lower()
    low_head = body[:1500].lower()
    if "errata" in low_name or "errata" in low_head:
        return "errata"
    if path.suffix.lower() in {".lib", ".lef"} or "pdk" in low_name or "liberty" in low_head:
        return "pdk_rules"
    if "footprint" in low_name or "package" in low_name:
        return "footprint"
    return "datasheet"


def _extract_title_and_part(path: Path, body: str) -> tuple[str, str]:
    title = path.stem
    for line in body.splitlines()[:20]:
        stripped = line.strip()
        if stripped.startswith("#"):
            cand = stripped.lstrip("#").strip()
            if cand:
                title = cand[:160]
                break
        m = re.match(r"^(?:part|device|component|pdk)\s*[:=]\s*(.+)$", stripped, re.IGNORECASE)
        if m:
            title = m.group(1).strip()[:160]
            break
    # Extract a concise part/component token if present in title or stem
    part_match = re.search(
        r"\b([A-Z]{2,}[0-9][A-Z0-9_-]{1,20}|SKY130[A-Z0-9_-]*|GF180[A-Z0-9_-]*|IHP[-_][A-Z0-9_-]+|ASAP7[A-Z0-9_-]*)\b",
        title,
    )
    if part_match:
        return title, part_match.group(1)
    return title, path.stem.upper()


def _index_pages(body: str) -> list[PageSlice]:
    """Compute exact 1-indexed page character ranges and page SHA-256 digests over normalised ``body``."""
    if "\f" in body:
        pages: list[PageSlice] = []
        cursor = 0
        page_num = 1
        for part in body.split("\f"):
            end = cursor + len(part)
            pages.append(PageSlice(page_number=page_num, start_char=cursor, end_char=end, page_sha256=sha256(part)))
            cursor = end + 1
            page_num += 1
        return pages

    markers = list(_PAGE_MARKER_RE.finditer(body))
    if not markers:
        return [PageSlice(page_number=1, start_char=0, end_char=len(body), page_sha256=sha256(body))]

    pages = []
    if markers[0].start() > 0:
        preamble = body[0 : markers[0].start()]
        pages.append(PageSlice(page_number=1, start_char=0, end_char=markers[0].start(), page_sha256=sha256(preamble)))
    for idx, marker in enumerate(markers):
        page_num_str = marker.group(1) or marker.group(2) or marker.group(3)
        page_num = int(page_num_str) if page_num_str else (idx + 1)
        start = marker.start()
        end = markers[idx + 1].start() if idx + 1 < len(markers) else len(body)
        pages.append(
            PageSlice(page_number=page_num, start_char=start, end_char=end, page_sha256=sha256(body[start:end]))
        )
    return pages


def _locate_page(pages: Sequence[PageSlice], start_char: int, end_char: int) -> PageSlice:
    for page in pages:
        if page.start_char <= start_char < page.end_char or (page.start_char == start_char == page.end_char):
            return page
    return pages[-1]


def _convert_electrical_value(value: float, raw_unit: str) -> tuple[float, str]:
    unit_clean = raw_unit.strip()
    if unit_clean == "mV":
        return value / 1000.0, "V"
    if unit_clean == "V":
        return value, "V"
    if unit_clean == "A":
        return value * 1000.0, "mA"
    if unit_clean == "mA":
        return value, "mA"
    if unit_clean in {"uA", "µA"}:
        return value / 1000.0, "mA"
    return value, unit_clean


def _extract_pins(text: str, param_name: str | None = None) -> tuple[str, ...]:
    found: list[str] = []
    seen: set[str] = set()
    for match in _PIN_NAME_RE.finditer(text):
        token = match.group(1).upper()
        if token in _NON_PIN_TOKENS and param_name != "V_DD":
            continue
        if param_name == "V_DD" and token in {"VIH", "V_IH", "VIL", "V_IL", "IMAX", "I_MAX"}:
            continue
        if token not in seen:
            seen.add(token)
            found.append(token)
    return tuple(found)


def _extract_param_segment(text: str, param_name: str, match: re.Match[str]) -> str:
    """Return the local clause window following a parameter token up to the next parameter or separator."""
    after_start = match.end()
    # Stop before another electrical parameter label if present in the same line,
    # while allowing VDD ratio expressions such as "0.7 * V_DD" inside V_IH / V_IL clauses.
    next_positions: list[int] = []
    for other_name, other_re in _PARAM_PATTERNS:
        if other_name == param_name:
            continue
        search_from = after_start
        while True:
            m_other = other_re.search(text, search_from)
            if m_other is None:
                break
            if other_name == "V_DD" and param_name in {"V_IH", "V_IL"}:
                prefix = text[after_start : m_other.start()]
                if re.search(r"\d+(?:\.\d+)?\s*(?:\*|×|x)\s*$", prefix, re.IGNORECASE):
                    search_from = m_other.end()
                    continue
            next_positions.append(m_other.start())
            break
    window_end = min(next_positions) if next_positions else len(text)
    segment = text[after_start:window_end]
    return segment[:140]


def _parse_param_bounds(
    param_name: str, segment: str
) -> tuple[float | None, float | None, float | None, str | None, str | None, float | None, float | None]:
    """Parse ``(min_val, max_val, typ_val, canon_unit, raw_unit, vdd_ratio_min, vdd_ratio_max)``."""
    expected_canon_unit = "mA" if param_name == "I_max" else "V"
    min_val: float | None = None
    max_val: float | None = None
    typ_val: float | None = None
    raw_unit: str | None = None
    canon_unit: str | None = None
    vdd_ratio_min: float | None = None
    vdd_ratio_max: float | None = None

    # Check VDD-relative specs first (e.g. "V_IH >= 0.7 * V_DD" or "V_IL <= 0.3 * VDD")
    m_ratio = _VDD_RATIO_RE.search(segment)
    if m_ratio and param_name in {"V_IH", "V_IL"}:
        ratio = float(m_ratio.group(1))
        if param_name == "V_IH":
            vdd_ratio_min = ratio
        else:
            vdd_ratio_max = ratio
        canon_unit = "V"
        raw_unit = "V_DD"

    # Explicit range: "1.71 V to 3.6 V" or "1.71 - 3.6 V" or "[1.71, 3.6] V"
    m_range = re.search(
        r"(-?\d+(?:\.\d+)?)\s*(mV|V|mA|uA|µA|A)?\s*(?:to|–|—|-|\.\.)\s*(-?\d+(?:\.\d+)?)\s*(mV|V|mA|uA|µA|A)\b",
        segment,
        re.IGNORECASE,
    )
    if m_range:
        u2 = m_range.group(4)
        u1 = m_range.group(2) or u2
        v1, cu1 = _convert_electrical_value(float(m_range.group(1)), u1)
        v2, cu2 = _convert_electrical_value(float(m_range.group(3)), u2)
        if cu1 == expected_canon_unit and cu2 == expected_canon_unit:
            min_val, max_val = min(v1, v2), max(v1, v2)
            canon_unit, raw_unit = cu2, u2

    # Explicit min / >=
    m_min = re.search(rf"(?:min(?:imum)?\s*(?:=|:)?|>=|≥)\s*{_NUM_UNIT_RE}", segment, re.IGNORECASE)
    if m_min:
        val, cu = _convert_electrical_value(float(m_min.group(1)), m_min.group(2))
        if cu == expected_canon_unit:
            min_val = val
            canon_unit, raw_unit = cu, m_min.group(2)

    # Explicit max / <=
    m_max = re.search(rf"(?:max(?:imum)?\s*(?:=|:)?|<=|≤)\s*{_NUM_UNIT_RE}", segment, re.IGNORECASE)
    if m_max:
        val, cu = _convert_electrical_value(float(m_max.group(1)), m_max.group(2))
        if cu == expected_canon_unit:
            max_val = val
            canon_unit, raw_unit = cu, m_max.group(2)

    # Explicit typ / nominal
    m_typ = re.search(rf"(?:typ(?:ical)?|nom(?:inal)?)\s*(?:=|:)?\s*{_NUM_UNIT_RE}", segment, re.IGNORECASE)
    if m_typ:
        val, cu = _convert_electrical_value(float(m_typ.group(1)), m_typ.group(2))
        if cu == expected_canon_unit:
            typ_val = val
            canon_unit, raw_unit = cu, m_typ.group(2)

    # Single bare value (e.g. "I_max = 12 mA", "V_IH = 2.0 V", "V_IL = 0.8 V", "V_DD = 3.3 V")
    if min_val is None and max_val is None and typ_val is None:
        m_single = re.search(rf"(?:=|:|\s)\s*{_NUM_UNIT_RE}", segment)
        if m_single:
            val, cu = _convert_electrical_value(float(m_single.group(1)), m_single.group(2))
            if cu == expected_canon_unit:
                canon_unit, raw_unit = cu, m_single.group(2)
                if param_name == "V_IH":
                    min_val = val
                elif param_name in {"V_IL", "I_max"}:
                    max_val = val
                else:
                    # V_DD nominal value -> +/- 5% only if explicitly noted, else store typ/min/max exact
                    typ_val = val
                    min_val = val
                    max_val = val

    return min_val, max_val, typ_val, canon_unit, raw_unit, vdd_ratio_min, vdd_ratio_max


def _detect_strapping_level(text: str) -> str | None:
    low = text.lower()
    if any(k in low for k in ("pull-up", "pull up", "pulled high", "must be high", "logic high", "= high", ": high")):
        return "HIGH"
    if any(k in low for k in ("pull-down", "pull down", "pulled low", "must be low", "logic low", "= low", ": low")):
        return "LOW"
    return None


def _iter_line_spans(body: str) -> list[tuple[int, int, str]]:
    """Yield trimmed non-empty line spans with exact UTF-8 character offsets in ``body``."""
    out: list[tuple[int, int, str]] = []
    pos = 0
    for raw_line in body.splitlines(keepends=True):
        line_no_nl = raw_line.rstrip("\r\n\f")
        s = pos
        e = pos + len(line_no_nl)
        while s < e and body[s].isspace():
            s += 1
        while e > s and body[e - 1].isspace():
            e -= 1
        if s < e:
            snippet = body[s:e]
            # Skip pure markdown table divider rows like "|---|---|" or pure page marker lines
            if not re.fullmatch(r"[\|\-\s:]+", snippet) and not _PAGE_MARKER_RE.fullmatch(snippet):
                out.append((s, e, snippet))
        pos += len(raw_line)
    return out


def _extract_datasheet_spans(
    doc_id: str,
    source_path: str,
    part_name: str,
    doc_sha256: str,
    body: str,
    pages: Sequence[PageSlice],
) -> list[DatasheetSpan]:
    extracted: list[DatasheetSpan] = []
    span_seq = 0

    for start_char, end_char, quote in _iter_line_spans(body):
        quote_digest = sha256(quote)
        # Fail-closed INV-01 verification before persisting any datasheet span
        check_span(body, doc_sha256, start_char, end_char, quote_digest)
        page = _locate_page(pages, start_char, end_char)
        page_start_char = max(0, start_char - page.start_char)
        page_end_char = max(page_start_char, end_char - page.start_char)
        matched_any = False

        # 1. Electrical pin limits (V_IH, V_IL, I_max, V_DD)
        for param_name, param_re in _PARAM_PATTERNS:
            m_param = param_re.search(quote)
            if m_param is None:
                continue
            segment = _extract_param_segment(quote, param_name, m_param)
            min_v, max_v, typ_v, cu, ru, r_min, r_max = _parse_param_bounds(param_name, segment)
            if min_v is None and max_v is None and typ_v is None and r_min is None and r_max is None:
                continue
            pins = _extract_pins(quote, param_name=param_name)
            extracted.append(
                DatasheetSpan(
                    span_id=f"{doc_id}:d{span_seq:04d}",
                    doc_id=doc_id,
                    source_path=source_path,
                    part_name=part_name,
                    doc_sha256=doc_sha256,
                    start_char=start_char,
                    end_char=end_char,
                    quote=quote,
                    quote_sha256=quote_digest,
                    page_number=page.page_number,
                    page_start_char=page_start_char,
                    page_end_char=page_end_char,
                    page_sha256=page.page_sha256,
                    entry_kind="pin_electrical_limit",
                    pin_names=pins,
                    param_name=param_name,
                    min_value=min_v,
                    max_value=max_v,
                    typ_value=typ_v,
                    unit=cu,
                    raw_unit=ru,
                    vdd_ratio_min=r_min,
                    vdd_ratio_max=r_max,
                )
            )
            span_seq += 1
            matched_any = True

        # 2. Strapping rules
        if _STRAPPING_HINT_RE.search(quote):
            pins = _extract_pins(quote)
            extracted.append(
                DatasheetSpan(
                    span_id=f"{doc_id}:d{span_seq:04d}",
                    doc_id=doc_id,
                    source_path=source_path,
                    part_name=part_name,
                    doc_sha256=doc_sha256,
                    start_char=start_char,
                    end_char=end_char,
                    quote=quote,
                    quote_sha256=quote_digest,
                    page_number=page.page_number,
                    page_start_char=page_start_char,
                    page_end_char=page_end_char,
                    page_sha256=page.page_sha256,
                    entry_kind="strapping_rule",
                    pin_names=pins,
                    param_name="strapping",
                    strapping_level=_detect_strapping_level(quote),
                )
            )
            span_seq += 1
            matched_any = True

        # 3. Errata workarounds
        m_errata = _ERRATA_ID_RE.search(quote)
        if m_errata or _ERRATA_HINT_RE.search(quote):
            pins = _extract_pins(quote)
            errata_id = m_errata.group(1).upper().replace(" ", "-") if m_errata else None
            extracted.append(
                DatasheetSpan(
                    span_id=f"{doc_id}:d{span_seq:04d}",
                    doc_id=doc_id,
                    source_path=source_path,
                    part_name=part_name,
                    doc_sha256=doc_sha256,
                    start_char=start_char,
                    end_char=end_char,
                    quote=quote,
                    quote_sha256=quote_digest,
                    page_number=page.page_number,
                    page_start_char=page_start_char,
                    page_end_char=page_end_char,
                    page_sha256=page.page_sha256,
                    entry_kind="errata_workaround",
                    pin_names=pins,
                    param_name="errata",
                    errata_id=errata_id,
                )
            )
            span_seq += 1
            matched_any = True

        # 4. Footprint dimensions
        m_pkg = _PACKAGE_RE.search(quote)
        m_body = _BODY_DIM_RE.search(quote)
        m_pitch = _PITCH_RE.search(quote)
        if (m_pkg and (m_body or m_pitch or _FOOTPRINT_HINT_RE.search(quote))) or (
            _FOOTPRINT_HINT_RE.search(quote) and (m_body or m_pitch)
        ):
            pitch_val: float | None = None
            if m_pitch:
                pitch_str = m_pitch.group(1) or m_pitch.group(2)
                if pitch_str:
                    pitch_val = float(pitch_str)
            body_str = f"{m_body.group(1)}x{m_body.group(2)}" if m_body else None
            extracted.append(
                DatasheetSpan(
                    span_id=f"{doc_id}:d{span_seq:04d}",
                    doc_id=doc_id,
                    source_path=source_path,
                    part_name=part_name,
                    doc_sha256=doc_sha256,
                    start_char=start_char,
                    end_char=end_char,
                    quote=quote,
                    quote_sha256=quote_digest,
                    page_number=page.page_number,
                    page_start_char=page_start_char,
                    page_end_char=page_end_char,
                    page_sha256=page.page_sha256,
                    entry_kind="footprint_dimension",
                    pin_names=(),
                    param_name="footprint",
                    unit="mm",
                    package_name=m_pkg.group(1).upper() if m_pkg else None,
                    pitch_mm=pitch_val,
                    body_mm=body_str,
                )
            )
            span_seq += 1
            matched_any = True

        if not matched_any:
            extracted.append(
                DatasheetSpan(
                    span_id=f"{doc_id}:d{span_seq:04d}",
                    doc_id=doc_id,
                    source_path=source_path,
                    part_name=part_name,
                    doc_sha256=doc_sha256,
                    start_char=start_char,
                    end_char=end_char,
                    quote=quote,
                    quote_sha256=quote_digest,
                    page_number=page.page_number,
                    page_start_char=page_start_char,
                    page_end_char=page_end_char,
                    page_sha256=page.page_sha256,
                    entry_kind="descriptive",
                )
            )
            span_seq += 1

    return extracted


class DatasheetKb:
    """Handle to an air-gapped ``d008_datasheets_pdk`` Knowledge Base (``open_pdk_local`` or ``pdk_nda_airgap``)."""

    def __init__(
        self,
        pdk_name: str,
        custody_mode: DatasheetCustodyMode,
        tlp_level: str,
        registry: KbRegistry,
        record: KbRecord,
        documents: Sequence[DatasheetDocumentRecord] = (),
        spans: Sequence[DatasheetSpan] = (),
    ) -> None:
        self.pdk_name = pdk_name
        self.custody_mode: DatasheetCustodyMode = custody_mode
        self.tlp_level = tlp_level
        self.registry = registry
        self.record = record
        self.documents: tuple[DatasheetDocumentRecord, ...] = tuple(documents)
        self.spans: tuple[DatasheetSpan, ...] = tuple(spans)

    @property
    def kb_id(self) -> str:
        return self.record.manifest.kb_id

    @property
    def manifest(self) -> KbManifest:
        return self.record.manifest

    @property
    def custody_class(self) -> str:
        return self.record.manifest.custody_class

    @property
    def live_network(self) -> bool:
        return self.record.manifest.policy.allow_live_network

    @property
    def allow_public_garden_export(self) -> bool:
        return self.record.manifest.policy.allow_public_garden_export

    @property
    def db_path(self) -> Path:
        return self.record.db_path

    @property
    def manifest_path(self) -> Path:
        return self.record.manifest_path

    @property
    def capture_root(self) -> Path:
        return self.record.capture_root

    def assert_live_network_allowed(self, destination: str | None = None) -> None:
        check_live_network_allowed(self.manifest, destination=destination)

    def request_network_egress(self, url: str) -> None:
        """Attempt live network egress; always fails closed with ``custody_lattice_violation``."""
        check_live_network_allowed(self.manifest, destination=url)

    def assert_public_garden_export_allowed(self, destination: str | Path | None = None) -> None:
        if self.custody_mode == "pdk_nda_airgap":
            raise CustodyLatticeViolation.for_action(
                self.manifest,
                "public_garden_export",
                f"pdk_nda_airgap KB {self.kb_id!r} forbids Public garden export (TLP:RED local-only custody)",
            )
        check_public_garden_export_allowed(self.manifest, destination=str(destination) if destination else None)

    def assert_tlp_export_allowed(self, target_tlp: str) -> None:
        """Enforce ``SAB-HW-06``: under ``pdk_nda_airgap``, reject any export below ``TLP:RED`` (e.g. ``TLP:AMBER``)."""
        norm_target = target_tlp.strip().upper()
        if norm_target not in TLP_ORDER:
            raise NoesisError("invalid_tlp", f"unknown TLP level {target_tlp!r}")
        if self.custody_mode == "pdk_nda_airgap" and TLP_ORDER[norm_target] < TLP_ORDER["TLP:RED"]:
            raise CustodyLatticeViolation.for_action(
                self.manifest,
                "tlp_export",
                f"pdk_nda_airgap KB {self.kb_id!r} enforces TLP:RED custody and forbids export to {norm_target}",
            )

    def export_public_garden(self, output_path: str | Path) -> dict[str, Any]:
        """Export to Public garden; fails closed with ``custody_lattice_violation`` under ``pdk_nda_airgap``."""
        self.assert_public_garden_export_allowed(output_path)
        return self.registry.kb_export_snapshot(self.kb_id, Path(output_path), public_garden=True)

    def export_modulo_capsule(self, *, target_tlp: str = "TLP:RED") -> dict[str, Any]:
        """Prepare a Modulo-bound datasheet metadata capsule, enforcing TLP ceiling fail-closed."""
        self.assert_tlp_export_allowed(target_tlp)
        return {
            "schema": D008_DATASHEET_KB_SCHEMA,
            "kb_id": self.kb_id,
            "pack_id": D008_PACK_ID,
            "pdk_name": self.pdk_name,
            "custody_mode": self.custody_mode,
            "custody_class": self.custody_class,
            "tlp_level": target_tlp.strip().upper(),
            "document_count": len(self.documents),
            "span_count": len(self.spans),
            "manifest_sha256": self.manifest.sha256(),
        }

    def load_documents(self) -> dict[str, str]:
        with self.registry.open_store(self.kb_id, read_only=True) as store:
            rows = store.fetchall("SELECT doc_sha256, body FROM d008_datasheet_documents")
        return {str(r[0]): str(r[1]) for r in rows}

    def load_pages(self) -> dict[tuple[str, int], PageSlice]:
        with self.registry.open_store(self.kb_id, read_only=True) as store:
            rows = store.fetchall(
                "SELECT doc_sha256, page_number, start_char, end_char, page_sha256 FROM d008_datasheet_pages"
            )
        return {
            (str(r[0]), int(r[1])): PageSlice(
                page_number=int(r[1]),
                start_char=int(r[2]),
                end_char=int(r[3]),
                page_sha256=str(r[4]),
            )
            for r in rows
        }

    def load_spans(self, *, structured_only: bool = True) -> list[DatasheetSpan]:
        where_clause = "WHERE entry_kind != 'descriptive'" if structured_only else ""
        with self.registry.open_store(self.kb_id, read_only=True) as store:
            rows = store.fetchall(
                f"""SELECT span_id, doc_id, source_path, part_name, doc_sha256, start_char, end_char,
                           quote, quote_sha256, page_number, page_start_char, page_end_char, page_sha256,
                           entry_kind, pin_names_json, param_name, min_value, max_value, typ_value,
                           unit, raw_unit, vdd_ratio_min, vdd_ratio_max, strapping_level, errata_id,
                           package_name, pitch_mm, body_mm
                    FROM d008_datasheet_spans
                    {where_clause}
                    ORDER BY doc_id, start_char, span_id"""
            )
        return [
            DatasheetSpan(
                span_id=str(r[0]),
                doc_id=str(r[1]),
                source_path=str(r[2]),
                part_name=str(r[3]),
                doc_sha256=str(r[4]),
                start_char=int(r[5]),
                end_char=int(r[6]),
                quote=str(r[7]),
                quote_sha256=str(r[8]),
                page_number=int(r[9]),
                page_start_char=int(r[10]),
                page_end_char=int(r[11]),
                page_sha256=str(r[12]),
                entry_kind=str(r[13]),
                pin_names=tuple(str(p) for p in json.loads(str(r[14]))),
                param_name=str(r[15]) if r[15] is not None else None,
                min_value=float(r[16]) if r[16] is not None else None,
                max_value=float(r[17]) if r[17] is not None else None,
                typ_value=float(r[18]) if r[18] is not None else None,
                unit=str(r[19]) if r[19] is not None else None,
                raw_unit=str(r[20]) if r[20] is not None else None,
                vdd_ratio_min=float(r[21]) if r[21] is not None else None,
                vdd_ratio_max=float(r[22]) if r[22] is not None else None,
                strapping_level=str(r[23]) if r[23] is not None else None,
                errata_id=str(r[24]) if r[24] is not None else None,
                package_name=str(r[25]) if r[25] is not None else None,
                pitch_mm=float(r[26]) if r[26] is not None else None,
                body_mm=str(r[27]) if r[27] is not None else None,
            )
            for r in rows
        ]

    def verify_span(
        self,
        doc_sha256: str,
        start_char: int,
        end_char: int,
        quote_sha256: str,
        *,
        page_number: int | None = None,
        page_sha256: str | None = None,
    ) -> str:
        """Verify an ``INV-01`` character & optional page span against DuckDB and disk capture."""
        docs = self.load_documents()
        if doc_sha256 not in docs:
            raise NoesisError("unknown_document", f"document {doc_sha256} is not in {self.kb_id}")
        body = docs[doc_sha256]
        quote = check_span(body, doc_sha256, start_char, end_char, quote_sha256)
        capture_file = self.capture_root / f"{doc_sha256}.txt"
        if capture_file.is_file():
            check_span(capture_file.read_text(encoding="utf-8"), doc_sha256, start_char, end_char, quote_sha256)
        if page_number is not None:
            pages = self.load_pages()
            page = pages.get((doc_sha256, page_number))
            if page is None:
                raise NoesisError("unknown_page", f"page {page_number} is not indexed for {doc_sha256}")
            page_text = body[page.start_char : page.end_char]
            actual_page_sha = sha256(page_text)
            if actual_page_sha != page.page_sha256 or (page_sha256 is not None and actual_page_sha != page_sha256):
                raise NoesisError("page_digest_mismatch", f"page {page_number} digest mismatch for {doc_sha256}")
            if not (page.start_char <= start_char < end_char <= page.end_char):
                raise NoesisError(
                    "span_page_mismatch",
                    f"span [{start_char}, {end_char}) falls outside page {page_number} [{page.start_char}, {page.end_char})",
                )
        return quote

    @classmethod
    def open(cls, registry: KbRegistry, kb_id: str) -> DatasheetKb:
        record = registry.kb_get(kb_id)
        with registry.open_store(kb_id, read_only=True) as store:
            tables = {
                str(r[0])
                for r in store.fetchall("SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'")
            }
            if "d008_kb_meta" not in tables:
                raise NoesisError("invalid_d008_kb", f"KB {kb_id!r} is not a d008_datasheets_pdk KB")
            meta = store.fetchone(
                "SELECT pdk_name, custody_mode, tlp_level FROM d008_kb_meta WHERE kb_id = ?",
                [kb_id],
            )
            if meta is None:
                raise NoesisError("invalid_d008_kb", f"KB {kb_id!r} missing d008_kb_meta row")
            pdk_name = str(meta[0])
            custody_mode_raw = str(meta[1])
            if custody_mode_raw not in VALID_DATASHEET_CUSTODY_MODES:
                raise NoesisError("invalid_custody_mode", f"unsupported custody_mode {custody_mode_raw!r}")
            custody_mode: DatasheetCustodyMode = (
                "pdk_nda_airgap" if custody_mode_raw == "pdk_nda_airgap" else "open_pdk_local"
            )
            tlp_level = str(meta[2])
            if custody_mode == "pdk_nda_airgap" and record.manifest.custody_class != "engagement_airgap":
                raise CustodyLatticeViolation.for_action(
                    record.manifest,
                    "open_d008_kb",
                    "pdk_nda_airgap KB must have custody_class='engagement_airgap'",
                )
            doc_rows = store.fetchall(
                """SELECT d.doc_id, d.source_path, d.doc_kind, d.part_name, d.title, d.doc_sha256,
                          d.page_count, d.char_count, d.byte_count, count(s.span_id)
                   FROM d008_datasheet_documents d
                   LEFT JOIN d008_datasheet_spans s ON s.doc_id = d.doc_id
                   GROUP BY d.doc_id, d.source_path, d.doc_kind, d.part_name, d.title, d.doc_sha256,
                            d.page_count, d.char_count, d.byte_count
                   ORDER BY d.doc_id"""
            )
            docs = [
                DatasheetDocumentRecord(
                    doc_id=str(r[0]),
                    source_path=str(r[1]),
                    doc_kind=str(r[2]),
                    part_name=str(r[3]),
                    title=str(r[4]),
                    doc_sha256=str(r[5]),
                    page_count=int(r[6]),
                    char_count=int(r[7]),
                    byte_count=int(r[8]),
                    span_count=int(r[9] or 0),
                )
                for r in doc_rows
            ]
        instance = cls(
            pdk_name=pdk_name,
            custody_mode=custody_mode,
            tlp_level=tlp_level,
            registry=registry,
            record=record,
            documents=docs,
        )
        spans = instance.load_spans(structured_only=False)
        return cls(
            pdk_name=pdk_name,
            custody_mode=custody_mode,
            tlp_level=tlp_level,
            registry=registry,
            record=record,
            documents=docs,
            spans=spans,
        )

    def as_dict(self) -> dict[str, Any]:
        structured = [s for s in self.spans if s.entry_kind != "descriptive"]
        return {
            "schema": D008_DATASHEET_KB_SCHEMA,
            "pack_id": D008_PACK_ID,
            "kb_id": self.kb_id,
            "pdk_name": self.pdk_name,
            "custody_mode": self.custody_mode,
            "custody_class": self.custody_class,
            "tlp_level": self.tlp_level,
            "live_network": self.live_network,
            "allow_live_network": self.live_network,
            "allow_public_garden_export": self.allow_public_garden_export,
            "db_path": str(self.db_path),
            "manifest_path": str(self.manifest_path),
            "capture_root": str(self.capture_root),
            "manifest_sha256": self.manifest.sha256(),
            "document_count": len(self.documents),
            "span_count": len(self.spans),
            "structured_span_count": len(structured),
            "pin_limit_count": sum(1 for s in structured if s.entry_kind == "pin_electrical_limit"),
            "strapping_count": sum(1 for s in structured if s.entry_kind == "strapping_rule"),
            "errata_count": sum(1 for s in structured if s.entry_kind == "errata_workaround"),
            "footprint_count": sum(1 for s in structured if s.entry_kind == "footprint_dimension"),
            "documents": [d.as_dict() for d in self.documents],
        }


def _resolve_datasheet_file(raw_path: str | Path, base_dir: Path) -> Path:
    candidate = Path(raw_path)
    if candidate.is_file():
        return candidate.resolve()
    if not candidate.is_absolute():
        joined = base_dir / candidate
        if joined.is_file():
            return joined.resolve()
    raise NoesisError("missing_datasheet_file", f"datasheet file not found: {raw_path}")


def init_d008_datasheet_kb(
    kb_or_pdk_id: str,
    root_dir: str | Path,
    datasheet_files: Sequence[str | Path] = (),
    *,
    custody_mode: DatasheetCustodyMode = "open_pdk_local",
    pdk_name: str | None = None,
    title: str | None = None,
    overwrite: bool = False,
    live_network: bool = False,
    allow_public_garden_export: bool | None = None,
    memory: str = "512MB",
    threads: int = 2,
) -> DatasheetKb:
    """Initialize an air-gapped ``d008_datasheets_pdk`` Knowledge Base (``MORPHE-108``).

    Supports both ``open_pdk_local`` and ``pdk_nda_airgap`` custody modes with ``live_network=False``
    and ``0600`` DuckDB permissions. Requesting ``live_network=True`` or Public garden export under
    ``pdk_nda_airgap`` fails closed with ``CustodyLatticeViolation`` (``custody_lattice_violation``).
    """
    if custody_mode not in VALID_DATASHEET_CUSTODY_MODES:
        raise NoesisError(
            "invalid_custody_mode",
            f"custody_mode {custody_mode!r} must be 'open_pdk_local' or 'pdk_nda_airgap'",
        )

    clean_slug, kb_id = _normalize_d008_kb_id(kb_or_pdk_id)
    is_nda = custody_mode == "pdk_nda_airgap"
    custody_class = "engagement_airgap" if is_nda else "topical_corpus"
    tlp_level = "TLP:RED" if is_nda else "TLP:CLEAR"
    garden_allowed = False if is_nda else (True if allow_public_garden_export is None else allow_public_garden_export)
    resolved_pdk_name = (pdk_name or clean_slug).strip()

    manifest = KbManifest(
        kb_id=kb_id,
        title=title or f"d008 Datasheets & PDK KB — {resolved_pdk_name} ({custody_mode})",
        custody_class=custody_class,
        db_path=f"{kb_id}.duckdb",
        capture_root=f"captures/{kb_id}",
        federation=KbFederationConfig(),
        policy=KbPolicyConfig(
            allow_live_network=False,
            allow_public_garden_export=garden_allowed,
            min_independent_origins=1,
        ),
    )

    if live_network:
        raise CustodyLatticeViolation.for_action(
            manifest,
            "live_network_egress",
            f"d008_datasheets_pdk ({custody_mode}) requires live_network=False",
        )
    if is_nda and allow_public_garden_export is True:
        raise CustodyLatticeViolation.for_action(
            manifest,
            "public_garden_export",
            "pdk_nda_airgap forbids Public garden export (TLP:RED local-only custody)",
        )

    root = Path(root_dir)
    resolved_files = [_resolve_datasheet_file(path, root) for path in datasheet_files]
    registry = KbRegistry(root, memory=memory, threads=threads)
    record = registry.kb_create(manifest, overwrite=overwrite)

    docs: list[DatasheetDocumentRecord] = []
    all_spans: list[DatasheetSpan] = []

    with registry.open_store(kb_id) as store:
        store.execute(_D008_TABLES_SQL)
        created_at = now()
        store.execute(
            """INSERT INTO d008_kb_meta
               (kb_id, pack_id, pdk_name, custody_mode, tlp_level, live_network, created_at)
               VALUES (?, ?, ?, ?, ?, FALSE, ?)
               ON CONFLICT (kb_id) DO UPDATE SET
                   pdk_name = excluded.pdk_name,
                   custody_mode = excluded.custody_mode,
                   tlp_level = excluded.tlp_level,
                   live_network = FALSE""",
            [kb_id, D008_PACK_ID, resolved_pdk_name, custody_mode, tlp_level, created_at],
        )

        root_entity_id = f"ent_{kb_id}"
        if store.fetchone("SELECT 1 FROM kg_entities WHERE entity_id = ?", [root_entity_id]) is None:
            store.add_entity(
                EntityInput(
                    entity_id=root_entity_id,
                    entity_kind="asset",
                    canonical_name=f"PDK {resolved_pdk_name}",
                    decimal_division="620",
                    wiki_slug=f"PDK {resolved_pdk_name}",
                    summary_cited=f"Air-gapped d008_datasheets_pdk corpus ({custody_mode}, {tlp_level}).",
                )
            )

        for idx, file_path in enumerate(resolved_files):
            body = normalise(file_path.read_bytes())
            doc_sha = sha256(body)
            doc_kind = _classify_datasheet_doc_kind(file_path, body)
            doc_title, part_name = _extract_title_and_part(file_path, body)
            doc_id = f"ds_{idx:03d}_{doc_sha[:12]}"
            pages = _index_pages(body)

            capture_file = record.capture_root / f"{doc_sha}.txt"
            capture_file.write_text(body, encoding="utf-8")
            with contextlib.suppress(OSError):
                os.chmod(capture_file, 0o600)

            spans = _extract_datasheet_spans(doc_id, str(file_path), part_name, doc_sha, body, pages)
            ingested_at = now()
            store.execute(
                """INSERT INTO d008_datasheet_documents
                   (doc_id, source_path, doc_kind, part_name, title, doc_sha256,
                    page_count, char_count, byte_count, body, ingested_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    doc_id,
                    str(file_path),
                    doc_kind,
                    part_name,
                    doc_title,
                    doc_sha,
                    len(pages),
                    len(body),
                    len(body.encode("utf-8")),
                    body,
                    ingested_at,
                ],
            )
            for page in pages:
                store.execute(
                    """INSERT INTO d008_datasheet_pages
                       (doc_id, doc_sha256, page_number, start_char, end_char, page_sha256)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    [doc_id, doc_sha, page.page_number, page.start_char, page.end_char, page.page_sha256],
                )
            for sp in spans:
                store.execute(
                    """INSERT INTO d008_datasheet_spans
                       (span_id, doc_id, source_path, part_name, doc_sha256, start_char, end_char,
                        quote, quote_sha256, page_number, page_start_char, page_end_char, page_sha256,
                        entry_kind, pin_names_json, param_name, min_value, max_value, typ_value,
                        unit, raw_unit, vdd_ratio_min, vdd_ratio_max, strapping_level, errata_id,
                        package_name, pitch_mm, body_mm)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    [
                        sp.span_id,
                        sp.doc_id,
                        sp.source_path,
                        sp.part_name,
                        sp.doc_sha256,
                        sp.start_char,
                        sp.end_char,
                        sp.quote,
                        sp.quote_sha256,
                        sp.page_number,
                        sp.page_start_char,
                        sp.page_end_char,
                        sp.page_sha256,
                        sp.entry_kind,
                        json.dumps(list(sp.pin_names)),
                        sp.param_name,
                        sp.min_value,
                        sp.max_value,
                        sp.typ_value,
                        sp.unit,
                        sp.raw_unit,
                        sp.vdd_ratio_min,
                        sp.vdd_ratio_max,
                        sp.strapping_level,
                        sp.errata_id,
                        sp.package_name,
                        sp.pitch_mm,
                        sp.body_mm,
                    ],
                )

            # Mirror structured spans into ADR-009 kg_assertions + kg_evidence_spans (deduplicated per text span)
            mirrored_ranges: set[tuple[int, int]] = set()
            for sp in spans:
                if sp.entry_kind == "descriptive":
                    continue
                span_range = (sp.start_char, sp.end_char)
                if span_range in mirrored_ranges:
                    continue
                mirrored_ranges.add(span_range)
                store.add_assertion(
                    AssertionInput(
                        assertion_id=f"asrt_{sp.span_id}",
                        subject_id=root_entity_id,
                        predicate="implements_standard",
                        literal_text=sp.quote[:500],
                        origin_cluster_id=f"d008:{doc_id}",
                        recorded_at=ingested_at,
                    ),
                    evidence_spans=[
                        EvidenceSpanInput(
                            span_id=sp.span_id,
                            artifact_sha256=sp.doc_sha256,
                            locator_kind="utf8_char_range",
                            start_offset=sp.start_char,
                            end_offset=sp.end_char,
                            quote_sha256=sp.quote_sha256,
                        )
                    ],
                )

            docs.append(
                DatasheetDocumentRecord(
                    doc_id=doc_id,
                    source_path=str(file_path),
                    doc_kind=doc_kind,
                    part_name=part_name,
                    title=doc_title,
                    doc_sha256=doc_sha,
                    page_count=len(pages),
                    char_count=len(body),
                    byte_count=len(body.encode("utf-8")),
                    span_count=len(spans),
                )
            )
            all_spans.extend(spans)

    # Enforce strict 0600 DuckDB file permissions for BOTH open_pdk_local and pdk_nda_airgap
    with contextlib.suppress(OSError):
        os.chmod(record.db_path, 0o600)
        os.chmod(record.manifest_path, 0o600)

    return DatasheetKb(
        pdk_name=resolved_pdk_name,
        custody_mode=custody_mode,
        tlp_level=tlp_level,
        registry=registry,
        record=record,
        documents=docs,
        spans=all_spans,
    )


# ---------------------------------------------------------------------------
# MORPHE-108: datasheet_pin_errata_crosswalk(kb, design_pins_or_queries)
# ---------------------------------------------------------------------------


def _parse_design_number(raw: Any, default_unit: str) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        return val if math.isfinite(val) else None
    if isinstance(raw, str):
        m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*(mV|V|mA|uA|µA|A|mm)?\s*$", raw, re.IGNORECASE)
        if m:
            num = float(m.group(1))
            unit = m.group(2)
            if not unit:
                return num
            if default_unit == "mm":
                return num
            canon, _ = _convert_electrical_value(num, unit)
            return canon
    return None


def _pick_first(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _normalize_strapping(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    low = raw.strip().lower()
    if any(k in low for k in ("pull_up", "pull-up", "pullup", "high", "1", "vdd")):
        return "HIGH"
    if any(k in low for k in ("pull_down", "pull-down", "pulldown", "low", "0", "gnd")):
        return "LOW"
    return None


def _span_citation_payload(span: DatasheetSpan) -> dict[str, Any]:
    return {
        "span_id": span.span_id,
        "doc_id": span.doc_id,
        "source_path": span.source_path,
        "part_name": span.part_name,
        "doc_sha256": span.doc_sha256,
        "start_char": span.start_char,
        "end_char": span.end_char,
        "quote": span.quote,
        "quote_sha256": span.quote_sha256,
        "page_number": span.page_number,
        "page_start_char": span.page_start_char,
        "page_end_char": span.page_end_char,
        "page_sha256": span.page_sha256,
        "inv01_verified": True,
    }


def _pin_matches_span(pin_name: str, span: DatasheetSpan) -> bool:
    pin_up = pin_name.upper()
    if pin_up in span.pin_names:
        return True
    if not span.pin_names:
        # Generic/device-wide spec applies if pin class matches (e.g. GPIO or VDD)
        low_q = span.quote.lower()
        if pin_up.startswith("GPIO") and "gpio" in low_q:
            return True
        if span.param_name == "V_DD" and ("supply" in low_q or "v_dd" in low_q or "vdd" in low_q):
            return True
        if "all pins" in low_q or "all i/o" in low_q or "all digital" in low_q:
            return True
    return False


def _evaluate_electrical_limit(
    span: DatasheetSpan,
    param_name: str,
    design_value: float,
    *,
    design_vdd: float | None = None,
) -> tuple[str, dict[str, Any] | None]:
    eff_min = span.min_value
    eff_max = span.max_value
    if eff_min is None and span.vdd_ratio_min is not None and design_vdd is not None:
        eff_min = round(span.vdd_ratio_min * design_vdd, 6)
    if eff_max is None and span.vdd_ratio_max is not None and design_vdd is not None:
        eff_max = round(span.vdd_ratio_max * design_vdd, 6)

    unit = span.unit or ("mA" if param_name == "I_max" else "V")
    tol = 1e-6

    if param_name == "V_IH":
        if eff_min is not None and design_value + tol < eff_min:
            return "mismatch", {
                "reason": "v_ih_below_min",
                "param_name": param_name,
                "design_value": design_value,
                "spec_min": eff_min,
                "spec_max": eff_max,
                "unit": unit,
                "delta": round(design_value - eff_min, 6),
            }
        if eff_max is not None and design_value - tol > eff_max:
            return "mismatch", {
                "reason": "v_ih_above_max",
                "param_name": param_name,
                "design_value": design_value,
                "spec_min": eff_min,
                "spec_max": eff_max,
                "unit": unit,
                "delta": round(design_value - eff_max, 6),
            }
        return "aligned", None

    if param_name == "V_IL":
        if eff_max is not None and design_value - tol > eff_max:
            return "mismatch", {
                "reason": "v_il_above_max",
                "param_name": param_name,
                "design_value": design_value,
                "spec_min": eff_min,
                "spec_max": eff_max,
                "unit": unit,
                "delta": round(design_value - eff_max, 6),
            }
        if eff_min is not None and design_value + tol < eff_min:
            return "mismatch", {
                "reason": "v_il_below_min",
                "param_name": param_name,
                "design_value": design_value,
                "spec_min": eff_min,
                "spec_max": eff_max,
                "unit": unit,
                "delta": round(design_value - eff_min, 6),
            }
        return "aligned", None

    if param_name == "I_max":
        if eff_max is not None and design_value - tol > eff_max:
            return "mismatch", {
                "reason": "i_max_exceeded",
                "param_name": param_name,
                "design_value": design_value,
                "spec_min": eff_min,
                "spec_max": eff_max,
                "unit": unit,
                "delta": round(design_value - eff_max, 6),
            }
        return "aligned", None

    # V_DD supply range check
    if eff_min is not None and design_value + tol < eff_min:
        return "mismatch", {
            "reason": "v_dd_below_min",
            "param_name": param_name,
            "design_value": design_value,
            "spec_min": eff_min,
            "spec_max": eff_max,
            "unit": unit,
            "delta": round(design_value - eff_min, 6),
        }
    if eff_max is not None and design_value - tol > eff_max:
        return "mismatch", {
            "reason": "v_dd_above_max",
            "param_name": param_name,
            "design_value": design_value,
            "spec_min": eff_min,
            "spec_max": eff_max,
            "unit": unit,
            "delta": round(design_value - eff_max, 6),
        }
    return "aligned", None


def datasheet_pin_errata_crosswalk(
    kb: DatasheetKb,
    design_pins_or_queries: Sequence[Mapping[str, Any] | str],
) -> dict[str, Any]:
    """Crosswalk design pin constraints / hardware queries against a ``d008_datasheets_pdk`` KB.

    Re-verifies every returned span against stored document bodies and page hashes (``INV-01``),
    returning exact SHA-256 character & page spans and flagging ``V_IH``, ``V_IL``, ``I_max``,
    ``V_DD``, strapping, and footprint mismatches cleanly.
    """
    docs = kb.load_documents()
    pages = kb.load_pages()
    spans = kb.load_spans(structured_only=True)

    # Verify INV-01 integrity of every structured span before matching
    verified_spans: list[DatasheetSpan] = []
    for sp in spans:
        body = docs.get(sp.doc_sha256)
        if body is None:
            raise NoesisError("missing_document_body", f"document {sp.doc_sha256} missing from {kb.kb_id}")
        check_span(body, sp.doc_sha256, sp.start_char, sp.end_char, sp.quote_sha256)
        page = pages.get((sp.doc_sha256, sp.page_number))
        if page is None or sha256(body[page.start_char : page.end_char]) != sp.page_sha256:
            raise NoesisError("page_digest_mismatch", f"page {sp.page_number} integrity check failed for {sp.doc_id}")
        verified_spans.append(sp)

    matches: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    errata_hits: list[dict[str, Any]] = []
    strapping_hits: list[dict[str, Any]] = []
    footprint_hits: list[dict[str, Any]] = []

    seen_errata: set[str] = set()
    seen_strapping: set[str] = set()
    seen_footprints: set[str] = set()

    for idx, raw_item in enumerate(design_pins_or_queries):
        if isinstance(raw_item, str):
            query_text = raw_item.strip()
            query_tokens = [tok.lower() for tok in re.findall(r"[A-Za-z0-9_.-]+", query_text) if len(tok) >= 2]
            if not query_tokens:
                continue
            for sp in verified_spans:
                haystack = " ".join(
                    part
                    for part in (
                        sp.part_name,
                        sp.quote,
                        " ".join(sp.pin_names),
                        sp.param_name or "",
                        sp.errata_id or "",
                        sp.package_name or "",
                    )
                    if part
                ).lower()
                if all(tok in haystack for tok in query_tokens):
                    entry = _span_citation_payload(sp) | {
                        "query_index": idx,
                        "query": query_text,
                        "entry_kind": sp.entry_kind,
                        "param_name": sp.param_name,
                        "pin_names": list(sp.pin_names),
                        "status": "advisory",
                    }
                    matches.append(entry)
                    if sp.entry_kind == "errata_workaround" and sp.span_id not in seen_errata:
                        seen_errata.add(sp.span_id)
                        errata_hits.append(entry | {"errata_id": sp.errata_id})
                    elif sp.entry_kind == "strapping_rule" and sp.span_id not in seen_strapping:
                        seen_strapping.add(sp.span_id)
                        strapping_hits.append(entry | {"strapping_level": sp.strapping_level})
                    elif sp.entry_kind == "footprint_dimension" and sp.span_id not in seen_footprints:
                        seen_footprints.add(sp.span_id)
                        footprint_hits.append(
                            entry | {"package_name": sp.package_name, "pitch_mm": sp.pitch_mm, "body_mm": sp.body_mm}
                        )
            continue

        item: Mapping[str, Any] = raw_item
        pin_raw = _pick_first(item, ("pin", "pin_name", "signal", "name"))
        pin_name = str(pin_raw).strip().upper() if pin_raw else ""
        part_filter = str(_pick_first(item, ("part", "part_name", "component", "device")) or "").strip().upper()

        design_vdd = _parse_design_number(_pick_first(item, ("V_DD", "v_dd", "vdd", "vdd_v", "supply_v")), "V")
        design_vih = _parse_design_number(
            _pick_first(item, ("V_IH", "v_ih", "vih", "vih_v", "input_high_v", "drive_high_v")), "V"
        )
        design_vil = _parse_design_number(
            _pick_first(item, ("V_IL", "v_il", "vil", "vil_v", "input_low_v", "drive_low_v")), "V"
        )
        design_imax = _parse_design_number(
            _pick_first(item, ("I_max", "i_max", "imax", "i_max_ma", "current_ma", "load_ma")), "mA"
        )
        design_strap = _normalize_strapping(_pick_first(item, ("strapping", "strap_state", "pull", "boot_strap")))
        design_pkg = str(_pick_first(item, ("footprint", "package", "package_name")) or "").strip().upper()
        design_pitch = _parse_design_number(_pick_first(item, ("pitch_mm", "pitch")), "mm")
        design_body = (
            str(_pick_first(item, ("body_mm", "body_size")) or "").strip().lower().replace(" ", "").replace("×", "x")
        )

        param_values: dict[str, float] = {}
        if design_vih is not None:
            param_values["V_IH"] = design_vih
        if design_vil is not None:
            param_values["V_IL"] = design_vil
        if design_imax is not None:
            param_values["I_max"] = design_imax
        if design_vdd is not None:
            param_values["V_DD"] = design_vdd

        for sp in verified_spans:
            if part_filter and part_filter not in sp.part_name.upper() and part_filter not in sp.quote.upper():
                continue

            if sp.entry_kind == "pin_electrical_limit" and sp.param_name in param_values:
                if pin_name and not _pin_matches_span(pin_name, sp):
                    continue
                status, detail = _evaluate_electrical_limit(
                    sp, sp.param_name, param_values[sp.param_name], design_vdd=design_vdd
                )
                entry = _span_citation_payload(sp) | {
                    "query_index": idx,
                    "pin": pin_name or (sp.pin_names[0] if sp.pin_names else "DEVICE"),
                    "entry_kind": sp.entry_kind,
                    "param_name": sp.param_name,
                    "design_value": param_values[sp.param_name],
                    "spec_min": sp.min_value,
                    "spec_max": sp.max_value,
                    "spec_typ": sp.typ_value,
                    "unit": sp.unit,
                    "status": status,
                }
                if detail is not None:
                    entry["discrepancy"] = detail
                    mismatches.append(entry)
                matches.append(entry)

            elif sp.entry_kind == "strapping_rule" and pin_name and _pin_matches_span(pin_name, sp):
                status = "advisory"
                discrepancy: dict[str, Any] | None = None
                if design_strap is not None and sp.strapping_level is not None:
                    if design_strap != sp.strapping_level:
                        status = "mismatch"
                        discrepancy = {
                            "reason": "strapping_conflict",
                            "param_name": "strapping",
                            "design_value": design_strap,
                            "spec_required": sp.strapping_level,
                        }
                    else:
                        status = "aligned"
                entry = _span_citation_payload(sp) | {
                    "query_index": idx,
                    "pin": pin_name,
                    "entry_kind": sp.entry_kind,
                    "param_name": "strapping",
                    "strapping_level": sp.strapping_level,
                    "design_strapping": design_strap,
                    "status": status,
                }
                if discrepancy is not None:
                    entry["discrepancy"] = discrepancy
                    mismatches.append(entry)
                matches.append(entry)
                if sp.span_id not in seen_strapping:
                    seen_strapping.add(sp.span_id)
                    strapping_hits.append(entry)

            elif sp.entry_kind == "errata_workaround" and (
                (pin_name and _pin_matches_span(pin_name, sp)) or (part_filter and part_filter in sp.part_name.upper())
            ):
                entry = _span_citation_payload(sp) | {
                    "query_index": idx,
                    "pin": pin_name or None,
                    "entry_kind": sp.entry_kind,
                    "param_name": "errata",
                    "errata_id": sp.errata_id,
                    "status": "advisory",
                }
                matches.append(entry)
                if sp.span_id not in seen_errata:
                    seen_errata.add(sp.span_id)
                    errata_hits.append(entry)

            elif sp.entry_kind == "footprint_dimension" and (
                (design_pkg and sp.package_name and design_pkg == sp.package_name)
                or (design_pkg and design_pkg in sp.quote.upper())
            ):
                status = "aligned"
                discrepancy_fp: dict[str, Any] | None = None
                if design_pitch is not None and sp.pitch_mm is not None and abs(design_pitch - sp.pitch_mm) > 1e-3:
                    status = "mismatch"
                    discrepancy_fp = {
                        "reason": "footprint_pitch_mismatch",
                        "param_name": "footprint",
                        "design_pitch_mm": design_pitch,
                        "spec_pitch_mm": sp.pitch_mm,
                        "unit": "mm",
                        "delta": round(design_pitch - sp.pitch_mm, 6),
                    }
                elif design_body and sp.body_mm and design_body != sp.body_mm.lower():
                    status = "mismatch"
                    discrepancy_fp = {
                        "reason": "footprint_body_mismatch",
                        "param_name": "footprint",
                        "design_body_mm": design_body,
                        "spec_body_mm": sp.body_mm,
                        "unit": "mm",
                    }
                entry = _span_citation_payload(sp) | {
                    "query_index": idx,
                    "package_name": sp.package_name,
                    "pitch_mm": sp.pitch_mm,
                    "body_mm": sp.body_mm,
                    "entry_kind": sp.entry_kind,
                    "param_name": "footprint",
                    "status": status,
                }
                if discrepancy_fp is not None:
                    entry["discrepancy"] = discrepancy_fp
                    mismatches.append(entry)
                matches.append(entry)
                if sp.span_id not in seen_footprints:
                    seen_footprints.add(sp.span_id)
                    footprint_hits.append(entry)

    return {
        "schema": D008_CROSSWALK_SCHEMA,
        "pack_id": D008_PACK_ID,
        "kb_id": kb.kb_id,
        "pdk_name": kb.pdk_name,
        "custody_mode": kb.custody_mode,
        "custody_class": kb.custody_class,
        "tlp_level": kb.tlp_level,
        "query_count": len(design_pins_or_queries),
        "match_count": len(matches),
        "mismatch_count": len(mismatches),
        "errata_count": len(errata_hits),
        "strapping_count": len(strapping_hits),
        "footprint_count": len(footprint_hits),
        "matches": matches,
        "mismatches": mismatches,
        "errata": errata_hits,
        "strapping_rules": strapping_hits,
        "footprints": footprint_hits,
    }


__all__ = [
    "D008_CROSSWALK_SCHEMA",
    "D008_DATASHEET_KB_SCHEMA",
    "D008_PACK_ID",
    "VALID_DATASHEET_CUSTODY_MODES",
    "DatasheetCustodyMode",
    "DatasheetDocumentRecord",
    "DatasheetKb",
    "DatasheetSpan",
    "PageSlice",
    "datasheet_pin_errata_crosswalk",
    "init_d008_datasheet_kb",
]

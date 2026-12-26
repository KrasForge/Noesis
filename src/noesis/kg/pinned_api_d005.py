"""Lockfile-Pinned API Grounding for ``d005_software_packages`` (NOESIS-3501 / ADR-008).

Deterministic parsers for ``Cargo.lock``, ``uv.lock``, ``pnpm-lock.yaml``, ``pom.xml``, and
internal Aristoteles ADRs / OpenWiki Markdown API documents into ``d005_software_packages``
DuckDB tables (``pinned_source_docs``, ``pinned_packages``, ``pinned_api_symbols``) with exact
SHA-256 source document digests and character/byte spans (``NOESIS-INV-01``).

Exposes:
- ``index_lockfile_apis(kb_or_conn, lockfile_paths, api_docs=...)``
- ``lookup_pinned_api(kb_or_conn, *, ecosystem, package, version, symbol=None)`` returning
  strictly sub-2 KiB (``<= 2048`` bytes) anchored signatures, deprecation notices, docstrings,
  and SHA-256 character/byte spans (zero unanchored prose).
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import duckdb

from ..errors import NoesisError
from ..kb.text import normalise, sha256
from ..times import now
from ..verifier.spans import check_span
from .registry import KbRecord, KgStore

D005_PACK_ID = "d005_software_packages"
PINNED_API_INDEX_SCHEMA = "noesis.d005-pinned-api-index-v1"
PINNED_API_LOOKUP_SCHEMA = "noesis.d005-pinned-api-lookup-v1"
SUPPORTED_ECOSYSTEMS: frozenset[str] = frozenset({"cargo", "pypi", "npm", "maven", "aristoteles"})
LOOKUP_MAX_BYTES = 2048

_D005_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS pinned_source_docs (
    doc_id          VARCHAR PRIMARY KEY,
    source_path     VARCHAR NOT NULL,
    source_kind     VARCHAR NOT NULL,
    doc_sha256      CHAR(64) NOT NULL,
    char_count      BIGINT NOT NULL,
    byte_count      BIGINT NOT NULL,
    body            VARCHAR NOT NULL,
    indexed_at      TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS pinned_packages (
    package_key     VARCHAR PRIMARY KEY,
    ecosystem       VARCHAR NOT NULL,
    package         VARCHAR NOT NULL,
    version         VARCHAR NOT NULL,
    lockfile_kind   VARCHAR NOT NULL,
    source_path     VARCHAR NOT NULL,
    doc_sha256      CHAR(64) NOT NULL,
    start_char      BIGINT NOT NULL,
    end_char        BIGINT NOT NULL,
    start_byte      BIGINT NOT NULL,
    end_byte        BIGINT NOT NULL,
    quote           VARCHAR NOT NULL,
    quote_sha256    CHAR(64) NOT NULL,
    checksum        VARCHAR,
    indexed_at      TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS pinned_api_symbols (
    symbol_id           VARCHAR PRIMARY KEY,
    ecosystem           VARCHAR NOT NULL,
    package             VARCHAR NOT NULL,
    version             VARCHAR NOT NULL,
    symbol              VARCHAR NOT NULL,
    symbol_kind         VARCHAR NOT NULL,
    signature           VARCHAR NOT NULL,
    deprecation_notice  VARCHAR,
    docstring           VARCHAR,
    source_path         VARCHAR NOT NULL,
    doc_sha256          CHAR(64) NOT NULL,
    start_char          BIGINT NOT NULL,
    end_char            BIGINT NOT NULL,
    start_byte          BIGINT NOT NULL,
    end_byte            BIGINT NOT NULL,
    quote_sha256        CHAR(64) NOT NULL,
    indexed_at          TIMESTAMPTZ NOT NULL
);
"""

_ECOSYSTEM_ALIASES: Mapping[str, str] = {
    "cargo": "cargo",
    "rust": "cargo",
    "crates": "cargo",
    "crates.io": "cargo",
    "pypi": "pypi",
    "python": "pypi",
    "uv": "pypi",
    "npm": "npm",
    "pnpm": "npm",
    "node": "npm",
    "javascript": "npm",
    "typescript": "npm",
    "maven": "maven",
    "java": "maven",
    "jvm": "maven",
    "aristoteles": "aristoteles",
    "adr": "aristoteles",
    "openwiki": "aristoteles",
    "internal": "aristoteles",
}

_TOML_PKG_HEADER_RE = re.compile(r"(?m)^\s*\[\[package\]\]\s*$")
_XML_DEP_BLOCK_RE = re.compile(r"<dependency\b[^>]*>.*?</dependency>", re.DOTALL)
_XML_PROP_REF_RE = re.compile(r"\$\{([^}]+)\}")
_MD_FRONTMATTER_RE = re.compile(r"\A---\n(.*?)\n---\n?", re.DOTALL)
_MD_HEADING_RE = re.compile(r"(?m)^(#{1,6})\s+(.+?)\s*$")
_MD_DEPRECATION_RE = re.compile(
    r"(?im)^(?:\s*[-*>]?\s*\*{0,2}(?:deprecated|deprecation|@deprecated)\*{0,2}\s*[:\-]\s*(.+)|\s*@deprecated\s+(.+))$"
)
_MD_SIG_LINE_RE = re.compile(r"(?im)^\s*[-*]?\s*\*{0,2}signature\*{0,2}\s*[:]\s*`?([^`\n]+)`?\s*$")
_MD_CODE_FENCE_RE = re.compile(r"```[A-Za-z0-9_+-]*\n(.*?)\n```", re.DOTALL)
_MD_SYMBOL_TOKEN_RE = re.compile(r"`([^`\n]{1,220})`")
_MD_META_LINE_RE = re.compile(r"(?im)^\s*(ecosystem|package|version|adr|doc_id)\s*[:=]\s*[\"']?([^\"'\n]+)[\"']?\s*$")


@dataclass(frozen=True)
class PinnedPackageRecord:
    package_key: str
    ecosystem: str
    package: str
    version: str
    lockfile_kind: str
    source_path: str
    doc_sha256: str
    start_char: int
    end_char: int
    start_byte: int
    end_byte: int
    quote: str
    quote_sha256: str
    checksum: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PinnedApiSymbolRecord:
    symbol_id: str
    ecosystem: str
    package: str
    version: str
    symbol: str
    symbol_kind: str
    signature: str
    deprecation_notice: str | None
    docstring: str | None
    source_path: str
    doc_sha256: str
    start_char: int
    end_char: int
    start_byte: int
    end_byte: int
    quote_sha256: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_ecosystem(raw: str) -> str:
    cleaned = raw.strip().lower()
    mapped = _ECOSYSTEM_ALIASES.get(cleaned)
    if mapped is None:
        raise NoesisError(
            "invalid_ecosystem",
            f"unsupported ecosystem {raw!r}; expected one of {sorted(SUPPORTED_ECOSYSTEMS)}",
        )
    return mapped


def _verified_span(body: str, doc_sha256: str, start_char: int, end_char: int) -> tuple[int, int, int, int, str, str]:
    while start_char < end_char and body[start_char].isspace():
        start_char += 1
    while end_char > start_char and body[end_char - 1].isspace():
        end_char -= 1
    if not 0 <= start_char < end_char <= len(body):
        raise NoesisError("BROKEN_PROVENANCE_SPAN", f"invalid span [{start_char}, {end_char}) for len={len(body)}")
    quote = body[start_char:end_char]
    quote_sha = sha256(quote)
    check_span(body, doc_sha256, start_char, end_char, quote_sha)
    start_byte = len(body[:start_char].encode("utf-8"))
    end_byte = start_byte + len(quote.encode("utf-8"))
    return start_char, end_char, start_byte, end_byte, quote, quote_sha


def _package_key(ecosystem: str, package: str, version: str) -> str:
    return f"{ecosystem}:{package}@{version}"


def _symbol_id(ecosystem: str, package: str, version: str, symbol: str, start_char: int) -> str:
    digest = sha256(f"{ecosystem}|{package}|{version}|{symbol}|{start_char}")[:16]
    return f"sym_{ecosystem}_{digest}"


def _parse_toml_lock_packages(
    body: str,
    doc_sha256: str,
    source_path: str,
    *,
    ecosystem: str,
    lockfile_kind: str,
) -> list[PinnedPackageRecord]:
    matches = list(_TOML_PKG_HEADER_RE.finditer(body))
    records: list[PinnedPackageRecord] = []
    seen_keys: set[str] = set()

    for idx, match in enumerate(matches):
        block_start = match.start()
        block_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
        # Trim trailing non-package top-level sections (e.g., [metadata] in Cargo.lock)
        raw_block = body[block_start:block_end]
        next_section = re.search(r"(?m)^\[[^\[].*\]\s*$", raw_block[match.end() - block_start :])
        if next_section is not None:
            block_end = match.end() + next_section.start()
            raw_block = body[block_start:block_end]

        try:
            parsed = tomllib.loads(raw_block)
        except tomllib.TOMLDecodeError as exc:
            raise NoesisError(
                "invalid_lockfile",
                f"malformed TOML package block in {source_path}: {exc}",
            ) from exc

        pkgs = parsed.get("package")
        if not isinstance(pkgs, list) or not pkgs or not isinstance(pkgs[0], Mapping):
            continue
        pkg_entry = pkgs[0]
        name = str(pkg_entry.get("name", "")).strip()
        version = str(pkg_entry.get("version", "")).strip()
        if not name or not version:
            continue

        checksum: str | None = None
        if isinstance(pkg_entry.get("checksum"), str):
            checksum = str(pkg_entry["checksum"]).strip()
        elif isinstance(pkg_entry.get("sdist"), Mapping) and isinstance(pkg_entry["sdist"].get("hash"), str):
            checksum = str(pkg_entry["sdist"]["hash"]).strip()
        elif isinstance(pkg_entry.get("wheels"), list) and pkg_entry["wheels"]:
            first_wheel = pkg_entry["wheels"][0]
            if isinstance(first_wheel, Mapping) and isinstance(first_wheel.get("hash"), str):
                checksum = str(first_wheel["hash"]).strip()

        s_char, e_char, s_byte, e_byte, quote, quote_sha = _verified_span(body, doc_sha256, block_start, block_end)
        pkey = _package_key(ecosystem, name, version)
        if pkey in seen_keys:
            continue
        seen_keys.add(pkey)
        records.append(
            PinnedPackageRecord(
                package_key=pkey,
                ecosystem=ecosystem,
                package=name,
                version=version,
                lockfile_kind=lockfile_kind,
                source_path=source_path,
                doc_sha256=doc_sha256,
                start_char=s_char,
                end_char=e_char,
                start_byte=s_byte,
                end_byte=e_byte,
                quote=quote,
                quote_sha256=quote_sha,
                checksum=checksum,
            )
        )
    return records


def parse_cargo_lock(raw_text: str, source_path: str) -> tuple[str, str, list[PinnedPackageRecord]]:
    """Deterministically parse ``Cargo.lock`` into INV-01 anchored ``PinnedPackageRecord`` entries."""
    body = normalise(raw_text)
    doc_sha = sha256(body)
    return (
        body,
        doc_sha,
        _parse_toml_lock_packages(body, doc_sha, source_path, ecosystem="cargo", lockfile_kind="Cargo.lock"),
    )


def parse_uv_lock(raw_text: str, source_path: str) -> tuple[str, str, list[PinnedPackageRecord]]:
    """Deterministically parse ``uv.lock`` into INV-01 anchored ``PinnedPackageRecord`` entries."""
    body = normalise(raw_text)
    doc_sha = sha256(body)
    return (
        body,
        doc_sha,
        _parse_toml_lock_packages(body, doc_sha, source_path, ecosystem="pypi", lockfile_kind="uv.lock"),
    )


def _split_pnpm_package_spec(raw_key: str) -> tuple[str, str] | None:
    cleaned = raw_key.strip().strip("'\"")
    if cleaned.startswith("/"):
        cleaned = cleaned[1:]
    # Strip peer dependency qualifiers such as "(react@18.3.1)" or "_react@18.3.1"
    if "(" in cleaned:
        cleaned = cleaned.split("(", 1)[0]
    if "_" in cleaned and "@" in cleaned:
        at_idx = cleaned.rfind("@")
        after_at = cleaned[at_idx + 1 :]
        if "_" in after_at:
            cleaned = cleaned[: at_idx + 1] + after_at.split("_", 1)[0]

    # Formats: "@scope/name@1.2.3", "name@1.2.3", "@scope/name/1.2.3", "name/1.2.3"
    if "@" in cleaned:
        # Handle leading @scope/
        search_from = 1 if cleaned.startswith("@") else 0
        at_pos = cleaned.rfind("@", search_from)
        if at_pos > search_from:
            pkg = cleaned[:at_pos].strip()
            ver = cleaned[at_pos + 1 :].strip()
            if pkg and ver:
                return pkg, ver
    if "/" in cleaned:
        parts = cleaned.rsplit("/", 1)
        if len(parts) == 2 and parts[0] and parts[1] and parts[1][0].isdigit():
            return parts[0], parts[1]
    return None


def parse_pnpm_lock(raw_text: str, source_path: str) -> tuple[str, str, list[PinnedPackageRecord]]:
    """Deterministically parse ``pnpm-lock.yaml`` (v6/v9 ``packages:`` entries) with INV-01 spans."""
    body = normalise(raw_text)
    doc_sha = sha256(body)
    lines = body.splitlines(keepends=True)

    # Locate top-level `packages:` section
    pkg_section_idx: int | None = None
    offsets: list[int] = []
    cursor = 0
    for idx, raw_line in enumerate(lines):
        offsets.append(cursor)
        cursor += len(raw_line)
        if re.match(r"^packages\s*:\s*(?:#.*)?$", raw_line.rstrip("\n")):
            pkg_section_idx = idx

    if pkg_section_idx is None:
        return body, doc_sha, []

    # Collect indented entry spans inside `packages:`
    entries: list[tuple[int, int, str]] = []
    entry_indent: int | None = None
    current_start: int | None = None
    current_key: str | None = None

    for idx in range(pkg_section_idx + 1, len(lines)):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            # Left `packages:` section
            if current_start is not None and current_key is not None:
                entries.append((current_start, offsets[idx], current_key))
            current_start = None
            current_key = None
            break

        if entry_indent is None:
            entry_indent = indent

        if indent == entry_indent and stripped.endswith(":"):
            if current_start is not None and current_key is not None:
                entries.append((current_start, offsets[idx], current_key))
            current_start = offsets[idx]
            current_key = stripped[:-1].strip()
        elif indent == entry_indent and ":" in stripped:
            # Inline map entry like `lodash@4.17.21: {resolution: ...}`
            if current_start is not None and current_key is not None:
                entries.append((current_start, offsets[idx], current_key))
            current_start = offsets[idx]
            key_part = stripped.split(":", 1)[0].strip()
            current_key = key_part

    if current_start is not None and current_key is not None:
        entries.append((current_start, len(body), current_key))

    records: list[PinnedPackageRecord] = []
    seen_keys: set[str] = set()
    for start_off, end_off, raw_key in entries:
        parsed_spec = _split_pnpm_package_spec(raw_key)
        if parsed_spec is None:
            continue
        pkg_name, version = parsed_spec
        s_char, e_char, s_byte, e_byte, quote, quote_sha = _verified_span(body, doc_sha, start_off, end_off)
        integrity_match = re.search(r"integrity\s*:\s*['\"]?([^\s,'\"\}]+)", quote)
        checksum = integrity_match.group(1).strip() if integrity_match else None
        pkey = _package_key("npm", pkg_name, version)
        if pkey in seen_keys:
            continue
        seen_keys.add(pkey)
        records.append(
            PinnedPackageRecord(
                package_key=pkey,
                ecosystem="npm",
                package=pkg_name,
                version=version,
                lockfile_kind="pnpm-lock.yaml",
                source_path=source_path,
                doc_sha256=doc_sha,
                start_char=s_char,
                end_char=e_char,
                start_byte=s_byte,
                end_byte=e_byte,
                quote=quote,
                quote_sha256=quote_sha,
                checksum=checksum,
            )
        )
    return body, doc_sha, records


def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_pom_xml(raw_text: str, source_path: str) -> tuple[str, str, list[PinnedPackageRecord]]:
    """Deterministically parse Maven ``pom.xml`` dependencies with ``${property}`` resolution & INV-01 spans."""
    body = normalise(raw_text)
    doc_sha = sha256(body)

    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        raise NoesisError("invalid_lockfile", f"malformed pom.xml in {source_path}: {exc}") from exc

    properties: dict[str, str] = {}
    for elem in root.iter():
        if _strip_xml_ns(elem.tag) == "properties":
            for child in elem:
                key = _strip_xml_ns(child.tag)
                if child.text is not None:
                    properties[key] = child.text.strip()

    def _resolve_props(val: str) -> str:
        def _sub(match: re.Match[str]) -> str:
            return properties.get(match.group(1).strip(), match.group(0))

        return _XML_PROP_REF_RE.sub(_sub, val).strip()

    records: list[PinnedPackageRecord] = []
    seen_keys: set[str] = set()
    for match in _XML_DEP_BLOCK_RE.finditer(body):
        block_text = match.group(0)
        try:
            dep_elem = ET.fromstring(block_text)
        except ET.ParseError:
            continue
        group_id = ""
        artifact_id = ""
        version = ""
        for child in dep_elem:
            tag = _strip_xml_ns(child.tag)
            text_val = (child.text or "").strip()
            if tag == "groupId":
                group_id = _resolve_props(text_val)
            elif tag == "artifactId":
                artifact_id = _resolve_props(text_val)
            elif tag == "version":
                version = _resolve_props(text_val)
        if not group_id or not artifact_id or not version or "${" in version:
            continue

        pkg_name = f"{group_id}:{artifact_id}"
        s_char, e_char, s_byte, e_byte, quote, quote_sha = _verified_span(body, doc_sha, match.start(), match.end())
        pkey = _package_key("maven", pkg_name, version)
        if pkey in seen_keys:
            continue
        seen_keys.add(pkey)
        records.append(
            PinnedPackageRecord(
                package_key=pkey,
                ecosystem="maven",
                package=pkg_name,
                version=version,
                lockfile_kind="pom.xml",
                source_path=source_path,
                doc_sha256=doc_sha,
                start_char=s_char,
                end_char=e_char,
                start_byte=s_byte,
                end_byte=e_byte,
                quote=quote,
                quote_sha256=quote_sha,
                checksum=None,
            )
        )
    return body, doc_sha, records


def _extract_symbol_name_from_signature(signature: str) -> tuple[str, str]:
    sig = signature.strip()
    kind = "symbol"
    lowered = sig.lower()
    if lowered.startswith(("pub fn ", "pub async fn ", "async fn ", "fn ", "def ", "async def ")):
        kind = "function"
    elif lowered.startswith(("class ", "pub struct ", "struct ")):
        kind = "struct" if "struct " in lowered else "class"
    elif lowered.startswith(("pub trait ", "trait ", "interface ")):
        kind = "trait"
    elif lowered.startswith(("const ", "pub const ")):
        kind = "constant"
    elif re.match(r"^(GET|POST|PUT|PATCH|DELETE)\s+/", sig):
        kind = "endpoint"
        return sig.split()[1], kind

    # Extract identifier before '(' or ':' or '<'
    cleaned = re.sub(
        r"^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?"
        r"(?:fn|def|class|struct|trait|enum|interface|type|const|let|var|function|method|tool)\s+",
        "",
        sig,
    )
    m = re.match(r"([A-Za-z_][A-Za-z0-9_.:/-]*)", cleaned)
    if m:
        return m.group(1).rstrip(":."), kind
    return sig[:80], kind


def _extract_section_docstring(section_text: str, signature_line: str) -> str | None:
    lines: list[str] = []
    in_code = False
    for idx, raw_line in enumerate(section_text.splitlines()):
        stripped = raw_line.strip()
        if idx == 0 and stripped.startswith("#"):
            continue
        if stripped.startswith("```"):
            in_code = not in_code
            continue
        if in_code or not stripped:
            continue
        if _MD_DEPRECATION_RE.match(stripped) or _MD_SIG_LINE_RE.match(stripped):
            continue
        if stripped == signature_line.strip() or stripped == f"`{signature_line.strip()}`":
            continue
        cleaned = stripped.lstrip("-*> ").strip()
        if cleaned:
            lines.append(cleaned)
        if sum(len(x) for x in lines) >= 240:
            break
    if not lines:
        return None
    joined = " ".join(lines)
    return joined[:280]


def parse_markdown_api_doc(
    raw_text: str,
    source_path: str,
    *,
    default_ecosystem: str | None = None,
    default_package: str | None = None,
    default_version: str | None = None,
) -> tuple[str, str, list[PinnedPackageRecord], list[PinnedApiSymbolRecord]]:
    """Deterministically parse Markdown API docs, Aristoteles ADRs, and OpenWiki docs with INV-01 spans."""
    body = normalise(raw_text)
    doc_sha = sha256(body)

    meta: dict[str, str] = {}
    fm = _MD_FRONTMATTER_RE.match(body)
    if fm:
        for line in fm.group(1).splitlines():
            m = _MD_META_LINE_RE.match(line)
            if m:
                meta[m.group(1).lower()] = m.group(2).strip()
    for line in body.splitlines()[:25]:
        m = _MD_META_LINE_RE.match(line)
        if m and m.group(1).lower() not in meta:
            meta[m.group(1).lower()] = m.group(2).strip()

    raw_eco = default_ecosystem or meta.get("ecosystem") or "aristoteles"
    ecosystem = _normalize_ecosystem(raw_eco)
    package = (
        default_package or meta.get("package") or meta.get("adr") or meta.get("doc_id") or Path(source_path).stem
    ).strip()
    version = (default_version or meta.get("version") or "1.0.0").strip()

    # Anchor package record to the document header / frontmatter span
    headings = list(_MD_HEADING_RE.finditer(body))
    if fm:
        pkg_s, pkg_e = fm.start(), fm.end()
    elif headings:
        pkg_s, pkg_e = headings[0].start(), headings[0].end()
    else:
        first_nl = body.find("\n")
        pkg_s, pkg_e = 0, first_nl if first_nl > 0 else len(body)
    s_char, e_char, s_byte, e_byte, quote, quote_sha = _verified_span(body, doc_sha, pkg_s, pkg_e)
    packages = [
        PinnedPackageRecord(
            package_key=_package_key(ecosystem, package, version),
            ecosystem=ecosystem,
            package=package,
            version=version,
            lockfile_kind="markdown_doc",
            source_path=source_path,
            doc_sha256=doc_sha,
            start_char=s_char,
            end_char=e_char,
            start_byte=s_byte,
            end_byte=e_byte,
            quote=quote,
            quote_sha256=quote_sha,
            checksum=None,
        )
    ]

    symbols: list[PinnedApiSymbolRecord] = []
    seen_symbol_ids: set[str] = set()

    for idx, heading in enumerate(headings):
        level = len(heading.group(1))
        title = heading.group(2).strip()
        if level == 1 and idx == 0 and "`" not in title:
            # Top-level document title; skip unless it explicitly contains a backticked signature
            continue

        sec_start = heading.start()
        sec_end = len(body)
        for nxt in headings[idx + 1 :]:
            if len(nxt.group(1)) <= level:
                sec_end = nxt.start()
                break
        section_text = body[sec_start:sec_end]

        # Resolve signature from: explicit `Signature:` line -> fenced code block -> backticked heading -> heading text
        sig_match = _MD_SIG_LINE_RE.search(section_text)
        code_match = _MD_CODE_FENCE_RE.search(section_text)
        tick_match = _MD_SYMBOL_TOKEN_RE.search(title)

        signature = ""
        if sig_match:
            signature = sig_match.group(1).strip()
        elif code_match:
            code_lines = [ln.strip() for ln in code_match.group(1).splitlines() if ln.strip()]
            signature = code_lines[0] if code_lines else ""
        elif tick_match:
            signature = tick_match.group(1).strip()
        elif level >= 2:
            signature = title

        if not signature:
            continue

        symbol_name, sym_kind = _extract_symbol_name_from_signature(
            tick_match.group(1).strip() if tick_match and not sig_match else signature
        )
        if tick_match and "(" not in tick_match.group(1) and " " not in tick_match.group(1).strip():
            symbol_name = tick_match.group(1).strip()

        dep_match = _MD_DEPRECATION_RE.search(section_text)
        deprecation_notice = (dep_match.group(1) or dep_match.group(2)).strip() if dep_match else None
        docstring = _extract_section_docstring(section_text, signature)

        sym_s, sym_e, sym_sb, sym_eb, _, sym_qsha = _verified_span(body, doc_sha, sec_start, sec_end)
        sid = _symbol_id(ecosystem, package, version, symbol_name, sym_s)
        if sid in seen_symbol_ids:
            continue
        seen_symbol_ids.add(sid)
        symbols.append(
            PinnedApiSymbolRecord(
                symbol_id=sid,
                ecosystem=ecosystem,
                package=package,
                version=version,
                symbol=symbol_name,
                symbol_kind=sym_kind,
                signature=signature[:240],
                deprecation_notice=deprecation_notice[:240] if deprecation_notice else None,
                docstring=docstring,
                source_path=source_path,
                doc_sha256=doc_sha,
                start_char=sym_s,
                end_char=sym_e,
                start_byte=sym_sb,
                end_byte=sym_eb,
                quote_sha256=sym_qsha,
            )
        )

    return body, doc_sha, packages, symbols


def parse_json_api_doc(raw_text: str, source_path: str) -> tuple[str, str, list[PinnedApiSymbolRecord]]:
    """Parse a structured JSON API doc and anchor every symbol to an exact INV-01 character/byte span."""
    body = normalise(raw_text)
    doc_sha = sha256(body)
    try:
        parsed = json.loads(body)
    except ValueError as exc:
        raise NoesisError("invalid_api_doc", f"malformed JSON API doc {source_path}: {exc}") from exc
    if not isinstance(parsed, Mapping):
        raise NoesisError("invalid_api_doc", f"JSON API doc {source_path} must be an object")

    ecosystem = _normalize_ecosystem(str(parsed.get("ecosystem", "")))
    package = str(parsed.get("package", "")).strip()
    version = str(parsed.get("version", "")).strip()
    if not package or not version:
        raise NoesisError("invalid_api_doc", f"JSON API doc {source_path} requires ecosystem, package, and version")

    raw_symbols = parsed.get("symbols")
    if not isinstance(raw_symbols, list):
        return body, doc_sha, []

    symbols: list[PinnedApiSymbolRecord] = []
    search_cursor = 0
    for item in raw_symbols:
        if not isinstance(item, Mapping):
            continue
        sym_name = str(item.get("symbol") or "").strip()
        signature = str(item.get("signature") or "").strip()
        if not sym_name or not signature:
            continue
        sym_kind = str(item.get("kind") or "symbol").strip()
        deprecation = str(item["deprecation_notice"]).strip() if item.get("deprecation_notice") else None
        docstring = str(item["docstring"]).strip() if item.get("docstring") else None

        needle = json.dumps(signature, ensure_ascii=False)
        pos = body.find(needle, search_cursor)
        if pos < 0:
            pos = body.find(needle)
        if pos < 0:
            raise NoesisError(
                "BROKEN_PROVENANCE_SPAN",
                f"symbol {sym_name!r} signature cannot be anchored verbatim in {source_path}",
            )
        # Expand to enclosing JSON object `{...}` around the signature
        obj_start = body.rfind("{", 0, pos)
        obj_end = body.find("}", pos + len(needle))
        if obj_start < 0 or obj_end < 0:
            obj_start, obj_end = pos, pos + len(needle) - 1
        s_char, e_char, s_byte, e_byte, _, sym_qsha = _verified_span(body, doc_sha, obj_start, obj_end + 1)
        search_cursor = e_char
        symbols.append(
            PinnedApiSymbolRecord(
                symbol_id=_symbol_id(ecosystem, package, version, sym_name, s_char),
                ecosystem=ecosystem,
                package=package,
                version=version,
                symbol=sym_name,
                symbol_kind=sym_kind,
                signature=signature[:240],
                deprecation_notice=deprecation[:240] if deprecation else None,
                docstring=docstring[:280] if docstring else None,
                source_path=source_path,
                doc_sha256=doc_sha,
                start_char=s_char,
                end_char=e_char,
                start_byte=s_byte,
                end_byte=e_byte,
                quote_sha256=sym_qsha,
            )
        )
    return body, doc_sha, symbols


def _open_d005_conn(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    *,
    read_only: bool,
) -> tuple[duckdb.DuckDBPyConnection, duckdb.DuckDBPyConnection | None]:
    if isinstance(kb_or_conn, KgStore):
        return kb_or_conn._conn, None
    if isinstance(kb_or_conn, duckdb.DuckDBPyConnection):
        return kb_or_conn, None
    if isinstance(kb_or_conn, KbRecord):
        owned = duckdb.connect(str(kb_or_conn.db_path), read_only=read_only)
        return owned, owned
    if isinstance(kb_or_conn, (Path, str)):
        owned = duckdb.connect(str(Path(kb_or_conn)), read_only=read_only)
        return owned, owned
    raise NoesisError(
        "invalid_kb_source",
        f"kb_or_conn must be KgStore, DuckDBPyConnection, KbRecord, or Path (got {type(kb_or_conn).__name__})",
    )


def _detect_lockfile_kind(path: Path) -> str:
    name = path.name.lower()
    if name == "cargo.lock" or name.endswith(".cargo.lock"):
        return "cargo"
    if name == "uv.lock" or name.endswith(".uv.lock"):
        return "uv"
    if name in {"pnpm-lock.yaml", "pnpm-lock.yml"} or name.endswith("pnpm-lock.yaml"):
        return "pnpm"
    if name == "pom.xml" or name.endswith(".pom.xml") or path.suffix.lower() == ".xml":
        return "maven"
    if path.suffix.lower() in {".md", ".markdown"}:
        return "markdown"
    raise NoesisError("unsupported_lockfile", f"unsupported lockfile or doc format: {path.name!r}")


def _upsert_source_doc(
    conn: duckdb.DuckDBPyConnection,
    *,
    doc_id: str,
    source_path: str,
    source_kind: str,
    doc_sha256: str,
    body: str,
    indexed_at: str,
) -> None:
    conn.execute("DELETE FROM pinned_source_docs WHERE doc_id = ?", [doc_id])
    conn.execute(
        """INSERT INTO pinned_source_docs
           (doc_id, source_path, source_kind, doc_sha256, char_count, byte_count, body, indexed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, CAST(? AS TIMESTAMPTZ))""",
        [
            doc_id,
            source_path,
            source_kind,
            doc_sha256,
            len(body),
            len(body.encode("utf-8")),
            body,
            indexed_at,
        ],
    )


def _upsert_package(conn: duckdb.DuckDBPyConnection, rec: PinnedPackageRecord, indexed_at: str) -> None:
    # Prefer lockfile records over markdown fallback if already pinned by a lockfile
    if rec.lockfile_kind == "markdown_doc":
        existing = conn.execute(
            "SELECT lockfile_kind FROM pinned_packages WHERE package_key = ?",
            [rec.package_key],
        ).fetchone()
        if existing is not None and str(existing[0]) != "markdown_doc":
            return
    conn.execute("DELETE FROM pinned_packages WHERE package_key = ?", [rec.package_key])
    conn.execute(
        """INSERT INTO pinned_packages
           (package_key, ecosystem, package, version, lockfile_kind, source_path, doc_sha256,
            start_char, end_char, start_byte, end_byte, quote, quote_sha256, checksum, indexed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CAST(? AS TIMESTAMPTZ))""",
        [
            rec.package_key,
            rec.ecosystem,
            rec.package,
            rec.version,
            rec.lockfile_kind,
            rec.source_path,
            rec.doc_sha256,
            rec.start_char,
            rec.end_char,
            rec.start_byte,
            rec.end_byte,
            rec.quote,
            rec.quote_sha256,
            rec.checksum,
            indexed_at,
        ],
    )


def _upsert_symbol(conn: duckdb.DuckDBPyConnection, rec: PinnedApiSymbolRecord, indexed_at: str) -> None:
    conn.execute("DELETE FROM pinned_api_symbols WHERE symbol_id = ?", [rec.symbol_id])
    conn.execute(
        """INSERT INTO pinned_api_symbols
           (symbol_id, ecosystem, package, version, symbol, symbol_kind, signature,
            deprecation_notice, docstring, source_path, doc_sha256,
            start_char, end_char, start_byte, end_byte, quote_sha256, indexed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CAST(? AS TIMESTAMPTZ))""",
        [
            rec.symbol_id,
            rec.ecosystem,
            rec.package,
            rec.version,
            rec.symbol,
            rec.symbol_kind,
            rec.signature,
            rec.deprecation_notice,
            rec.docstring,
            rec.source_path,
            rec.doc_sha256,
            rec.start_char,
            rec.end_char,
            rec.start_byte,
            rec.end_byte,
            rec.quote_sha256,
            indexed_at,
        ],
    )


def index_lockfile_apis(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    lockfile_paths: Sequence[str | Path] = (),
    *,
    api_docs: Sequence[str | Path | Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Parse lockfiles and API/ADR/OpenWiki docs into ``d005_software_packages`` DuckDB tables."""
    conn, owned = _open_d005_conn(kb_or_conn, read_only=False)
    indexed_at = now()
    docs_indexed = 0
    pkgs_indexed: dict[str, PinnedPackageRecord] = {}
    syms_indexed: dict[str, PinnedApiSymbolRecord] = {}

    try:
        conn.execute(_D005_TABLES_SQL)

        for raw_path in lockfile_paths:
            path = Path(raw_path)
            if not path.is_file():
                raise NoesisError("missing_lockfile", f"lockfile not found: {path}")
            kind = _detect_lockfile_kind(path)
            raw_text = path.read_text(encoding="utf-8")
            src_str = str(path)

            if kind == "cargo":
                body, doc_sha, recs = parse_cargo_lock(raw_text, src_str)
                syms: list[PinnedApiSymbolRecord] = []
                source_kind = "lockfile"
            elif kind == "uv":
                body, doc_sha, recs = parse_uv_lock(raw_text, src_str)
                syms = []
                source_kind = "lockfile"
            elif kind == "pnpm":
                body, doc_sha, recs = parse_pnpm_lock(raw_text, src_str)
                syms = []
                source_kind = "lockfile"
            elif kind == "maven":
                body, doc_sha, recs = parse_pom_xml(raw_text, src_str)
                syms = []
                source_kind = "lockfile"
            else:
                body, doc_sha, recs, syms = parse_markdown_api_doc(raw_text, src_str)
                source_kind = "adr_or_openwiki"

            _upsert_source_doc(
                conn,
                doc_id=f"d005_doc_{doc_sha[:16]}",
                source_path=src_str,
                source_kind=source_kind,
                doc_sha256=doc_sha,
                body=body,
                indexed_at=indexed_at,
            )
            docs_indexed += 1
            for pkg in recs:
                _upsert_package(conn, pkg, indexed_at)
                pkgs_indexed[pkg.package_key] = pkg
            for sym in syms:
                _upsert_symbol(conn, sym, indexed_at)
                syms_indexed[sym.symbol_id] = sym

        for doc_item in api_docs or ():
            if isinstance(doc_item, (str, Path)):
                doc_path = Path(doc_item)
                if not doc_path.is_file():
                    raise NoesisError("missing_api_doc", f"API doc not found: {doc_path}")
                raw_text = doc_path.read_text(encoding="utf-8")
                src_str = str(doc_path)
                if doc_path.suffix.lower() == ".json":
                    body, doc_sha, syms = parse_json_api_doc(raw_text, src_str)
                    recs = []
                    source_kind = "api_doc_json"
                else:
                    body, doc_sha, recs, syms = parse_markdown_api_doc(raw_text, src_str)
                    source_kind = "api_doc_markdown"
            elif isinstance(doc_item, Mapping):
                src_str = str(doc_item.get("source_path") or doc_item.get("path") or "<inline:api_doc.md>")
                default_eco = str(doc_item["ecosystem"]).strip() if doc_item.get("ecosystem") else None
                default_pkg = str(doc_item["package"]).strip() if doc_item.get("package") else None
                default_ver = str(doc_item["version"]).strip() if doc_item.get("version") else None

                if "content" in doc_item and doc_item["content"] is not None:
                    raw_text = str(doc_item["content"])
                elif "path" in doc_item and doc_item["path"]:
                    p = Path(str(doc_item["path"]))
                    if not p.is_file():
                        raise NoesisError("missing_api_doc", f"API doc not found: {p}")
                    raw_text = p.read_text(encoding="utf-8")
                    src_str = str(p)
                else:
                    raise NoesisError("invalid_api_doc", "api_docs mapping requires 'content' or 'path'")

                if src_str.lower().endswith(".json"):
                    body, doc_sha, syms = parse_json_api_doc(raw_text, src_str)
                    recs = []
                    source_kind = "api_doc_json"
                else:
                    body, doc_sha, recs, syms = parse_markdown_api_doc(
                        raw_text,
                        src_str,
                        default_ecosystem=default_eco,
                        default_package=default_pkg,
                        default_version=default_ver,
                    )
                    source_kind = "api_doc_markdown"
            else:
                raise NoesisError("invalid_api_doc", f"unsupported api_docs entry type: {type(doc_item).__name__}")

            _upsert_source_doc(
                conn,
                doc_id=f"d005_doc_{doc_sha[:16]}",
                source_path=src_str,
                source_kind=source_kind,
                doc_sha256=doc_sha,
                body=body,
                indexed_at=indexed_at,
            )
            docs_indexed += 1
            for pkg in recs:
                _upsert_package(conn, pkg, indexed_at)
                pkgs_indexed[pkg.package_key] = pkg
            for sym in syms:
                _upsert_symbol(conn, sym, indexed_at)
                syms_indexed[sym.symbol_id] = sym

        ecosystems = sorted(
            {pkg.ecosystem for pkg in pkgs_indexed.values()} | {s.ecosystem for s in syms_indexed.values()}
        )
        return {
            "schema": PINNED_API_INDEX_SCHEMA,
            "pack_id": D005_PACK_ID,
            "document_count": docs_indexed,
            "package_count": len(pkgs_indexed),
            "symbol_count": len(syms_indexed),
            "ecosystems": ecosystems,
            "packages": sorted(pkgs_indexed.keys()),
            "indexed_at": indexed_at,
        }
    finally:
        if owned is not None:
            owned.close()


def _json_byte_len(obj: Mapping[str, Any]) -> int:
    # Measure with default json.dumps spacing so MCP spill() (2048-byte limit) never spills this response.
    return len(json.dumps(obj, ensure_ascii=False).encode("utf-8"))


def _verify_stored_span(
    docs_by_sha: Mapping[str, str],
    doc_sha256: str,
    start_char: int,
    end_char: int,
    quote_sha256: str,
) -> str:
    body = docs_by_sha.get(doc_sha256)
    if body is None:
        raise NoesisError(
            "BROKEN_PROVENANCE_SPAN",
            f"source document {doc_sha256} missing from pinned_source_docs",
        )
    try:
        return check_span(body, doc_sha256, start_char, end_char, quote_sha256)
    except NoesisError as exc:
        raise NoesisError("BROKEN_PROVENANCE_SPAN", f"stored span failed INV-01 verification: {exc.message}") from exc


def lookup_pinned_api(
    kb_or_conn: KgStore | duckdb.DuckDBPyConnection | KbRecord | Path | str,
    *,
    ecosystem: str,
    package: str,
    version: str,
    symbol: str | None = None,
    max_bytes: int = LOOKUP_MAX_BYTES,
) -> dict[str, Any]:
    """Look up lockfile-pinned package API symbols with exact INV-01 SHA-256 spans in ``<= 2048`` bytes."""
    norm_eco = _normalize_ecosystem(ecosystem)
    norm_pkg = package.strip()
    norm_ver = version.strip()
    if not norm_pkg or not norm_ver:
        raise NoesisError("invalid_query", "ecosystem, package, and version must be non-empty")
    if max_bytes < 512 or max_bytes > LOOKUP_MAX_BYTES:
        raise NoesisError("invalid_query", f"max_bytes must be between 512 and {LOOKUP_MAX_BYTES}")

    conn, owned = _open_d005_conn(kb_or_conn, read_only=True)
    try:
        tables = {
            str(r[0])
            for r in conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
            ).fetchall()
        }
        if "pinned_packages" not in tables or "pinned_source_docs" not in tables:
            return {
                "schema": PINNED_API_LOOKUP_SCHEMA,
                "pack_id": D005_PACK_ID,
                "ecosystem": norm_eco,
                "package": norm_pkg,
                "version": norm_ver,
                "pinned": False,
                "found": False,
                "package_anchor": None,
                "symbol_count": 0,
                "truncated": False,
                "symbols": [],
            }

        pkg_row = conn.execute(
            """SELECT lockfile_kind, source_path, doc_sha256, start_char, end_char,
                      start_byte, end_byte, quote_sha256, checksum
               FROM pinned_packages
               WHERE ecosystem = ? AND package = ? AND version = ?
               LIMIT 1""",
            [norm_eco, norm_pkg, norm_ver],
        ).fetchone()

        sym_rows: list[tuple[Any, ...]] = []
        if "pinned_api_symbols" in tables:
            if symbol is not None and symbol.strip():
                sym_query = symbol.strip()
                sym_rows = conn.execute(
                    """SELECT symbol, symbol_kind, signature, deprecation_notice, docstring,
                              source_path, doc_sha256, start_char, end_char, start_byte, end_byte, quote_sha256
                       FROM pinned_api_symbols
                       WHERE ecosystem = ? AND package = ? AND version = ?
                         AND (lower(symbol) = lower(?) OR lower(symbol) LIKE lower(?))
                       ORDER BY (CASE WHEN lower(symbol) = lower(?) THEN 0 ELSE 1 END), symbol, start_char""",
                    [norm_eco, norm_pkg, norm_ver, sym_query, f"%{sym_query}%", sym_query],
                ).fetchall()
            else:
                sym_rows = conn.execute(
                    """SELECT symbol, symbol_kind, signature, deprecation_notice, docstring,
                              source_path, doc_sha256, start_char, end_char, start_byte, end_byte, quote_sha256
                       FROM pinned_api_symbols
                       WHERE ecosystem = ? AND package = ? AND version = ?
                       ORDER BY symbol, start_char""",
                    [norm_eco, norm_pkg, norm_ver],
                ).fetchall()

        needed_shas: set[str] = set()
        if pkg_row is not None:
            needed_shas.add(str(pkg_row[2]))
        for srow in sym_rows:
            needed_shas.add(str(srow[6]))

        docs_by_sha: dict[str, str] = {}
        if needed_shas:
            placeholders = ", ".join("?" for _ in needed_shas)
            doc_rows = conn.execute(
                f"SELECT doc_sha256, body FROM pinned_source_docs WHERE doc_sha256 IN ({placeholders})",
                sorted(needed_shas),
            ).fetchall()
            for drow in doc_rows:
                docs_by_sha[str(drow[0])] = str(drow[1])

        package_anchor: dict[str, Any] | None = None
        if pkg_row is not None:
            _verify_stored_span(docs_by_sha, str(pkg_row[2]), int(pkg_row[3]), int(pkg_row[4]), str(pkg_row[7]))
            package_anchor = {
                "lockfile": str(pkg_row[0]),
                "doc_sha256": str(pkg_row[2]),
                "span": [int(pkg_row[3]), int(pkg_row[4])],
                "bytes": [int(pkg_row[5]), int(pkg_row[6])],
                "quote_sha256": str(pkg_row[7]),
            }
            if pkg_row[8]:
                package_anchor["checksum"] = str(pkg_row[8])[:80]

        verified_symbols: list[dict[str, Any]] = []
        for srow in sym_rows:
            _verify_stored_span(docs_by_sha, str(srow[6]), int(srow[7]), int(srow[8]), str(srow[11]))
            entry: dict[str, Any] = {
                "symbol": str(srow[0]),
                "kind": str(srow[1]),
                "signature": str(srow[2]),
                "span": {
                    "doc_sha256": str(srow[6]),
                    "start_char": int(srow[7]),
                    "end_char": int(srow[8]),
                    "start_byte": int(srow[9]),
                    "end_byte": int(srow[10]),
                    "quote_sha256": str(srow[11]),
                },
            }
            if srow[3]:
                entry["deprecation_notice"] = str(srow[3])
            if srow[4]:
                entry["docstring"] = str(srow[4])
            verified_symbols.append(entry)

        pinned = pkg_row is not None
        found = pinned or bool(verified_symbols)
        result: dict[str, Any] = {
            "schema": PINNED_API_LOOKUP_SCHEMA,
            "pack_id": D005_PACK_ID,
            "ecosystem": norm_eco,
            "package": norm_pkg,
            "version": norm_ver,
            "pinned": pinned,
            "found": found,
            "package_anchor": package_anchor,
            "symbol_count": len(verified_symbols),
            "truncated": False,
            "symbols": [],
        }

        # Enforce strict <= max_bytes (2048 bytes) budget while keeping every returned symbol 100% span-anchored.
        kept: list[dict[str, Any]] = []
        for sym_entry in verified_symbols:
            candidate = dict(sym_entry)
            test_payload = result | {"symbols": [*kept, candidate]}
            if _json_byte_len(test_payload) <= max_bytes:
                kept.append(candidate)
                continue

            # Try trimming docstring while keeping exact signature, deprecation_notice, and full INV-01 span
            if "docstring" in candidate:
                trimmed = dict(candidate)
                doc_text = str(trimmed["docstring"])
                for cut in (120, 64, 0):
                    if cut == 0:
                        trimmed.pop("docstring", None)
                    else:
                        trimmed["docstring"] = doc_text[:cut]
                    if _json_byte_len(result | {"symbols": [*kept, trimmed], "truncated": True}) <= max_bytes:
                        kept.append(trimmed)
                        break
                else:
                    result["truncated"] = True
                    break
            else:
                result["truncated"] = True
                break

        if len(kept) < len(verified_symbols):
            result["truncated"] = True
        result["symbols"] = kept

        # Final defensive budget clamp in case package_anchor checksum + metadata alone were tight
        while _json_byte_len(result) > max_bytes and kept:
            kept.pop()
            result["symbols"] = kept
            result["truncated"] = True
        if _json_byte_len(result) > max_bytes and isinstance(result.get("package_anchor"), dict):
            result["package_anchor"].pop("checksum", None)

        return result
    finally:
        if owned is not None:
            owned.close()


__all__ = [
    "D005_PACK_ID",
    "LOOKUP_MAX_BYTES",
    "PINNED_API_INDEX_SCHEMA",
    "PINNED_API_LOOKUP_SCHEMA",
    "SUPPORTED_ECOSYSTEMS",
    "PinnedApiSymbolRecord",
    "PinnedPackageRecord",
    "index_lockfile_apis",
    "lookup_pinned_api",
    "parse_cargo_lock",
    "parse_json_api_doc",
    "parse_markdown_api_doc",
    "parse_pnpm_lock",
    "parse_pom_xml",
    "parse_uv_lock",
]

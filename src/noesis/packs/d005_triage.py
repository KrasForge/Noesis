"""d005_software_security Call-Reachable CVE Triage (ADR-0015 / BASANOS-229).

Joins lockfile/SBOM ``dependencies`` (e.g. ``Cargo.lock``, ``uv.lock``, ``package-lock.json``,
``dependencies.parquet``) + ``d005_software_security`` advisories (OSV, NVD, CISA KEV) +
``basanos.facts-v1`` ``call_edges`` to distinguish call-reachable vulnerable functions
(promoted to ``p4_briefing_lead`` with the concrete shortest call chain) from dead or
unreached transitive dependencies (downgraded to ``unreachable_dep``).
"""

from __future__ import annotations

import re
import tomllib
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb

from ..errors import NoesisError

CVE_TRIAGE_SCHEMA = "noesis.cve-reachability-triage-v1"
D005_PACK_ID = "d005_software_security"

_ECOSYSTEM_ALIASES: Mapping[str, str] = {
    "crates.io": "cargo",
    "cargo": "cargo",
    "rust": "cargo",
    "pypi": "pypi",
    "python": "pypi",
    "pip": "pypi",
    "npm": "npm",
    "node": "npm",
    "javascript": "npm",
    "typescript": "npm",
    "maven": "maven",
    "java": "maven",
    "go": "golang",
    "golang": "golang",
    "rubygems": "gem",
    "gem": "gem",
    "nuget": "nuget",
    "packagist": "composer",
}

_SEVERITY_RANK: Mapping[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "MODERATE": 2,
    "LOW": 1,
    "INFO": 0,
    "UNKNOWN": 0,
}

_VERSION_TOKEN_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")
_CONSTRAINT_RE = re.compile(r"^\s*(<=|>=|!=|==|=|<|>)?\s*([^\s,]+)\s*$")
_PURL_RE = re.compile(r"^pkg:([^/]+)/(?:([^/@]+)/)?([^@?#]+)(?:@([^?#]+))?")
_SYMBOL_SPLIT_RE = re.compile(r"::|/|\.")


@dataclass(frozen=True)
class DependencyRecord:
    package: str
    version: str
    ecosystem: str = ""
    purl: str | None = None
    direct: bool | None = None
    lockfile: str | None = None

    @property
    def norm_ecosystem(self) -> str:
        return normalize_ecosystem(self.ecosystem)

    @property
    def norm_package(self) -> str:
        return normalize_package_name(self.package, self.norm_ecosystem)


@dataclass(frozen=True)
class CallEdgeRecord:
    caller: str
    callee: str
    caller_is_entrypoint: bool = False
    file: str | None = None
    line: int | None = None


@dataclass(frozen=True)
class AdvisoryRecord:
    advisory_id: str
    package: str
    ecosystem: str = ""
    aliases: tuple[str, ...] = ()
    sources: tuple[str, ...] = ("OSV",)
    affected_versions: tuple[str, ...] = ()
    exact_versions: tuple[str, ...] = ()
    osv_ranges: tuple[tuple[str | None, str | None, str | None], ...] = ()
    vulnerable_functions: tuple[str, ...] = ()
    severity: str = "UNKNOWN"
    cvss_score: float | None = None
    in_kev: bool = False
    kev_due_date: str | None = None
    summary: str = ""

    @property
    def norm_ecosystem(self) -> str:
        return normalize_ecosystem(self.ecosystem)

    @property
    def norm_package(self) -> str:
        return normalize_package_name(self.package, self.norm_ecosystem)


def normalize_ecosystem(ecosystem: str | None) -> str:
    if not ecosystem:
        return ""
    cleaned = ecosystem.strip().lower()
    return _ECOSYSTEM_ALIASES.get(cleaned, cleaned)


def normalize_package_name(package: str, ecosystem: str = "") -> str:
    cleaned = package.strip().lower()
    if ecosystem in ("cargo", "pypi", ""):
        return cleaned.replace("-", "_")
    return cleaned


def parse_purl(purl: str) -> tuple[str, str, str | None]:
    match = _PURL_RE.match(purl.strip())
    if not match:
        return "", "", None
    eco, namespace, name, version = match.groups()
    pkg = f"{namespace}/{name}" if namespace and normalize_ecosystem(eco) in ("npm", "maven", "golang") else name
    return normalize_ecosystem(eco), pkg, version


def parse_cargo_lock(content: str, *, lockfile: str = "Cargo.lock") -> list[dict[str, Any]]:
    """Parse a Rust ``Cargo.lock`` document into normalized dependency records."""
    try:
        parsed = tomllib.loads(content)
    except tomllib.TOMLDecodeError as error:
        raise NoesisError("invalid_lockfile", f"cannot parse {lockfile}: {error}") from error
    packages = parsed.get("package", ())
    if not isinstance(packages, list):
        raise NoesisError("invalid_lockfile", f"{lockfile} [[package]] section must be a list")
    deps: list[dict[str, Any]] = []
    for entry in packages:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name", "")).strip()
        version = str(entry.get("version", "")).strip()
        if not name or not version:
            continue
        deps.append(
            {
                "package": name,
                "version": version,
                "ecosystem": "crates.io",
                "purl": f"pkg:cargo/{name}@{version}",
                "lockfile": lockfile,
                "source": str(entry.get("source", "")) or None,
            }
        )
    return deps


def _version_key(raw: str) -> tuple[tuple[int, int, int, int], int, tuple[tuple[int, int | str], ...]]:
    """Build a deterministic SemVer-aware sort key (prerelease sorts before final release)."""
    text = raw.strip()
    match = _VERSION_TOKEN_RE.match(text)
    if match:
        major = int(match.group(1))
        minor = int(match.group(2) or 0)
        patch = int(match.group(3) or 0)
        extra = int(match.group(4) or 0)
        pre = match.group(5)
        if pre is None:
            return (major, minor, patch, extra), 1, ()
        pre_parts: list[tuple[int, int | str]] = []
        for token in pre.split("."):
            if token.isdigit():
                pre_parts.append((0, int(token)))
            else:
                pre_parts.append((1, token.lower()))
        return (major, minor, patch, extra), 0, tuple(pre_parts)
    # Fallback for non-standard numeric versions
    nums = [int(x) for x in re.findall(r"\d+", text)[:4]]
    while len(nums) < 4:
        nums.append(0)
    return (nums[0], nums[1], nums[2], nums[3]), 1, ((1, text.lower()),)


def compare_versions(left: str, right: str) -> int:
    a, b = _version_key(left), _version_key(right)
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def _satisfies_constraint(version: str, constraint: str) -> bool:
    expr = constraint.strip()
    if not expr or expr in ("*", "any", "all"):
        return True
    if "," in expr:
        return all(_satisfies_constraint(version, part) for part in expr.split(",") if part.strip())
    match = _CONSTRAINT_RE.match(expr)
    if not match:
        return version.strip() == expr
    op = match.group(1) or "=="
    target = match.group(2)
    cmp = compare_versions(version, target)
    if op in ("==", "="):
        return cmp == 0
    if op == "!=":
        return cmp != 0
    if op == "<":
        return cmp < 0
    if op == "<=":
        return cmp <= 0
    if op == ">":
        return cmp > 0
    if op == ">=":
        return cmp >= 0
    return False


def _version_matches_advisory(version: str, advisory: AdvisoryRecord) -> bool:
    if advisory.exact_versions and version in advisory.exact_versions:
        return True
    if advisory.osv_ranges:
        for introduced, fixed, last_affected in advisory.osv_ranges:
            intro_ok = (
                True if (introduced is None or introduced in ("0", "*")) else compare_versions(version, introduced) >= 0
            )
            fixed_ok = True if fixed is None else compare_versions(version, fixed) < 0
            last_ok = True if last_affected is None else compare_versions(version, last_affected) <= 0
            if intro_ok and fixed_ok and last_ok:
                return True
        if not advisory.affected_versions:
            return False
    if advisory.affected_versions:
        return all(_satisfies_constraint(version, c) for c in advisory.affected_versions)
    # If exact_versions was specified and didn't match, not affected; if zero version filters given, assume affected.
    return not advisory.exact_versions


def _load_rows(items: Sequence[Any] | Path) -> list[Any]:
    if isinstance(items, Path):
        if not items.is_file():
            raise NoesisError("missing_parquet", f"Parquet file not found: {items}")
        conn = duckdb.connect(":memory:")
        try:
            rel = conn.execute("SELECT * FROM read_parquet(?)", [str(items)])
            cols = [desc[0] for desc in (rel.description or ())]
            return [dict(zip(cols, row, strict=True)) for row in rel.fetchall()]
        finally:
            conn.close()
    return list(items)


def _coerce_dependency(raw: DependencyRecord | Mapping[str, Any]) -> DependencyRecord:
    if isinstance(raw, DependencyRecord):
        return raw
    purl = str(raw["purl"]).strip() if raw.get("purl") else None
    purl_eco, purl_pkg, purl_ver = parse_purl(purl) if purl else ("", "", None)
    pkg = str(raw.get("package") or raw.get("name") or raw.get("crate") or raw.get("pkg") or purl_pkg or "").strip()
    ver = str(raw.get("version") or purl_ver or "").strip()
    eco = str(raw.get("ecosystem") or purl_eco or "").strip()
    if not pkg:
        raise NoesisError("invalid_dependency", "dependency entry requires a package/name/crate or purl")
    direct_raw = raw.get("direct")
    direct = bool(direct_raw) if isinstance(direct_raw, bool) else None
    lockfile = str(raw["lockfile"]).strip() if raw.get("lockfile") else None
    return DependencyRecord(
        package=pkg,
        version=ver,
        ecosystem=eco,
        purl=purl,
        direct=direct,
        lockfile=lockfile,
    )


def _coerce_edge(raw: CallEdgeRecord | Mapping[str, Any] | Sequence[str]) -> CallEdgeRecord:
    if isinstance(raw, CallEdgeRecord):
        return raw
    if isinstance(raw, Mapping):
        caller = str(
            raw.get("caller") or raw.get("src") or raw.get("from_symbol") or raw.get("caller_symbol") or ""
        ).strip()
        callee = str(
            raw.get("callee") or raw.get("dst") or raw.get("to_symbol") or raw.get("callee_symbol") or ""
        ).strip()
        if not caller or not callee:
            raise NoesisError("invalid_call_edge", "call edge requires caller and callee symbols")
        line_val = raw.get("line")
        line = int(line_val) if isinstance(line_val, int) and not isinstance(line_val, bool) else None
        return CallEdgeRecord(
            caller=caller,
            callee=callee,
            caller_is_entrypoint=bool(raw.get("caller_is_entrypoint", False)),
            file=str(raw["file"]).strip() if raw.get("file") else None,
            line=line,
        )
    if len(raw) >= 2:
        caller, callee = str(raw[0]).strip(), str(raw[1]).strip()
        if not caller or not callee:
            raise NoesisError("invalid_call_edge", "call edge tuple requires non-empty (caller, callee)")
        return CallEdgeRecord(caller=caller, callee=callee)
    raise NoesisError("invalid_call_edge", f"unsupported call_edge format: {raw!r}")


def _extract_osv_ranges(raw: Mapping[str, Any]) -> tuple[tuple[str | None, str | None, str | None], ...]:
    ranges: list[tuple[str | None, str | None, str | None]] = []
    for rng in raw.get("ranges", ()):
        if not isinstance(rng, Mapping):
            continue
        events = rng.get("events", ())
        if not isinstance(events, Sequence):
            continue
        cur_intro: str | None = None
        for ev in events:
            if not isinstance(ev, Mapping):
                continue
            if "introduced" in ev:
                cur_intro = str(ev["introduced"])
            if "fixed" in ev:
                ranges.append((cur_intro, str(ev["fixed"]), None))
                cur_intro = None
            elif "last_affected" in ev:
                ranges.append((cur_intro, None, str(ev["last_affected"])))
                cur_intro = None
        if cur_intro is not None:
            ranges.append((cur_intro, None, None))
    intro = raw.get("introduced_version")
    fixed = raw.get("fixed_version")
    last_aff = raw.get("last_affected_version")
    if intro is not None or fixed is not None or last_aff is not None:
        ranges.append(
            (
                str(intro) if intro is not None else None,
                str(fixed) if fixed is not None else None,
                str(last_aff) if last_aff is not None else None,
            )
        )
    return tuple(ranges)


def _coerce_advisory(raw: AdvisoryRecord | Mapping[str, Any]) -> AdvisoryRecord:
    if isinstance(raw, AdvisoryRecord):
        return raw
    adv_id = str(raw.get("advisory_id") or raw.get("cve_id") or raw.get("osv_id") or raw.get("id") or "").strip()
    if not adv_id:
        raise NoesisError("invalid_advisory", "advisory entry requires advisory_id, cve_id, osv_id, or id")
    purl = str(raw["purl"]).strip() if raw.get("purl") else None
    purl_eco, purl_pkg, _ = parse_purl(purl) if purl else ("", "", None)
    pkg = str(raw.get("package") or raw.get("crate") or raw.get("affected_package") or purl_pkg or "").strip()
    eco = str(raw.get("ecosystem") or purl_eco or "").strip()
    aliases = tuple(sorted({str(a).strip() for a in raw.get("aliases", ()) if str(a).strip()}))

    sources_raw = raw.get("sources")
    if isinstance(sources_raw, Sequence) and not isinstance(sources_raw, (str, bytes)):
        sources = tuple(sorted({str(s).strip().upper() for s in sources_raw if str(s).strip()}))
    elif raw.get("source"):
        sources = (str(raw["source"]).strip().upper(),)
    elif raw.get("in_kev"):
        sources = ("CISA_KEV",)
    else:
        sources = ("OSV",)

    aff_raw = raw.get("affected_versions") or raw.get("affected_range") or raw.get("version_range") or ()
    affected_versions: tuple[str, ...]
    if isinstance(aff_raw, str):
        affected_versions = (aff_raw.strip(),) if aff_raw.strip() else ()
    else:
        affected_versions = tuple(str(x).strip() for x in aff_raw if str(x).strip())

    exact_raw = raw.get("versions") or ()
    exact_versions = tuple(str(x).strip() for x in exact_raw if str(x).strip())

    fn_raw = (
        raw.get("vulnerable_functions")
        or raw.get("vulnerable_symbols")
        or raw.get("affected_functions")
        or raw.get("symbols")
        or ()
    )
    vuln_fns: tuple[str, ...]
    if isinstance(fn_raw, str):
        vuln_fns = (fn_raw.strip(),) if fn_raw.strip() else ()
    else:
        vuln_fns = tuple(sorted({str(f).strip() for f in fn_raw if str(f).strip()}))

    sev = str(raw.get("severity") or "UNKNOWN").strip().upper()
    cvss_raw = raw.get("cvss_score")
    cvss = float(cvss_raw) if isinstance(cvss_raw, (int, float)) and not isinstance(cvss_raw, bool) else None
    in_kev = bool(raw.get("in_kev", False)) or ("CISA_KEV" in sources) or ("KEV" in sources)
    kev_due = str(raw["kev_due_date"]).strip() if raw.get("kev_due_date") else None
    summary = str(raw.get("summary") or "").strip()

    return AdvisoryRecord(
        advisory_id=adv_id,
        package=pkg,
        ecosystem=eco,
        aliases=aliases,
        sources=sources,
        affected_versions=affected_versions,
        exact_versions=exact_versions,
        osv_ranges=_extract_osv_ranges(raw),
        vulnerable_functions=vuln_fns,
        severity=sev,
        cvss_score=cvss,
        in_kev=in_kev,
        kev_due_date=kev_due,
        summary=summary,
    )


def _merge_advisories(records: Sequence[AdvisoryRecord]) -> list[AdvisoryRecord]:
    """Merge multi-source records (OSV + NVD + CISA KEV) that refer to the same CVE/advisory alias cluster."""
    if not records:
        return []
    # Map any identifier (advisory_id or alias) to group index
    parent = list(range(len(records)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    id_owner: dict[str, int] = {}
    for idx, rec in enumerate(records):
        all_ids = [rec.advisory_id, *rec.aliases]
        for ident in all_ids:
            key = ident.upper()
            if key in id_owner:
                union(idx, id_owner[key])
            else:
                id_owner[key] = idx

    groups: dict[int, list[AdvisoryRecord]] = defaultdict(list)
    for idx, rec in enumerate(records):
        groups[find(idx)].append(rec)

    merged: list[AdvisoryRecord] = []
    for root in sorted(groups.keys()):
        bucket = groups[root]
        if len(bucket) == 1:
            merged.append(bucket[0])
            continue
        all_ids = sorted({ident for r in bucket for ident in (r.advisory_id, *r.aliases)})
        cve_ids = [ident for ident in all_ids if ident.upper().startswith("CVE-")]
        primary_id = cve_ids[0] if cve_ids else bucket[0].advisory_id
        aliases = tuple(ident for ident in all_ids if ident != primary_id)
        pkg = next((r.package for r in bucket if r.package), "")
        eco = next((r.ecosystem for r in bucket if r.ecosystem), "")
        sources = tuple(sorted({s for r in bucket for s in r.sources}))
        affected = tuple(dict.fromkeys(v for r in bucket for v in r.affected_versions))
        exact = tuple(dict.fromkeys(v for r in bucket for v in r.exact_versions))
        osv_ranges = tuple(dict.fromkeys(rng for r in bucket for rng in r.osv_ranges))
        vuln_fns = tuple(sorted({fn for r in bucket for fn in r.vulnerable_functions}))
        sev = max((r.severity for r in bucket), key=lambda s: _SEVERITY_RANK.get(s, 0))
        cvss_vals = [r.cvss_score for r in bucket if r.cvss_score is not None]
        cvss = max(cvss_vals) if cvss_vals else None
        in_kev = any(r.in_kev for r in bucket)
        kev_due = next((r.kev_due_date for r in bucket if r.kev_due_date), None)
        summary = next((r.summary for r in bucket if r.summary), "")
        merged.append(
            AdvisoryRecord(
                advisory_id=primary_id,
                package=pkg,
                ecosystem=eco,
                aliases=aliases,
                sources=sources,
                affected_versions=affected,
                exact_versions=exact,
                osv_ranges=osv_ranges,
                vulnerable_functions=vuln_fns,
                severity=sev,
                cvss_score=cvss,
                in_kev=in_kev,
                kev_due_date=kev_due,
                summary=summary,
            )
        )
    return merged


def _normalize_symbol(symbol: str) -> str:
    """Normalize package separators and hyphens for cross-language crate/module matching."""
    parts = [p.strip() for p in _SYMBOL_SPLIT_RE.split(symbol.strip()) if p.strip()]
    if not parts:
        return symbol.strip().lower()
    parts[0] = parts[0].lower().replace("-", "_")
    return "::".join(parts)


def _symbol_belongs_to_package(symbol: str, norm_package: str) -> bool:
    if not norm_package:
        return False
    parts = [p.strip() for p in _SYMBOL_SPLIT_RE.split(symbol.strip()) if p.strip()]
    if not parts:
        return False
    head = parts[0].lower().replace("-", "_")
    return head == norm_package


def _symbol_matches_target(callee: str, target_fn: str, norm_package: str) -> bool:
    if callee == target_fn:
        return True
    norm_callee = _normalize_symbol(callee)
    norm_target = _normalize_symbol(target_fn)
    if norm_callee == norm_target:
        return True
    # Match bare function name if target is unqualified and callee belongs to the affected package
    if "::" not in norm_target and _symbol_belongs_to_package(callee, norm_package):
        callee_leaf = norm_callee.rsplit("::", 1)[-1]
        if callee_leaf == norm_target:
            return True
    # Match module-qualified suffix when callee includes crate prefix and target omits sub-module or vice versa
    return bool(_symbol_belongs_to_package(callee, norm_package) and norm_callee.endswith(f"::{norm_target}"))


def _select_entrypoints(
    edges: Sequence[CallEdgeRecord],
    dep_packages: set[str],
    explicit_entrypoints: Sequence[str] | None,
) -> list[str]:
    if explicit_entrypoints is not None:
        return sorted({str(ep).strip() for ep in explicit_entrypoints if str(ep).strip()})

    marked = sorted({e.caller for e in edges if e.caller_is_entrypoint})
    if marked:
        return marked

    callers = {e.caller for e in edges}
    callees = {e.callee for e in edges}

    # Prefer first-party callers (not belonging to third-party dependency packages) with in-degree 0
    first_party_callers = {c for c in callers if not any(_symbol_belongs_to_package(c, pkg) for pkg in dep_packages)}
    first_party_roots = sorted(first_party_callers - callees)
    if first_party_roots:
        return first_party_roots
    if first_party_callers:
        return sorted(first_party_callers)

    # Fallback when all symbols live in a single namespace: in-degree 0 callers
    roots = sorted(callers - callees)
    return roots if roots else sorted(callers)


def _shortest_path(
    adjacency: Mapping[str, list[str]],
    entrypoints: Sequence[str],
    matcher: Any,
) -> list[str] | None:
    """Deterministic BFS returning the shortest call chain from any entrypoint to a matching symbol."""
    queue: deque[list[str]] = deque()
    visited: set[str] = set()
    for ep in sorted(entrypoints):
        if ep in visited:
            continue
        visited.add(ep)
        if matcher(ep):
            return [ep]
        queue.append([ep])

    while queue:
        path = queue.popleft()
        node = path[-1]
        for nxt in adjacency.get(node, ()):
            if matcher(nxt):
                return [*path, nxt]
            if nxt not in visited:
                visited.add(nxt)
                queue.append([*path, nxt])
    return None


def triage_reachable_cves(
    dependencies: Sequence[DependencyRecord | Mapping[str, Any]] | Path,
    advisories: Sequence[AdvisoryRecord | Mapping[str, Any]] | Path,
    call_edges: Sequence[CallEdgeRecord | Mapping[str, Any] | Sequence[str]] | Path,
    *,
    entrypoints: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Join ``dependencies`` + ``d005_software_security`` advisories + ``call_edges`` for call-reachable CVE triage.

    - Vulnerable dependency whose vulnerable function is unreachable from entrypoints -> ``unreachable_dep``.
    - Vulnerable dependency with a concrete call path to a vulnerable function -> ``p4_briefing_lead`` with ``call_chain``.
    """
    deps = [_coerce_dependency(item) for item in _load_rows(dependencies)]
    raw_advisories = [_coerce_advisory(item) for item in _load_rows(advisories)]
    merged_advisories = _merge_advisories(raw_advisories)
    edges = [_coerce_edge(item) for item in _load_rows(call_edges)]

    adjacency_sets: dict[str, set[str]] = defaultdict(set)
    edge_meta: dict[tuple[str, str], CallEdgeRecord] = {}
    for edge in edges:
        adjacency_sets[edge.caller].add(edge.callee)
        edge_meta.setdefault((edge.caller, edge.callee), edge)
    adjacency = {caller: sorted(callees) for caller, callees in adjacency_sets.items()}

    dep_packages = {d.norm_package for d in deps if d.norm_package}
    roots = _select_entrypoints(edges, dep_packages, entrypoints)

    findings: list[dict[str, Any]] = []
    not_affected_count = 0

    for dep in deps:
        for adv in merged_advisories:
            if not adv.norm_package:
                continue
            if dep.norm_package != adv.norm_package:
                continue
            if dep.norm_ecosystem and adv.norm_ecosystem and dep.norm_ecosystem != adv.norm_ecosystem:
                continue
            if dep.version and not _version_matches_advisory(dep.version, adv):
                not_affected_count += 1
                continue

            call_chain: list[str] | None = None
            reachability_mode = "function_level"
            if adv.vulnerable_functions:
                targets = adv.vulnerable_functions
                call_chain = _shortest_path(
                    adjacency,
                    roots,
                    lambda sym, t=targets, p=dep.norm_package: any(_symbol_matches_target(sym, fn, p) for fn in t),
                )
            else:
                reachability_mode = "package_level"
                call_chain = _shortest_path(
                    adjacency,
                    roots,
                    lambda sym, p=dep.norm_package: _symbol_belongs_to_package(sym, p),
                )

            reachable = call_chain is not None
            disposition = "p4_briefing_lead" if reachable else "unreachable_dep"
            chain_edges: list[dict[str, Any]] = []
            if call_chain and len(call_chain) >= 2:
                for src, dst in zip(call_chain[:-1], call_chain[1:], strict=True):
                    meta = edge_meta.get((src, dst))
                    entry: dict[str, Any] = {"caller": src, "callee": dst}
                    if meta and meta.file:
                        entry["file"] = meta.file
                    if meta and meta.line is not None:
                        entry["line"] = meta.line
                    chain_edges.append(entry)

            if reachable and call_chain is not None:
                priority = (
                    "critical"
                    if adv.in_kev
                    or adv.severity == "CRITICAL"
                    or (adv.cvss_score is not None and adv.cvss_score >= 9.0)
                    else "high"
                    if adv.severity == "HIGH" or (adv.cvss_score is not None and adv.cvss_score >= 7.0)
                    else "medium"
                )
                reason = (
                    f"reachable call path ({len(call_chain) - 1} hops) from {call_chain[0]!r} "
                    f"to vulnerable symbol {call_chain[-1]!r}"
                )
            else:
                priority = "downgraded"
                target_desc = ", ".join(adv.vulnerable_functions) if adv.vulnerable_functions else dep.package
                reason = (
                    f"vulnerable symbol(s) [{target_desc}] in {dep.package}@{dep.version} "
                    f"are unreachable from entrypoints ({len(roots)} entrypoints checked)"
                )

            findings.append(
                {
                    "advisory_id": adv.advisory_id,
                    "aliases": list(adv.aliases),
                    "sources": list(adv.sources),
                    "in_kev": adv.in_kev,
                    "kev_due_date": adv.kev_due_date,
                    "severity": adv.severity,
                    "cvss_score": adv.cvss_score,
                    "summary": adv.summary,
                    "package": dep.package,
                    "version": dep.version,
                    "ecosystem": dep.ecosystem or adv.ecosystem,
                    "purl": dep.purl,
                    "lockfile": dep.lockfile,
                    "vulnerable_functions": list(adv.vulnerable_functions),
                    "reachability_mode": reachability_mode,
                    "disposition": disposition,
                    "priority": priority,
                    "reachable": reachable,
                    "entrypoint": call_chain[0] if call_chain else None,
                    "reached_symbol": call_chain[-1] if call_chain else None,
                    "call_chain": call_chain or [],
                    "call_chain_edges": chain_edges,
                    "hops": (len(call_chain) - 1) if call_chain else None,
                    "reason": reason,
                }
            )

    findings.sort(
        key=lambda item: (
            0 if item["disposition"] == "p4_briefing_lead" else 1,
            0 if item["in_kev"] else 1,
            -_SEVERITY_RANK.get(str(item["severity"]), 0),
            -(float(item["cvss_score"]) if item["cvss_score"] is not None else -1.0),
            str(item["package"]),
            str(item["advisory_id"]),
        )
    )

    leads = [item for item in findings if item["disposition"] == "p4_briefing_lead"]
    unreachable = [item for item in findings if item["disposition"] == "unreachable_dep"]

    return {
        "schema": CVE_TRIAGE_SCHEMA,
        "pack": D005_PACK_ID,
        "dependency_count": len(deps),
        "advisory_count": len(merged_advisories),
        "matched_advisory_count": len(findings),
        "not_affected_count": not_affected_count,
        "entrypoint_count": len(roots),
        "entrypoints": roots,
        "reachable_count": len(leads),
        "unreachable_count": len(unreachable),
        "p4_briefing_leads": leads,
        "unreachable_deps": unreachable,
        "findings": findings,
    }

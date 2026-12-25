"""ADR-008 decimal schedule loading, selector parsing, and fail-closed validation.

Supports legacy area ids alongside decimal class/division prefixes and numeric ranges:
    d33*                    division prefix (330..339)
    d005*                   section prefix (005)
    d00*                    division prefix (000..009)
    d500..599               numeric range (inclusive)
    d330                    exact 3-digit division/section
    d330_economics_markets  exact decimal_id
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

_PREFIX_RE = re.compile(r"^d([0-9]{1,3})\*$")
_RANGE_RE = re.compile(r"^d([0-9]{3})\.\.d?([0-9]{3})$")
_EXACT_CODE_RE = re.compile(r"^d([0-9]{3})$")
_EXACT_ID_RE = re.compile(r"^(d[0-9]{3}_[a-z][a-z0-9_]*)$")
_DECIMAL_CANDIDATE_RE = re.compile(r"^d(?:[0-9]|$|\*)")

REPO_ROOT = Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class DecimalMeta:
    """Decimal classification facets attached to a pack or subject area."""

    decimal_class: str | None = None
    decimal_division: str | None = None
    decimal_sections: tuple[str, ...] = ()
    decimal_id: str | None = None

    def codes(self) -> frozenset[str]:
        """Three-digit decimal codes this pack belongs to (division, sections, id prefix, or fallback class)."""
        found: set[str] = set()
        if self.decimal_division:
            found.add(self.decimal_division)
        found.update(self.decimal_sections)
        if (
            self.decimal_id
            and len(self.decimal_id) >= 4
            and self.decimal_id[0] == "d"
            and self.decimal_id[1:4].isdigit()
        ):
            found.add(self.decimal_id[1:4])
        if not found and self.decimal_class:
            found.add(self.decimal_class)
        return frozenset(found)


@dataclass(frozen=True)
class DecimalSelector:
    """A parsed, syntactically valid ADR-008 decimal selector."""

    raw: str
    kind: str  # "prefix" | "range" | "exact_code" | "exact_id"
    prefix: str | None = None
    start: int | None = None
    end: int | None = None
    exact: str | None = None

    def matches_code(self, code: str) -> bool:
        if len(code) != 3 or not code.isdigit():
            return False
        if self.kind == "prefix":
            assert self.prefix is not None
            return code.startswith(self.prefix)
        if self.kind == "range":
            assert self.start is not None and self.end is not None
            return self.start <= int(code) <= self.end
        if self.kind == "exact_code":
            return code == self.exact
        return False

    def matches_decimal_id(self, decimal_id: str) -> bool:
        if self.kind == "exact_id":
            return decimal_id == self.exact
        if len(decimal_id) >= 4 and decimal_id[0] == "d" and decimal_id[1:4].isdigit():
            return self.matches_code(decimal_id[1:4])
        return False

    def matches_meta(self, meta: DecimalMeta) -> bool:
        if self.kind == "exact_id":
            return meta.decimal_id == self.exact
        if meta.decimal_id and self.matches_decimal_id(meta.decimal_id):
            return True
        return any(self.matches_code(code) for code in meta.codes())


def is_decimal_selector_token(token: str) -> bool:
    """Return True if ``token`` looks like a decimal selector or glob/range expression."""
    if "*" in token or ".." in token:
        return True
    return bool(_DECIMAL_CANDIDATE_RE.match(token))


def parse_decimal_selector(token: str) -> DecimalSelector:
    """Parse one decimal selector token or raise ``ValueError`` if syntactically invalid."""
    raw = token.strip()
    if match := _PREFIX_RE.fullmatch(raw):
        return DecimalSelector(raw=raw, kind="prefix", prefix=match.group(1))
    if match := _RANGE_RE.fullmatch(raw):
        start, end = int(match.group(1)), int(match.group(2))
        if start > end:
            raise ValueError(f"invalid decimal range {raw!r}: start {start:03d} exceeds end {end:03d}")
        return DecimalSelector(raw=raw, kind="range", start=start, end=end)
    if match := _EXACT_CODE_RE.fullmatch(raw):
        return DecimalSelector(raw=raw, kind="exact_code", exact=match.group(1))
    if match := _EXACT_ID_RE.fullmatch(raw):
        return DecimalSelector(raw=raw, kind="exact_id", exact=match.group(1))
    raise ValueError(
        f"invalid decimal selector {raw!r}; expected d<1-3 digits>*, d<NNN>..<NNN>, d<NNN>, or d<NNN>_<slug>"
    )


def parse_area_selection(
    areas: str, *, normalize_hyphens: bool = False
) -> tuple[bool, set[str], tuple[DecimalSelector, ...]]:
    """Split ``NOESIS_AREAS`` into ``(everything, legacy_names, decimal_selectors)``.

    Raises ``ValueError`` on syntactically invalid decimal selectors.
    """
    stripped = areas.strip()
    if stripped == "all":
        return True, set(), ()
    if not stripped or stripped == "none":
        return False, set(), ()

    legacy: set[str] = set()
    selectors: list[DecimalSelector] = []
    for part in stripped.removeprefix("+").split(","):
        token = part.strip().removeprefix("+").strip()
        if not token or token in {"all", "none"}:
            continue
        if is_decimal_selector_token(token):
            selectors.append(parse_decimal_selector(token))
        else:
            legacy.add(token.replace("-", "_") if normalize_hyphens else token)
    return False, legacy, tuple(selectors)


@lru_cache(maxsize=8)
def _read_json(path: Path) -> Mapping[str, Any] | None:
    if not path.is_file():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, Mapping) else None
    except (OSError, json.JSONDecodeError):
        return None


def known_schedule_catalog(roots: Iterable[Path] = ()) -> tuple[frozenset[str], frozenset[str]]:
    """Return ``(known_codes, known_decimal_ids)`` from ``packs/decimal_schedule.json`` and ``packs/taxonomy.json``."""
    codes: set[str] = set()
    decimal_ids: set[str] = set()
    search_roots = [*roots, REPO_ROOT]
    seen: set[Path] = set()
    for base in search_roots:
        resolved = base.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        schedule = _read_json(resolved / "packs/decimal_schedule.json")
        if schedule and isinstance(schedule.get("divisions"), Mapping):
            codes.update(str(code) for code in schedule["divisions"])
        taxonomy = _read_json(resolved / "packs/taxonomy.json")
        if taxonomy and isinstance(taxonomy.get("divisions"), Mapping):
            for div_code, entry in taxonomy["divisions"].items():
                codes.add(str(div_code))
                if not isinstance(entry, Mapping):
                    continue
                if isinstance(entry.get("decimal_id"), str):
                    decimal_ids.add(entry["decimal_id"])
                for pack in entry.get("packs", ()):
                    if isinstance(pack, Mapping):
                        if isinstance(pack.get("decimal_id"), str):
                            decimal_ids.add(pack["decimal_id"])
                        for sec in pack.get("decimal_sections", ()):
                            codes.add(str(sec))
    return frozenset(codes), frozenset(decimal_ids)


def validate_selectors(
    selectors: Iterable[DecimalSelector],
    *,
    known_codes: Iterable[str],
    known_decimal_ids: Iterable[str],
    pack_metas: Iterable[DecimalMeta] = (),
) -> None:
    """Fail closed if any decimal selector matches zero known divisions or packs."""
    all_codes = set(known_codes)
    all_ids = set(known_decimal_ids)
    metas = tuple(pack_metas)
    for meta in metas:
        all_codes.update(meta.codes())
        if meta.decimal_id:
            all_ids.add(meta.decimal_id)

    for selector in selectors:
        if selector.kind == "exact_id":
            matched = selector.exact in all_ids or any(selector.matches_meta(meta) for meta in metas)
        else:
            matched = any(selector.matches_code(code) for code in all_codes) or any(
                selector.matches_decimal_id(did) for did in all_ids
            )
        if not matched:
            raise ValueError(f"decimal selector {selector.raw!r} matches no known division or pack")

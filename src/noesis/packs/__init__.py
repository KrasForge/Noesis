"""The packs below ``/srv/packs`` (NOESIS-203).

    areas/<area>/pack.toml    active, tier A or B: tables that Metron publishes; next to Metron's sources.toml
    cold/<area>/pack.toml     frozen, tier C1: Parquet files that never change

    pack-lock.toml            optional, made by ``noesis lock-packs``: the digest of each pack

An area is *available* until ``NOESIS_AREAS`` switches it on: ``all``, ``none`` or ids with commas, as in ``src/areas.py``.
Nothing of an area that is off is served or watched, and nothing of it is lost.

With a lock file, a pack is served only if it is the version that was locked. A pack that is wrong is *quarantined*: it is listed with the reason, and nothing of it is served. The others go on
(NOESIS-INV-06). Files are read again when they change, so a repaired pack comes back without a restart.
"""

from __future__ import annotations

import hashlib
import json
import threading
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from ..errors import NoesisError
from ..schemas import problems
from .d005_triage import (
    CVE_TRIAGE_SCHEMA as CVE_TRIAGE_SCHEMA,
)
from .d005_triage import (
    D005_PACK_ID as D005_PACK_ID,
)
from .d005_triage import (
    AdvisoryRecord as AdvisoryRecord,
)
from .d005_triage import (
    CallEdgeRecord as CallEdgeRecord,
)
from .d005_triage import (
    DependencyRecord as DependencyRecord,
)
from .d005_triage import (
    parse_cargo_lock as parse_cargo_lock,
)
from .d005_triage import (
    triage_reachable_cves as triage_reachable_cves,
)
from .decimal import (
    DecimalMeta,
    known_schedule_catalog,
    parse_area_selection,
    validate_selectors,
)

MAX_BYTES = 256 * 1024
LOCK = "pack-lock.toml"
FILES = ("pack.toml", "match.toml", "monitors.toml")
PLACES = {"areas": "active", "cold": "frozen"}


@dataclass(frozen=True)
class Dataset:
    id: str
    title: str
    key: tuple[str, ...]
    asset: str
    file: str
    valid_column: str | None = None
    recorded_column: str | None = None
    statistics: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class Provider:
    id: str
    publisher: str
    origin_org: str
    license: str
    evidence_doc: str | None = None
    live_verified: bool | None = None


@dataclass(frozen=True)
class Pack:
    area: str
    status: str  # active, frozen, available (switched off) or quarantined
    title: str = ""
    tier: str | None = None
    min_origins: int | None = None
    datasets: Mapping[str, Dataset] = field(default_factory=dict)
    matchers: Mapping[str, str] = field(default_factory=dict)  # id -> the asset it matches
    monitors: tuple[Mapping[str, Any], ...] = ()
    python: str | None = None
    problem: str | None = None
    decimal_class: str | None = None
    decimal_division: str | None = None
    decimal_sections: tuple[str, ...] = ()
    decimal_id: str | None = None
    gate: str | None = None
    record_shapes: tuple[str, ...] = ()
    jurisdictions: tuple[str, ...] = ()
    crosswalks: Mapping[str, Any] = field(default_factory=dict)
    providers: tuple[Provider, ...] = ()
    pack_api: str = "v1"

    @property
    def decimal_meta(self) -> DecimalMeta:
        return DecimalMeta(
            decimal_class=self.decimal_class,
            decimal_division=self.decimal_division,
            decimal_sections=self.decimal_sections,
            decimal_id=self.decimal_id,
        )

    def as_dict(self) -> dict[str, Any]:
        found: dict[str, Any] = {
            "area": self.area,
            "status": self.status,
            "tier": self.tier,
            "title": self.title,
            "datasets": len(self.datasets),
        }
        if self.decimal_id:
            found["decimal_id"] = self.decimal_id
        if self.decimal_class:
            found["decimal_class"] = self.decimal_class
        if self.decimal_division:
            found["decimal_division"] = self.decimal_division
        if self.python:
            found["served_by"] = "python"
        if self.problem:
            found["problem"] = self.problem
        return found

    def dataset(self, name: str) -> Dataset:
        if name not in self.datasets:
            known = ", ".join(self.datasets) or "none"
            raise NoesisError("unknown_dataset", f"{self.area} has no dataset {name!r}; it has: {known}")
        return self.datasets[name]


def _toml(path: Path, root: Path) -> dict[str, Any]:
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"{path.name} is a link out of the packs directory")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{path.name} is larger than {MAX_BYTES // 1024} KiB")
    return tomllib.loads(data.decode("utf-8"))


def read(directory: Path, root: Path) -> Pack:
    """Raises ``ValueError`` or ``OSError`` with what is wrong."""
    raw, place = _toml(directory / "pack.toml", root), PLACES[directory.parent.name]
    schema_name = "noesis.pack-v2" if raw.get("pack_api") == "v2" else "noesis.pack-v1"
    if wrong := problems(schema_name, raw):
        raise ValueError(f"pack.toml: {'; '.join(wrong[:5])}")
    if raw["area"] != directory.name:
        raise ValueError(f"pack.toml: the area is called {raw['area']}, its directory {directory.name}")
    if raw["status"] != place:
        raise ValueError(f"pack.toml: a pack in {directory.parent.name}/ is {place}, not {raw['status']}")
    decimal_class = raw.get("decimal_class")
    decimal_division = raw.get("decimal_division")
    if decimal_class and decimal_division and decimal_division[0] != decimal_class[0]:
        raise ValueError(
            f"pack.toml: decimal_division {decimal_division!r} does not belong to decimal_class {decimal_class!r}"
        )
    datasets: dict[str, Dataset] = {}
    for one in raw.get("datasets", []):
        if one["id"] in datasets:
            raise ValueError(f"pack.toml: the dataset {one['id']} is there twice")
        if (other := "file" if place == "active" else "asset") in one:
            raise ValueError(f"pack.toml: {one['id']}: a pack that is {place} has no {other}")
        datasets[one["id"]] = Dataset(
            **{"asset": one["id"], "file": f"{one['id']}.parquet", **one, "key": tuple(one["key"])}
        )
    if place == "active" and not datasets and "python" not in raw:
        raise ValueError("pack.toml: the pack has neither datasets nor [python]")
    providers: list[Provider] = []
    seen_providers: set[str] = set()
    for one in raw.get("providers", []):
        if one["id"] in seen_providers:
            raise ValueError(f"pack.toml: the provider {one['id']} is there twice")
        seen_providers.add(one["id"])
        providers.append(
            Provider(
                id=one["id"],
                publisher=one["publisher"],
                origin_org=one["origin_org"],
                license=one["license"],
                evidence_doc=one.get("evidence_doc"),
                live_verified=one.get("live_verified"),
            )
        )
    matchers: dict[str, str] = {}
    monitors: tuple[Mapping[str, Any], ...] = ()
    if place == "active":
        try:  # both files belong to Metron, which checks them completely
            if (directory / "match.toml").is_file():
                matchers = {str(m["id"]): str(m["asset"]) for m in _toml(directory / "match.toml", root)["matchers"]}
            if (directory / "monitors.toml").is_file():
                monitors = tuple(
                    dict(m, asset=str(m["asset"])) for m in _toml(directory / "monitors.toml", root)["monitors"]
                )
        except (KeyError, TypeError) as error:
            raise ValueError(f"match.toml or monitors.toml: {error!r} is missing or no table") from error
    if matchers and raw["tier"] != "B":
        raise ValueError("match.toml: only a pack of tier B is matched")
    return Pack(
        raw["area"],
        place,
        raw["title"],
        raw["tier"],
        raw.get("min_independent_origins"),
        datasets,
        matchers,
        monitors,
        raw.get("python", {}).get("id"),
        decimal_class=decimal_class,
        decimal_division=decimal_division,
        decimal_sections=tuple(raw.get("decimal_sections", ())),
        decimal_id=raw.get("decimal_id"),
        gate=raw.get("gate"),
        record_shapes=tuple(raw.get("record_shapes", ())),
        jurisdictions=tuple(raw.get("jurisdictions", ())),
        crosswalks=dict(raw.get("crosswalks", {})),
        providers=tuple(providers),
        pack_api=str(raw["pack_api"]),
    )


def digest(directory: Path) -> str:
    """Of all files of a pack, with their names. Metron reads the SQL and connectors, so they count too."""
    files = sorted(path for path in directory.rglob("*") if path.is_file() and "__pycache__" not in path.parts)
    found = [[str(path.relative_to(directory)), hashlib.sha256(path.read_bytes()).hexdigest()] for path in files]
    return hashlib.sha256(json.dumps(found).encode()).hexdigest()


def lock(root: Path) -> str:
    """The text of a lock file for the packs as they are."""
    lines = ["# Made by `noesis lock-packs`. A pack that is not this version is quarantined.", 'pack_api = "v1"']
    for area, pack in sorted(Packs(root, "all", locked=False).all().items()):
        if pack.status == "quarantined":
            raise NoesisError("quarantined_area", f"{area}: {pack.problem}")
        place = next(name for name, status in PLACES.items() if status == pack.status)
        lines += ["", f"[packs.{area}]", f'status = "{pack.status}"', f'sha256 = "{digest(root / place / area)}"']
    return "\n".join(lines) + "\n"


class Packs:
    def __init__(self, root: Path, areas: str = "", *, locked: bool = True) -> None:
        self.root = root
        try:
            self._everything, self.wanted, self._selectors = parse_area_selection(areas, normalize_hyphens=True)
        except ValueError as error:
            raise NoesisError("invalid_areas", f"NOESIS_AREAS: {error}") from error
        self._locked = locked
        self._lock = threading.Lock()
        self._seen: object = None
        self._packs: dict[str, Pack] = {}
        if self._selectors:
            self._validate_selectors()

    def _validate_selectors(self) -> None:
        known_codes, known_ids = known_schedule_catalog((self.root,))
        metas: list[DecimalMeta] = []
        for directory in self._directories():
            try:
                raw = _toml(directory / "pack.toml", self.root)
            except (OSError, ValueError, RecursionError):
                continue
            metas.append(
                DecimalMeta(
                    decimal_class=raw.get("decimal_class") if isinstance(raw.get("decimal_class"), str) else None,
                    decimal_division=(
                        raw.get("decimal_division") if isinstance(raw.get("decimal_division"), str) else None
                    ),
                    decimal_sections=tuple(str(sec) for sec in raw.get("decimal_sections", ()) if isinstance(sec, str)),
                    decimal_id=raw.get("decimal_id") if isinstance(raw.get("decimal_id"), str) else None,
                )
            )
        try:
            validate_selectors(self._selectors, known_codes=known_codes, known_decimal_ids=known_ids, pack_metas=metas)
        except ValueError as error:
            raise NoesisError("invalid_areas", f"NOESIS_AREAS: {error}") from error

    def _directories(self) -> list[Path]:
        return [
            path
            for place in PLACES
            for path in sorted((self.root / place).glob("*"))
            if path.is_dir() and not path.name.startswith((".", "_"))
        ]

    def all(self) -> dict[str, Pack]:
        with self._lock:
            seen = []
            files = [directory / name for directory in self._directories() for name in FILES]
            for path in (self.root / LOCK, *files):
                try:
                    state = path.stat()
                    seen.append((str(path), state.st_mtime_ns, state.st_size, state.st_ino))
                except OSError:
                    seen.append((str(path), 0, 0, 0))
            if seen != self._seen:
                self._packs, self._seen = self._scan(), seen
            return self._packs

    def _lock_file(self) -> dict[str, str] | None:
        """{area: digest}; empty, so that nothing is served, if the file is broken."""
        path = self.root / LOCK
        if not self._locked or not path.is_file():
            return None
        try:
            return {str(area): str(one["sha256"]) for area, one in _toml(path, self.root)["packs"].items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return {}

    def _scan(self) -> dict[str, Pack]:
        found: dict[str, Pack] = {}
        locked = self._lock_file()
        for directory in self._directories():
            area = directory.name
            try:
                if area in found:
                    raise ValueError(f"the area {area} is both in areas/ and in cold/")
                pack = read(directory, self.root)
                if locked is not None and locked.get(area) != digest(directory):
                    raise ValueError(f"this is not the version in {LOCK}; if it is meant, run `noesis lock-packs`")
                on = (
                    self._everything
                    or area in self.wanted
                    or any(selector.matches_meta(pack.decimal_meta) for selector in self._selectors)
                )
                found[area] = pack if on else replace(pack, status="available")
            except (OSError, ValueError, RecursionError) as error:  # TOML and UTF-8 errors are ValueErrors
                text = "there is no pack.toml" if isinstance(error, FileNotFoundError) else str(error)
                found[area] = Pack(area, "quarantined", problem=text.replace(str(self.root), "packs")[:500])
        return found

    def get(self, area: str) -> Pack:
        """A pack that can be used."""
        pack = self.all().get(area)
        if pack is None:
            raise NoesisError("unknown_area", f"there is no area {area!r}; list_areas has all of them")
        if pack.status == "available":
            raise NoesisError("area_off", f"{area} is switched off; name it in NOESIS_AREAS and restart")
        if pack.status == "quarantined":
            raise NoesisError("quarantined_area", f"{area} is set aside: {pack.problem}")
        return pack

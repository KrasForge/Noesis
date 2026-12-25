"""The subject areas of this installation: which exist, which are switched on, and where their code is.

An area is a subject the core knows nothing about (lobbying, labour statistics, weather). Its code keeps the
core's layout (``src/kb``, ``src/ingestion``, ``src/domains``, ``tools/knowledge_engine_mcp``) and is named by one
entry of an area list:

* ``config/areas.json`` lists the areas in this repository; they are on unless ``NOESIS_AREAS`` says otherwise;
* ``areas.json`` in the directory ``NOESIS_PACKS_DIR`` names lists the areas of a packs checkout
  (``noesis-packs``); they are *available* and off until ``NOESIS_AREAS`` names them.

``NOESIS_AREAS`` is ``all``, ``none`` or a comma-separated list of area ids; a list that starts with ``+`` adds to
the areas that are on anyway (``+elections,lobbying``). An area that is off contributes no
tool and stores no record; its modules can still be imported, because some areas read each other.
"""

from __future__ import annotations

import importlib
import json
import os
import sys
import tomllib
from collections.abc import Callable, Iterable, MutableSequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

try:
    from noesis.packs.decimal import (
        DecimalMeta,
        known_schedule_catalog,
        parse_area_selection,
        validate_selectors,
    )
except ImportError:
    from src.noesis.packs.decimal import (
        DecimalMeta,
        known_schedule_catalog,
        parse_area_selection,
        validate_selectors,
    )

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = "noesis-areas-v1"


class AreaError(RuntimeError):
    """The area list or the selection is wrong, or an area that is off was asked to do something."""


class AreaMissing(ModuleNotFoundError):
    """Code of a subject area was needed, and the area is not installed here."""


class _Missing:
    """The last import finder: it names the remedy when a module of an area is not there."""

    PACKAGES = ("src.kb.", "src.ingestion.", "src.domains.political.", "src.domains.economic.", "src.domains.market",
                "tools.knowledge_engine_mcp.", "tools.market_mcp")

    @classmethod
    def find_spec(cls, name: str, path: Any = None, target: Any = None) -> None:
        if name.startswith(cls.PACKAGES):
            # Without name=, so that "from src.kb import x" raises this too and not "cannot import name".
            raise AreaMissing(
                f"{name} is not installed; subject areas are in noesis-packs: set NOESIS_PACKS_DIR to a checkout"
            )


if not any(getattr(finder, "__name__", "") == "_Missing" for finder in sys.meta_path):
    sys.meta_path.append(_Missing)


@dataclass(frozen=True)
class Area:
    id: str
    title: str
    tools: str | None = None  # the module of its MCP tools
    tool_names: str | None = None  # the constants in that module: every tool, and those that write
    writes: str | None = None
    projectors: dict[str, str] = field(default_factory=dict)  # record schema -> "module:Class"
    server: dict[str, str] | None = None  # an MCP server of its own: its name and the path of its file
    external: bool = False
    decimal_class: str | None = None
    decimal_division: str | None = None
    decimal_sections: tuple[str, ...] = ()
    decimal_id: str | None = None

    def module(self) -> Any:
        return importlib.import_module(self.tools) if self.tools else None


def packs_dir() -> Path | None:
    value = os.environ.get("NOESIS_PACKS_DIR", "").strip()
    return Path(value).expanduser().resolve() if value else None


def _use_packs() -> None:
    """``tools`` is a namespace package: the checkout's part of it is found through the import path."""
    root = packs_dir()
    if root is not None and str(root) not in sys.path:
        sys.path.append(str(root))


_use_packs()


def extend(package: str, path: MutableSequence[str]) -> None:
    """Let ``package`` also hold the modules a packs checkout has for it (called in the package's __init__)."""
    root = packs_dir()
    if root is not None:
        extra = str(root.joinpath(*package.split(".")))
        if os.path.isdir(extra) and extra not in path:
            path.append(extra)


def _read(path: Path, *, external: bool) -> list[Area]:
    if not path.is_file():
        if external:
            raise AreaError(f"NOESIS_PACKS_DIR holds no area list: {path}")
        return []
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("contract") != CONTRACT:
        raise AreaError(f"{path} is not a {CONTRACT} area list")
    return [Area(**item, external=external) for item in payload["areas"]]


@lru_cache(maxsize=8)
def _known(packs: Path | None) -> dict[str, Area]:
    found: dict[str, Area] = {}
    listed = _read(ROOT / "config/areas.json", external=False)
    if packs is not None:
        listed += _read(packs / "areas.json", external=True)
    for area in listed:
        if area.id in found:
            raise AreaError(f"area {area.id!r} is listed twice")
        found[area.id] = area
    return found


def available() -> dict[str, Area]:
    """Every area this installation has, on or off."""
    return _known(packs_dir())


def _decimal_index(known: dict[str, Area]) -> dict[str, DecimalMeta]:
    """Map known area ids to their ADR-008 decimal metadata from Area entries, pack.toml, and taxonomy.json."""
    index: dict[str, DecimalMeta] = {}
    for key, area in known.items():
        if area.decimal_class or area.decimal_division or area.decimal_sections or area.decimal_id:
            index[key] = DecimalMeta(
                decimal_class=area.decimal_class,
                decimal_division=area.decimal_division,
                decimal_sections=tuple(area.decimal_sections),
                decimal_id=area.decimal_id,
            )

    alias_to_key: dict[str, str] = {}
    for key in known:
        alias_to_key[key] = key
        alias_to_key[key.replace("-", "_")] = key
        alias_to_key[key.replace("_", "-")] = key

    roots = [ROOT]
    if (extra := packs_dir()) is not None and extra != ROOT:
        roots.append(extra)

    for base in roots:
        for place in ("areas", "cold"):
            folder = base / place
            if not folder.is_dir():
                continue
            for pack_toml in sorted(folder.glob("*/pack.toml")):
                try:
                    raw = tomllib.loads(pack_toml.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                candidates = [pack_toml.parent.name]
                if isinstance(raw.get("area"), str):
                    candidates.append(raw["area"])
                if isinstance(raw.get("python"), dict) and isinstance(raw["python"].get("id"), str):
                    candidates.append(raw["python"]["id"])
                target = next((alias_to_key[c] for c in candidates if c in alias_to_key), None)
                if target is None or target in index:
                    continue
                meta = DecimalMeta(
                    decimal_class=raw.get("decimal_class") if isinstance(raw.get("decimal_class"), str) else None,
                    decimal_division=(
                        raw.get("decimal_division") if isinstance(raw.get("decimal_division"), str) else None
                    ),
                    decimal_sections=tuple(
                        str(sec) for sec in raw.get("decimal_sections", ()) if isinstance(sec, str)
                    ),
                    decimal_id=raw.get("decimal_id") if isinstance(raw.get("decimal_id"), str) else None,
                )
                if meta.codes() or meta.decimal_id:
                    index[target] = meta

        taxonomy_path = base / "packs/taxonomy.json"
        if taxonomy_path.is_file():
            try:
                taxonomy = json.loads(taxonomy_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                taxonomy = None
            if isinstance(taxonomy, dict) and isinstance(taxonomy.get("divisions"), dict):
                for div_code, entry in taxonomy["divisions"].items():
                    if not isinstance(entry, dict):
                        continue
                    for pack in entry.get("packs", ()):
                        if not isinstance(pack, dict):
                            continue
                        area_name = pack.get("area")
                        if not isinstance(area_name, str):
                            continue
                        target = alias_to_key.get(area_name) or alias_to_key.get(area_name.replace("_", "-"))
                        if target is None or target in index:
                            continue
                        index[target] = DecimalMeta(
                            decimal_class=str(entry.get("main_class") or f"{str(div_code)[0]}00"),
                            decimal_division=str(div_code),
                            decimal_sections=tuple(str(sec) for sec in pack.get("decimal_sections", ())),
                            decimal_id=pack.get("decimal_id") if isinstance(pack.get("decimal_id"), str) else None,
                        )
    return index


def enabled() -> dict[str, Area]:
    """The areas that are switched on."""
    known, wanted = available(), os.environ.get("NOESIS_AREAS", "").strip()
    if not wanted:
        return {key: area for key, area in known.items() if not area.external}
    if wanted == "all":
        return dict(known)
    if wanted == "none":
        return {}
    try:
        everything, legacy, selectors = parse_area_selection(wanted, normalize_hyphens=False)
    except ValueError as error:
        raise AreaError(f"NOESIS_AREAS: {error}") from error
    if everything:
        return dict(known)

    selected: set[str] = set(legacy)
    if wanted.startswith("+"):
        selected.update(key for key, area in known.items() if not area.external)

    unknown = sorted(legacy - set(known))
    if unknown:
        raise AreaError("NOESIS_AREAS names unknown areas: " + ", ".join(unknown))

    if selectors:
        roots = [ROOT]
        if (extra := packs_dir()) is not None and extra != ROOT:
            roots.append(extra)
        known_codes, known_ids = known_schedule_catalog(roots)
        decimal_index = _decimal_index(known)
        try:
            validate_selectors(
                selectors,
                known_codes=known_codes,
                known_decimal_ids=known_ids,
                pack_metas=decimal_index.values(),
            )
        except ValueError as error:
            raise AreaError(f"NOESIS_AREAS: {error}") from error
        for key, meta in decimal_index.items():
            if any(selector.matches_meta(meta) for selector in selectors):
                selected.add(key)

    return {name: known[name] for name in known if name in selected}


def register_tools(mcp: Any, safe: Callable[..., Any], context: Callable[[], Any]) -> None:
    for area in enabled().values():
        module = area.module()
        if module is not None:
            module.register(mcp, safe, context)


def _owner(tool: str) -> tuple[Area, Any] | None:
    for area in enabled().values():
        if area.tools and area.tool_names:
            module = area.module()
            if tool in getattr(module, area.tool_names):
                return area, module
    return None


def writes(tool: str) -> bool:
    found = _owner(tool)
    return bool(found and found[0].writes and tool in getattr(found[1], found[0].writes))


def required_scopes(tool: str, mutability: str) -> list[str] | None:
    """The scopes of an area's tool, or None for a tool of the core."""
    found = _owner(tool)
    return None if found is None else found[1].required_scopes(tool, mutability)


def projectors() -> dict[str, Callable[[Any], Any]]:
    """Record schema -> the factory of the store that keeps such records, for the areas that are on."""
    return {
        schema: _factory(target)
        for area in enabled().values()
        for schema, target in area.projectors.items()
    }


def _factory(target: str) -> Callable[[Any], Any]:
    module, name = target.split(":")
    return lambda conn: getattr(importlib.import_module(module), name)(conn)


def servers() -> dict[str, dict[str, Any]]:
    """The MCP servers of the areas that are on and come from a packs checkout, as ``.mcp.json`` entries."""
    root = packs_dir()
    chosen = {key: os.environ[key] for key in ("NOESIS_PACKS_DIR", "NOESIS_AREAS") if os.environ.get(key)}
    return {
        area.server["name"]: {
            "type": "stdio",
            "command": "python3",
            "args": [str(root / area.server["path"])],
            "env": {"PYTHONPATH": str(ROOT), **chosen},
        }
        for area in enabled().values()
        if area.external and area.server
    }


def disabled_owner(schema: str) -> str | None:
    """The area that would keep records of ``schema`` but is off."""
    on = enabled()
    return next(
        (key for key, area in available().items() if key not in on and schema in area.projectors),
        None,
    )


def optional(module: str) -> Any | None:
    """A module of an area, or None when the area is not installed."""
    try:
        return importlib.import_module(module)
    except AreaMissing:
        return None


def has(area: str) -> bool:
    """Whether ``area`` is switched on. Core code that can also read an area's records asks this first."""
    return area in enabled()


def listing() -> list[dict[str, Any]]:
    on = enabled()
    return [
        {"id": area.id, "title": area.title, "state": "on" if area.id in on else "available"}
        for area in sorted(available().values(), key=lambda item: item.id)
    ]


def main(arguments: Iterable[str] | None = None) -> int:
    for item in listing():
        print(f"{item['state']:10} {item['id']:26} {item['title']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""NOESIS-201A: what each subject area consists of, counted from the code and from a live database.

    python scripts/area_inventory.py --packs ../noesis-packs --live live.json --output docs/architecture/area-inventory-v2.1

A module belongs to an area if only the tools and stores of that area lead to it by imports. What several areas use is
"shared". ``--live`` is ``{"tables": 171, "nonempty": {"main.documents": 406, ...}}``, rows by table, read-only.
Tier B: the area has tools that match records and have them reviewed. The rest is A. No area is frozen (C1) or deleted (C2):
plan v2.2 keeps all of them, and only their owner retires one, by name.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TABLE = re.compile(r"CREATE TABLE(?: IF NOT EXISTS)?\s+([a-z][a-z0-9_]+)")
MATCH = re.compile(r"(propose|review|match)_.*(match|identity|identities|link|candidate|crosswalk)")


def imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {one.name for one in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            found |= {node.module, *(f"{node.module}.{one.name}" for one in node.names)}
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r"(src|tools)(\.\w+)+(:\w+)?", node.value):
            found.add(node.value.partition(":")[0])
    return found


def modules(root: Path) -> dict[str, Path]:
    return {".".join(path.relative_to(root).with_suffix("").parts).removesuffix(".__init__"): path
            for top in ("src", "tools") for path in (root / top).rglob("*.py")}


def inventory(packs: Path, live: dict) -> dict:
    os.environ.update(NOESIS_PACKS_DIR=str(packs), NOESIS_AREAS="all")
    sys.path.insert(0, str(ROOT))
    from src import areas

    own = {False: modules(ROOT), True: modules(packs)}
    edges = {name: imports(path) for name, path in own[True].items()}
    reach: dict[str, set[str]] = {}
    for area in areas.available().values():
        if not area.external:
            continue
        start = {area.tools, *(target.partition(":")[0] for target in area.projectors.values())} - {None}
        if area.server:
            start.add(area.server["path"].removesuffix(".py").replace("/", "."))
        seen: set[str] = set()
        while start:
            name = start.pop()
            if name in own[True] and name not in seen:
                seen.add(name)
                start |= edges[name]
        reach[area.id] = seen
    users: dict[str, set[str]] = {}
    for area, names in reach.items():
        for name in names:
            users.setdefault(name, set()).add(area)
    lines = {name: len(path.read_text(encoding="utf-8").splitlines()) for name, path in own[True].items()}
    rows_by_table = {name.partition(".")[2]: rows for name, rows in live["nonempty"].items()}
    found = []
    for area in areas.available().values():
        module = area.module()
        tools = set(getattr(module, area.tool_names)) if module and area.tool_names else set()
        mine = {name for name, who in users.items() if who == {area.id}}
        if not area.external:  # part of the core: only the module of its tools can be told apart
            mine = {area.tools}
            text = own[False][area.tools].read_text(encoding="utf-8")
            size, tables = len(text.splitlines()), set()
        else:
            size = sum(lines[name] for name in mine)
            tables = {table for name in mine for table in TABLE.findall(own[True][name].read_text(encoding="utf-8"))}
        tier = "B" if any(MATCH.match(tool) for tool in tools) else "A"
        found.append({"area": area.id, "title": area.title, "repository": "noesis-packs" if area.external else "Noesis",
                      "tier": tier, "modules": len(mine), "lines": size, "tables": len(tables), "mcp_tools": len(tools),
                      "own_server": area.server["name"] if area.server else None,
                      "live_rows": sum(rows_by_table.get(table, 0) for table in tables),
                      "live_tables_with_rows": sorted(table for table in tables if table in rows_by_table)})
    shared = {name for name, who in users.items() if len(who) > 1}
    return {"areas": sorted(found, key=lambda one: one["area"]),
            "shared": {"modules": len(shared), "lines": sum(lines[name] for name in shared)},
            "not_reached": {"modules": sorted(name for name in lines if name not in users and lines[name] > 1),
                            "lines": sum(size for name, size in lines.items() if name not in users)},
            "live": {"tables": live["tables"], "tables_with_rows": len(live["nonempty"])}}


def markdown(found: dict, digest: str) -> str:
    areas = found["areas"]
    tiers = {tier: sum(one["tier"] == tier for one in areas) for tier in ("A", "B")}
    text = ["# Inventory of the subject areas (NOESIS-201A)", "",
            "Made by `scripts/area_inventory.py`; do not edit. The numbers are counted, the tiers follow the rules in that script.",
            "**The owner has not signed this table.** Its content has the SHA-256", "", f"`{digest}`", "",
            f"- {len(areas)} areas: {tiers['A']} A, {tiers['B']} B, none frozen or retired.",
            f"- {sum(a['lines'] for a in areas):,} lines and {sum(a['tables'] for a in areas)} tables that belong to one area, "
            f"{sum(a['mcp_tools'] for a in areas)} MCP tools in the knowledge engine.",
            f"- {found['shared']['lines']:,} lines in {found['shared']['modules']} modules are used by several areas; "
            f"{found['not_reached']['lines']:,} are reached by none.",
            f"- Live database: {found['live']['tables']} tables, {found['live']['tables_with_rows']} with rows, "
            f"{sum(a['live_rows'] for a in areas)} rows of subject areas.", "",
            "| Area | Tier | Lines | Tables | Tools | Live rows |", "|---|---|--:|--:|--:|--:|"]
    text += [f"| {a['area']} | {a['tier']} | {a['lines']:,} | {a['tables']} | {a['own_server'] or a['mcp_tools']} | {a['live_rows']} |"
             for a in areas]
    return "\n".join(text) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--packs", type=Path, required=True)
    parser.add_argument("--live", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    found = inventory(args.packs.resolve(), json.loads(args.live.read_text()))
    body = json.dumps(found, indent=1, sort_keys=True) + "\n"
    args.output.with_suffix(args.output.suffix + ".json").write_text(body)
    args.output.with_suffix(args.output.suffix + ".md").write_text(markdown(found, hashlib.sha256(body.encode()).hexdigest()))


if __name__ == "__main__":
    main()

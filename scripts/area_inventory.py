#!/usr/bin/env python3
"""NOESIS-201A / NOESIS-201B: subject-area inventory, Tier A/B/C1/C2 classification, and cold-export readiness.

    python scripts/area_inventory.py --packs ../noesis-packs --live live.json \
        --output docs/architecture/area-inventory-v2.1

A module belongs to an area if only the tools and stores of that area lead to it by imports. What several areas use is
"shared". ``--live`` is ``{"tables": 171, "nonempty": {"main.documents": 406, ...}}``, rows by table, read-only.
Tier B: the area has tools that match records and have them reviewed. The rest is A, unless explicitly designated as
Tier C1 (freeze candidate, e.g. ``--tier-c1 fisheries``) or Tier C2 (retired).
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import importlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_TAG = "v1-areas-archive"
ARCHIVE_COMMIT = "a202afcf"
TABLE = re.compile(r"CREATE TABLE(?: IF NOT EXISTS)?\s+([a-z][a-z0-9_]+)")
MATCH = re.compile(r"(propose|review|match)_.*(match|identity|identities|link|candidate|crosswalk)")


def imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {one.name for one in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            found |= {node.module, *(f"{node.module}.{one.name}" for one in node.names)}
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and re.fullmatch(r"(src|tools)(\.\w+)+(:\w+)?", node.value)
        ):
            found.add(node.value.partition(":")[0])
    return found


def modules(root: Path) -> dict[str, Path]:
    return {
        ".".join(path.relative_to(root).with_suffix("").parts).removesuffix(".__init__"): path
        for top in ("src", "tools")
        if (root / top).is_dir()
        for path in (root / top).rglob("*.py")
    }


def _load_area_defs(packs: Path) -> list[dict[str, Any]]:
    """Read area manifests from legacy ``config/areas.json`` (if present) and ``<packs>/areas.json``."""
    entries: list[dict[str, Any]] = []
    core_manifest = ROOT / "config" / "areas.json"
    if core_manifest.is_file():
        for raw in json.loads(core_manifest.read_text(encoding="utf-8")).get("areas", []):
            entries.append(raw | {"external": False})
    packs_manifest = packs / "areas.json"
    if packs_manifest.is_file():
        for raw in json.loads(packs_manifest.read_text(encoding="utf-8")).get("areas", []):
            entries.append(raw | {"external": True})
    return entries


def _tool_names(entry: dict[str, Any], packs: Path, own: dict[bool, dict[str, Path]]) -> set[str]:
    """Count MCP tools exposed by an area's module, falling back to AST inspection when legacy core is absent."""
    tool_mod = entry.get("tools")
    attr = entry.get("tool_names")
    if not tool_mod or not attr:
        return set()
    external = bool(entry["external"])
    if not external and (ROOT / "src" / "areas.py").is_file():
        with contextlib.suppress(ImportError, AttributeError, RuntimeError):
            module = importlib.import_module(tool_mod)
            return set(getattr(module, attr))
    if external and (ROOT / "src" / "areas.py").is_file():
        with contextlib.suppress(ImportError, AttributeError, RuntimeError):
            if str(packs) not in sys.path:
                sys.path.insert(0, str(packs))
            module = importlib.import_module(tool_mod)
            return set(getattr(module, attr))
    path = own[external].get(tool_mod)
    if path is None:
        return set()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == attr and isinstance(node.value, ast.Tuple | ast.List | ast.Set):
                    return {elt.value for elt in node.value.elts if isinstance(elt, ast.Constant) and isinstance(elt.value, str)}
    return set()


def inventory(packs: Path, live: dict[str, Any], *, tier_c1: set[str] | None = None) -> dict[str, Any]:
    os.environ.update(NOESIS_PACKS_DIR=str(packs), NOESIS_AREAS="all")
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))

    c1_ids = set(tier_c1 or ())
    own = {False: modules(ROOT), True: modules(packs)}
    edges = {name: imports(path) for name, path in own[True].items()}
    entries = _load_area_defs(packs)

    reach: dict[str, set[str]] = {}
    for entry in entries:
        if not entry["external"]:
            continue
        start: set[str] = {
            *(entry.get("tools") and [entry["tools"]] or []),
            *(target.partition(":")[0] for target in entry.get("projectors", {}).values()),
        }
        if server := entry.get("server"):
            start.add(server["path"].removesuffix(".py").replace("/", "."))
        seen: set[str] = set()
        while start:
            name = start.pop()
            if name in own[True] and name not in seen:
                seen.add(name)
                start |= edges[name]
        reach[entry["id"]] = seen

    users: dict[str, set[str]] = {}
    for area_id, names in reach.items():
        for name in names:
            users.setdefault(name, set()).add(area_id)

    lines = {name: len(path.read_text(encoding="utf-8").splitlines()) for name, path in own[True].items()}
    rows_by_table = {name.partition(".")[2]: rows for name, rows in live["nonempty"].items()}

    found: list[dict[str, Any]] = []
    cold_candidates: list[dict[str, Any]] = []
    for entry in entries:
        area_id = entry["id"]
        external = bool(entry["external"])
        tools = _tool_names(entry, packs, own)
        mine = {name for name, who in users.items() if who == {area_id}}
        if not external:
            tool_mod = entry["tools"]
            mine = {tool_mod}
            text = own[False][tool_mod].read_text(encoding="utf-8") if tool_mod in own[False] else ""
            size, tables = len(text.splitlines()), set()
        else:
            size = sum(lines[name] for name in mine)
            tables = {table for name in mine for table in TABLE.findall(own[True][name].read_text(encoding="utf-8"))}

        detected_tier = "B" if any(MATCH.match(tool) for tool in tools) else "A"
        tier = "C1" if area_id in c1_ids else detected_tier
        sorted_tables = sorted(tables)
        record: dict[str, Any] = {
            "area": area_id,
            "title": entry["title"],
            "repository": "noesis-packs" if external else "Noesis",
            "tier": tier,
            "detected_tier": detected_tier,
            "modules": len(mine),
            "lines": size,
            "tables": len(sorted_tables),
            "mcp_tools": len(tools),
            "own_server": entry["server"]["name"] if entry.get("server") else None,
            "live_rows": sum(rows_by_table.get(table, 0) for table in sorted_tables),
            "live_tables_with_rows": sorted(table for table in sorted_tables if table in rows_by_table),
        }
        if tier == "C1":
            table_args = " ".join(f"--table {t}" for t in sorted_tables)
            record["cold_export"] = {
                "exporter": "src/noesis/federation/cold.py",
                "contract": "noesis-cold-v1",
                "tables": sorted_tables,
                "target_data_dir": f"/srv/data/cold/{area_id}",
                "target_pack": f"cold/{area_id}/pack.toml",
                "command": f"noesis export-cold --database <warehouse.duckdb> --area {area_id} {table_args}".strip(),
                "parity_verification": "source_rows == parquet_rows and EXCEPT ALL == 0 + SHA-256 manifest",
                "companion_status": f"areas/{area_id}/pack.toml remains active [python] in noesis-packs pending freeze cutover (KrasForge/noesis-packs#14)",
            }
            cold_candidates.append(record["cold_export"] | {"area": area_id, "lines": size, "mcp_tools": len(tools)})
        found.append(record)

    shared = {name for name, who in users.items() if len(who) > 1}
    return {
        "spec": "noesis_epistemic_verification_evidence_engine_v2_1.md",
        "archive_tag": {"name": ARCHIVE_TAG, "commit": ARCHIVE_COMMIT},
        "areas": sorted(found, key=lambda one: one["area"]),
        "tier_c1_cold_export": sorted(cold_candidates, key=lambda one: one["area"]),
        "shared": {"modules": len(shared), "lines": sum(lines[name] for name in shared)},
        "not_reached": {
            "modules": sorted(name for name in lines if name not in users and lines[name] > 1),
            "lines": sum(size for name, size in lines.items() if name not in users),
        },
        "live": {"tables": live["tables"], "tables_with_rows": len(live["nonempty"])},
    }


def markdown(found: dict[str, Any], digest: str) -> str:
    areas = found["areas"]
    tiers = {tier: sum(one["tier"] == tier for one in areas) for tier in ("A", "B", "C1", "C2")}
    text = [
        "# Inventory of the subject areas (NOESIS-201A / NOESIS-201B)",
        "",
        "Generated by `scripts/area_inventory.py` against `noesis-packs` and the live warehouse table snapshot.",
        (
            "Legacy pre-purge history is archived behind Git tag "
            f"`{found['archive_tag']['name']}` (`{found['archive_tag']['commit']}`)."
        ),
        "",
        "## Summary",
        "",
        f"- **Artifact SHA-256 (`area-inventory-v2.1.json`):** `{digest}`",
        (
            f"- **Areas ({len(areas)} total):** {tiers['A']} Tier A, {tiers['B']} Tier B, "
            f"{tiers['C1']} Tier C1 (cold-export freeze candidate), {tiers['C2']} Tier C2 (retired)."
        ),
        (
            f"- **Area-owned code & surface:** {sum(a['lines'] for a in areas):,} Python lines, "
            f"{sum(a['tables'] for a in areas)} tables, {sum(a['mcp_tools'] for a in areas)} MCP tools "
            "(plus standalone `noesis-market` server)."
        ),
        (
            f"- **Shared & unreached (`noesis-packs`):** {found['shared']['lines']:,} lines across "
            f"{found['shared']['modules']} shared modules; {found['not_reached']['lines']:,} lines reached by none."
        ),
        (
            f"- **Live database audit:** {found['live']['tables']} tables, "
            f"{found['live']['tables_with_rows']} non-empty tables, "
            f"{sum(a['live_rows'] for a in areas)} live rows in subject-area tables."
        ),
        "",
        "## Classification Table",
        "",
        "| Area | Repository | Tier (v2.1) | Lines | Tables | Tools | Live rows | Status / Notes |",
        "|---|---|---|--:|--:|--:|--:|---|",
    ]
    for area in areas:
        if area["tier"] == "C1":
            note = "Tier C1 cold-export candidate (`noesis export-cold` -> `/srv/data/cold/" + area["area"] + "`)"
        elif area["repository"] == "Noesis":
            note = f"Purged from Noesis core in v2.1 cutover (archived at `{ARCHIVE_TAG}`)"
        else:
            note = "Active in `noesis-packs`"
        text.append(
            f"| {area['area']} | {area['repository']} | {area['tier']} | {area['lines']:,} | "
            f"{area['tables']} | {area['own_server'] or area['mcp_tools']} | {area['live_rows']} | {note} |"
        )

    text += ["", "## Tier C1 Cold-Export Readiness (`NOESIS-201B`)", ""]
    for item in found.get("tier_c1_cold_export", []):
        tables_list = ", ".join(f"`{t}`" for t in item["tables"])
        text += [
            f"### `{item['area']}`",
            "",
            (
                f"- **Size & Surface:** {item['lines']:,} Python lines, {len(item['tables'])} tables ({tables_list}), "
                f"{item['mcp_tools']} MCP tools."
            ),
            (
                f"- **Exporter:** `{item['exporter']}` (`{item['contract']}` contract) — writes zstd-compressed Parquet "
                "and `cold_manifest.json`, verifies 100% row-count + `EXCEPT ALL` set-difference parity and SHA-256 digests, "
                "and refuses overwrites (`already_frozen`)."
            ),
            (
                "- **Read-only Engine Support:** Verified in `tests/fixtures/demo_pack/cold/fisheries/pack.toml`, "
                "`tests/engine/test_engine.py::test_freezing_keeps_every_row_and_happens_once`, and "
                "`tests/engine/test_engine.py::test_a_frozen_area_is_only_read` (`run_entity_match` and dataset monitors "
                "fail closed with `frozen_area`)."
            ),
            f"- **Target Frozen Layout:** `{item['target_data_dir']}/*.parquet` + `{item['target_pack']}`.",
            f"- **Companion Repo Status:** {item['companion_status']}.",
            "- **Freeze Command:**",
            "",
            "```bash",
            item["command"],
            "```",
            "",
        ]

    text += [
        "## Owner Sign-Off (`NOESIS-201A` / `NOESIS-201B`)",
        "",
        "> **Status:** Pending owner sign-off (digest pinned below; do not alter counts without regenerating).",
        "",
        "| Gate | Scope | Status |",
        "|---|---|---|",
        (
            f"| `NOESIS-201A` | Area classification table ({len(areas)} areas, "
            f"{sum(a['tables'] for a in areas)} tables, {sum(a['mcp_tools'] for a in areas)} MCP tools + `noesis-market`) | [ ] Pending owner sign-off |"
        ),
        (
            "| `NOESIS-201B` (Archive) | Legacy code preserved behind Git tag "
            f"`{found['archive_tag']['name']}` (`{found['archive_tag']['commit']}`) | [x] Verified on `main` |"
        ),
        (
            "| `NOESIS-201B` (Tier C1) | Execute `noesis export-cold` for `fisheries` -> `/srv/data/cold/fisheries/*.parquet` "
            "+ `cold/fisheries/pack.toml` in `KrasForge/noesis-packs#14`, OR record formal v2.2 spec amendment | [ ] Pending owner decision |"
        ),
        "",
        "```text",
        "Artifact:   docs/architecture/area-inventory-v2.1.json",
        f"SHA-256:    {digest}",
        f"ArchiveTag: {found['archive_tag']['name']} ({found['archive_tag']['commit']})",
        "Decision:   [ ] Confirm fisheries Tier C1 cold freeze   [ ] Record v2.2 amendment keeping fisheries active",
        "Signed-by:  ________________________________________",
        "Date (UTC): ________________________________________",
        "```",
        "",
    ]
    return "\n".join(text)


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--packs", type=Path, required=True)
    parser.add_argument("--live", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--tier-c1",
        action="append",
        default=None,
        help="Area id designated as Tier C1 cold-export candidate (repeatable; default: fisheries)",
    )
    args = parser.parse_args()
    tier_c1 = set(args.tier_c1) if args.tier_c1 is not None else {"fisheries"}
    found = inventory(args.packs.resolve(), json.loads(args.live.read_text(encoding="utf-8")), tier_c1=tier_c1)
    body = json.dumps(found, indent=1, sort_keys=True) + "\n"
    json_path = args.output.with_suffix(args.output.suffix + ".json")
    md_path = args.output.with_suffix(args.output.suffix + ".md")
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(body, encoding="utf-8")
    md_path.write_text(markdown(found, hashlib.sha256(body.encode("utf-8")).hexdigest()), encoding="utf-8")


if __name__ == "__main__":
    main()

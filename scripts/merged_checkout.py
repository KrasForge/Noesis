#!/usr/bin/env python3
"""Put a Noesis checkout and these packs into one directory, to run the tests of the areas.

    python scripts/merged_checkout.py ../Noesis build/merged
    cd build/merged && python -m pytest tests/unit/lobbying

The tests read contracts, source lists and fixtures relative to one root, so they need both repositories in one tree.
Only tracked files are copied. ``build/merged`` is replaced.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

PACKS = Path(__file__).resolve().parents[1]
OWN = ("src/", "tools/", "tests/", "scripts/")


def tracked(root: Path) -> list[str]:
    done = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True, capture_output=True, text=True)
    return [name for name in done.stdout.split("\0") if name]


def merge(noesis: Path, target: Path) -> tuple[int, int]:
    if target.exists():
        if not (target / ".merged-checkout").is_file():
            raise SystemExit(f"{target} exists and was not made by this script")
        shutil.rmtree(target)
    target.mkdir(parents=True)
    (target / ".merged-checkout").touch()
    core = [name for name in tracked(noesis) if (noesis / name).is_file()]
    mine = [name for name in tracked(PACKS) if name.startswith(OWN) and (PACKS / name).is_file()]
    # Package markers and shared conftest files are in both repositories; anything else must not be.
    twice = [n for n in set(core) & set(mine) if Path(n).name not in {"__init__.py", "conftest.py"}]
    if twice:
        raise SystemExit("in both repositories: " + ", ".join(sorted(twice)[:10]))
    for root, names in ((PACKS, mine), (noesis, core)):
        for name in names:
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / name, target / name)
    listed = json.loads((noesis / "config/areas.json").read_text(encoding="utf-8"))
    listed["areas"] += json.loads((PACKS / "areas.json").read_text(encoding="utf-8"))["areas"]
    (target / "config/areas.json").write_text(json.dumps(listed, indent=2) + "\n", encoding="utf-8")
    registered = json.loads((noesis / ".mcp.json").read_text(encoding="utf-8"))
    for area in listed["areas"]:
        if area.get("server"):
            registered["mcpServers"][area["server"]["name"]] = {
                "type": "stdio", "command": "python3", "args": [area["server"]["path"]], "env": {},
            }
    (target / ".mcp.json").write_text(json.dumps(registered, indent=2) + "\n", encoding="utf-8")
    # The MCP catalogue of this combination: the core's own one lists only the core's tools.
    subprocess.run([sys.executable, "scripts/generate_mcp_catalog.py"], cwd=target, check=True)
    return len(core), len(mine)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    print("%d files of Noesis and %d of the packs" % merge(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()))

"""Offer an agent fewer tools: ``NOESIS_TOOLSET=everyday``.

A model reads the description of every tool it is offered. ``config/toolsets.json`` names, per server, the tools of
a set; the others are hidden and cannot be called. Tools of subject areas that come from a packs checkout stay: they
are there because someone switched the area on. Without the variable a server offers everything, as before.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

CONFIG = Path(__file__).resolve().parents[2] / "config/toolsets.json"
ENV = "NOESIS_TOOLSET"


class ToolsetError(RuntimeError):
    pass


def selected(server: str) -> set[str] | None:
    """The tools of the chosen set for ``server``, or None when it offers all of its tools."""
    name = os.environ.get(ENV, "").strip()
    if name in ("", "all"):
        return None
    sets = json.loads(CONFIG.read_text(encoding="utf-8"))["toolsets"]
    if name not in sets:
        raise ToolsetError(f"{ENV}={name!r} is unknown; known are: all, {', '.join(sorted(sets))}")
    tools = sets[name].get(server)
    return None if tools is None else set(tools)


def _of_areas() -> set[str]:
    from src import areas

    found: set[str] = set()
    for area in areas.enabled().values():
        if area.external and area.tools and area.tool_names:
            found |= set(getattr(area.module(), area.tool_names))
    return found


def apply(mcp: Any) -> int:
    """Hide what is not in the chosen set; returns how many tools were hidden."""
    wanted = selected(getattr(mcp, "name", ""))
    if wanted is None:
        return 0
    offered = {tool.name for tool in asyncio.run(mcp.list_tools())}
    hidden = offered - wanted - _of_areas()
    if hidden:
        mcp.disable(names=hidden, components={"tool"})
    return len(hidden)

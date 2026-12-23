"""Declarations of sources that no source pack lists any more (``former_sources.json``), for the tests of their readers.

A source leaves its pack when its publication is gone, refuses programs or was replaced. The reader can still serve an
operator's own file, so its tests keep the last declaration here instead of in the pack a user installs.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

FORMER = Path(__file__).resolve().parents[1] / "fixtures/source_packs/former_sources.json"


def with_former(manifest: dict) -> dict:
    """The source pack plus the declarations it used to have; the pack itself is not changed."""
    former = json.loads(FORMER.read_text(encoding="utf-8"))["packs"].get(manifest["pack_id"], [])
    result = copy.deepcopy(manifest)
    listed = {source["source_id"] for source in result["sources"]}
    again = listed & {source["source_id"] for source in former}
    if again:
        raise ValueError(f"listed and former: {sorted(again)}")
    result["sources"] += former
    return result

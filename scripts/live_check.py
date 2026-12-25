#!/usr/bin/env python3
"""Load real data from the sources of some areas and say which of them work.

    NOESIS_PACKS_DIR=. NOESIS_AREAS=+lobbying,elections PYTHONPATH=../Noesis \\
        python scripts/live_check.py --database politics.duckdb

The tests replay authored files, so they cannot show that a publisher moved or changed its file; this does. It takes
the sources that the switched-on areas of this repository store records for, makes the requests each one declares and
stores the result in ``--database`` (a new file). The source lists name invented identifiers and years;
``live/selections.json`` has real ones. Sources that need a key are skipped unless their environment variable is set.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path
from typing import Any

import duckdb

from src import areas
from src.ingestion.source_pack_runtime import RuntimeAdapterFactory
from src.ingestion.source_packs import validate_source_pack

HERE = Path(__file__).resolve().parents[1]


def merged(value: Any, change: Any) -> Any:
    """``change`` over ``value``: objects are merged and null removes. Over a list of objects, one object changes
    every element and a list of the same length changes them one by one."""
    if isinstance(change, list) and isinstance(value, list) and len(change) == len(value) and change \
            and all(isinstance(item, dict) for item in [*change, *value]):
        return [merged(a, b) for a, b in zip(value, change, strict=True)]
    if isinstance(change, dict) and isinstance(value, list):
        return [merged(item, change) for item in value]
    if isinstance(change, dict) and isinstance(value, dict):
        result = {k: merged(v, change[k]) if k in change else v for k, v in value.items()}
        result |= {k: v for k, v in change.items() if k not in value}
        return {k: v for k, v in result.items() if v is not None or k not in change}
    return change


def _version(manifest: dict) -> tuple[int, ...]:
    return tuple(int(part) for part in manifest["version"].split("."))


def _gone(record: Any) -> bool:
    """Whether a record only says that the publisher no longer serves a declared item (a 404, not data)."""
    if isinstance(record, dict):
        if record.get("kind") == "removal" or "removed_by_source" in (record.get("state"), record.get("revision_state")):
            return True
        return any(_gone(value) for value in record.values())
    return False


def _refusal(record: Any) -> str | None:
    """Why the reader or the store refused this row, if the record is only the note about that."""
    note = record.get("rejection") if isinstance(record, dict) else None
    return str(note.get("reason") or note.get("code")) if isinstance(note, dict) else None


def _fetch(adapter, request: dict, cursor: str | None):
    """One page; like the server, ask again when the publisher did not answer."""
    for wait in (5, 15):
        try:
            return adapter.fetch_page(request, cursor=cursor)
        except Exception as error:  # noqa: BLE001 - only the two codes below are repeated
            if getattr(error, "code", "") not in {"source_timeout", "source_unavailable"}:
                raise
            time.sleep(wait)
    return adapter.fetch_page(request, cursor=cursor)


def check(source: dict, manifest: dict, conn, factory, projector) -> tuple[int, str]:
    """(records stored, "ok" or what went wrong)"""
    count = gone = 0
    refused: list[str] = []
    try:
        secret = os.environ.get(source["auth"].get("secret_ref") or "")
        adapter, cursor = factory.compile(source, secret=secret), None
        store = projector(conn)
        for _ in range(source["budgets"]["max_pages"]):
            request = {
                "operation": min(source["operations"]),
                "parameters": {},
                "limit": source["budgets"]["max_results"],
            }
            page = _fetch(adapter, request, cursor)
            if page.records:
                store.project_page(
                    run_id=f"live:{source['source_id']}", manifest=manifest, source=source, records=page.records,
                    documents=[], page_receipt=page.receipt, principal_id="operator",
                )
            count, cursor = count + len(page.records), page.next_cursor
            gone += sum(_gone(record) for record in page.records)
            refused += [reason for record in page.records if (reason := _refusal(record))]
            if cursor is None:
                break
        if gone:
            return count - gone, f"{gone} declared items are gone at the publisher"
        if refused and len(refused) == count:
            return 0, f"every record was refused: {refused[0][:150]}"
        count -= len(refused)
        return count, "ok" if count else "no records"
    except Exception as error:  # noqa: BLE001 - one source that fails must not stop the others
        return count, f"{getattr(error, 'code', type(error).__name__)}: {str(error)[:200]}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--database", type=Path, required=True, help="a new DuckDB file")
    parser.add_argument("--source", action="append", help="only this source id (can be repeated)")
    options = parser.parse_args()
    if options.database.exists():
        parser.error(f"{options.database} exists")
    stored = {
        schema: areas.projectors()[schema]
        for area in areas.enabled().values()
        if area.external or options.source
        for schema in area.projectors
    }
    changes = json.loads((HERE / "live/selections.json").read_text(encoding="utf-8"))
    conn, factory, failed = duckdb.connect(str(options.database)), RuntimeAdapterFactory(), 0
    lists: dict[str, dict] = {}  # the newest version of every source list
    for path in [*(areas.ROOT / "config/source_packs").glob("*.json"), *areas.ROOT.glob("packs/*/source_packs/*.json")]:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        known = lists.get(manifest["pack_id"])
        if known is None or _version(manifest) > _version(known):
            lists[manifest["pack_id"]] = manifest
    for _, manifest in sorted(lists.items()):
        manifest["sources"] = [merged(s, changes.get(s["source_id"], {})) for s in manifest["sources"]]
        manifest = validate_source_pack(manifest)
        for source in manifest["sources"]:
            projector = stored.get(source["mapping"]["target_schema"])
            if projector is None or (options.source and source["source_id"] not in options.source):
                continue
            auth = source["auth"]
            if auth["kind"] == "required-secret" and not os.environ.get(auth["secret_ref"]):
                print(f"{source['source_id']:36} {'-':>7}        needs {auth['secret_ref']}", flush=True)
                continue
            started = time.monotonic()
            count, result = check(source, manifest, conn, factory, projector)
            failed += result != "ok"
            print(f"{source['source_id']:36} {count:>7} {time.monotonic() - started:5.0f}s  {result}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

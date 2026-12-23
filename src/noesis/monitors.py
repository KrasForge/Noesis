"""What is watched, for every area in the same way (NOESIS-208).

    claim     {"claim": ...}                                  the verdict or its evidence changes
    dataset   {"dataset": ..., "max_age_hours", "max_row_delta"}   a new vintage, an old one, a jump in rows, a broken file
    source    {"source_key": ...}                             a new revision, or withdrawn

The first check only takes note of how things are. Later ones say what is different from the time before. The monitors in a
pack's ``monitors.toml`` are run by Metron; its alerts are taken over here.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime
from typing import TYPE_CHECKING, Any

from .errors import NoesisError
from .times import AsOf, now

if TYPE_CHECKING:
    from .service import Service

FIELDS = {"claim": {"claim"}, "dataset": {"dataset", "max_age_hours", "max_row_delta"}, "source": {"source_key"}}
Alerts = list[tuple[str, dict[str, Any]]]


def define(service: Service, kind: str | None, area: str | None, spec: Mapping[str, Any]) -> dict[str, Any]:
    if kind not in FIELDS or set(spec) - FIELDS[kind] or not isinstance(spec.get(first := kind_field(kind)), str):
        raise NoesisError(
            "invalid_monitor",
            "kind is claim, dataset or source, with spec "
            '{"claim": ...}, {"dataset": ..., "max_age_hours": ..., "max_row_delta": ...} or {"source_key": ...}',
        )
    for name in ("max_age_hours", "max_row_delta"):
        value = spec.get(name)
        if value is not None and (isinstance(value, bool) or not isinstance(value, int | float) or not 0 < value < 1e6):
            raise NoesisError("invalid_monitor", f"{name} is a number above zero")
    if kind == "dataset" and not area:
        raise NoesisError("invalid_monitor", "a dataset needs its area")
    if area:
        pack = service.packs.get(area)
        if kind == "dataset":
            pack.dataset(spec[first])
            if pack.status == "frozen":
                raise NoesisError(
                    "frozen_area", f"{area} is frozen: its tables never change, so there is nothing to monitor"
                )
    return dict(spec)


def kind_field(kind: str) -> str:
    return "source_key" if kind == "source" else kind


def check(service: Service, watch: Mapping[str, Any]) -> int:
    """Look once, keep the state, and return how many alerts there are."""
    before, spec, area = watch["state"], watch["spec"], watch["area"]
    look = {"claim": _claim, "dataset": _dataset, "source": _source}[watch["kind"]]
    try:
        state, alerts = look(service, area, spec, before)
        if before.get("problem"):
            alerts.insert(0, ("available", {"was": before["problem"]}))
    except NoesisError as error:
        state = {**before, "problem": error.code}
        alerts = (
            []
            if before.get("problem") == error.code
            else [("unavailable", {"code": error.code, "message": error.message})]
        )
    return service.control.checked(watch["id"], area, state, alerts)


def _claim(
    service: Service, area: str | None, spec: Mapping[str, Any], before: Mapping[str, Any]
) -> tuple[dict[str, Any], Alerts]:
    answer = service.verify_claim(spec["claim"], area)
    state = {
        "verdict": answer["verdict"],
        "effective_origins": answer["effective_origins"],
        "evidence": sorted(one["pub_id"] for one in answer["citations"]),
    }
    if "verdict" not in before or {**before, "problem": None} == {**state, "problem": None}:
        return state, []
    detail = {
        "claim": spec["claim"],
        "from": {k: before[k] for k in state},
        "to": state,
        "reason": answer["reason"],
        "as_of": answer["as_of"],
    }
    return state, [("verdict_changed" if state["verdict"] != before["verdict"] else "evidence_changed", detail)]


def _dataset(
    service: Service, area: str, spec: Mapping[str, Any], before: Mapping[str, Any]
) -> tuple[dict[str, Any], Alerts]:
    table = service.federation.table(service.packs.get(area), spec["dataset"])
    age = (datetime.fromisoformat(now()) - datetime.fromisoformat(table.recorded_at)).total_seconds() / 3600
    stale = spec.get("max_age_hours") is not None and age > spec["max_age_hours"]
    state = {"snapshot_id": table.snapshot_id, "recorded_at": table.recorded_at, "rows": table.rows, "stale": stale}
    alerts: Alerts = []
    if stale and not before.get("stale"):
        alerts.append(
            (
                "stale",
                {"dataset": spec["dataset"], "recorded_at": table.recorded_at, "max_age_hours": spec["max_age_hours"]},
            )
        )
    if "snapshot_id" in before and before["snapshot_id"] != table.snapshot_id:
        detail = {
            "dataset": spec["dataset"],
            "from": before["snapshot_id"],
            "to": table.snapshot_id,
            "from_recorded_at": before["recorded_at"],
            "to_recorded_at": table.recorded_at,
            "rows": [before["rows"], table.rows],
        }
        alerts.append(("new_vintage", detail))
        limit = spec.get("max_row_delta")
        if limit is not None and abs(table.rows - before["rows"]) > limit * before["rows"]:
            alerts.append(("row_delta", detail | {"max_row_delta": limit}))
    return state, alerts


def _source(
    service: Service, _: str | None, spec: Mapping[str, Any], before: Mapping[str, Any]
) -> tuple[dict[str, Any], Alerts]:
    there = service.warehouse.publications("source_key = $key", {"key": spec["source_key"]}, AsOf.of())
    state = (
        {"revision": there[0].revision, "recorded_at": there[0].recorded_at}
        if there
        else {"revision": None, "recorded_at": None}
    )
    if "revision" not in before or before["revision"] == state["revision"]:
        return state, []
    kind = "withdrawn" if not there else "revised" if before["revision"] else "appeared"
    return state, [
        (
            kind,
            {
                "source_key": spec["source_key"],
                "from": before["revision"],
                "to": state["revision"],
                "from_recorded_at": before["recorded_at"],
                "to_recorded_at": state["recorded_at"],
            },
        )
    ]


def from_metron(service: Service) -> int:
    """Alerts of ``monitors.toml``. Metron keeps the open ones in a file, so what is no longer there is over."""
    path = service.settings.metron / "_monitors.json"
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        found = {}
    except (OSError, ValueError) as error:
        raise NoesisError("table_unreadable", "Metron's _monitors.json cannot be read") from error
    current = {
        key: {name: one.get(name) for name in ("asset", "watched", "problem", "since")}
        for key, one in found.items()
        if one.get("state") == "OPEN"
    }
    before = json.loads(service.control.cursor("metron_alerts") or "{}")
    if current == before:
        return 0
    areas = {
        one.asset: pack.area
        for pack in service.packs.all().values()
        if pack.status == "active"
        for one in pack.datasets.values()
    }
    count = 0
    for key in sorted({*current, *before}):
        if current.get(key) != before.get(key):
            kind, detail = ("metron_alert", current[key]) if key in current else ("metron_alert_over", before[key])
            count += service.control.checked(f"metron:{key}", areas.get(detail["asset"]), {}, [(kind, detail)])
    service.control.set_cursor("metron_alerts", json.dumps(current, sort_keys=True))
    return count

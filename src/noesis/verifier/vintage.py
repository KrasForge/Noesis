"""Bitemporal Metron vintage claim verifier (NOESIS-3202 / INV-04 & INV-05).

Cross-checks numeric claims directly against ``NOESIS_METRON_ROOT`` snapshots using strict
bitemporal filtering (``released_at <= claim_timestamp``) to separate claims that were
``true_at_vintage_later_revised`` from claims that were ``false_at_publication`` or
``supported_current``, while enforcing the ``INV-05`` statistical honesty envelope.
"""

from __future__ import annotations

import csv
import json
import math
import os
from collections.abc import Mapping, Sequence
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

import pyarrow.parquet as pq

from ..errors import NoesisError
from ..times import parse
from . import quantity as quantities

CONTRACT = "noesis.quantitative-vintage-v1"
Classification = Literal[
    "supported_current",
    "true_at_vintage_later_revised",
    "false_at_publication",
    "abstain",
]
Verdict = Literal["SUPPORTED", "REFUTED", "ABSTAIN"]


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, date | datetime):
        return value.isoformat()
    return value


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None or value == "":
        return None
    if isinstance(value, int | float):
        return float(value) if math.isfinite(float(value)) else None
    if isinstance(value, Decimal):
        return float(value) if value.is_finite() else None
    if isinstance(value, str):
        try:
            parsed = float(value.strip())
        except ValueError:
            return None
        return parsed if math.isfinite(parsed) else None
    return None


def _read_file_rows(path: Path) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".parquet":
        table = pq.read_table(path)
        raw_rows: list[dict[str, Any]] = table.to_pylist()
        return [{str(k): _plain(v) for k, v in row.items()} for row in raw_rows]
    if suffix == ".json":
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, list):
            return [{str(k): _plain(v) for k, v in row.items()} for row in loaded if isinstance(row, Mapping)]
        if isinstance(loaded, Mapping):
            rows = loaded.get("rows") or loaded.get("records") or loaded.get("data")
            if isinstance(rows, list):
                return [{str(k): _plain(v) for k, v in row.items()} for row in rows if isinstance(row, Mapping)]
        raise NoesisError("table_unreadable", f"{path.name} does not contain a JSON list of records")
    if suffix == ".jsonl":
        out: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            if isinstance(item, Mapping):
                out.append({str(k): _plain(v) for k, v in item.items()})
        return out
    if suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            return [{str(k): _plain(v) for k, v in row.items()} for row in csv.DictReader(handle)]
    raise NoesisError("table_unreadable", f"unsupported snapshot file format: {path.suffix}")


def _load_metron_rows(
    metron_root: Path,
    asset: str,
    *,
    snapshot_path: Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Load rows and column units from Metron Gold manifests or direct Parquet/JSON/CSV files."""
    if snapshot_path is not None:
        if not snapshot_path.is_file():
            raise NoesisError("not_published", f"snapshot file {snapshot_path} does not exist")
        return _read_file_rows(snapshot_path), {}

    asset_dir = metron_root / asset
    manifest_path = asset_dir / "current_manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        history = manifest.get("history") or []
        units: dict[str, str] = {}
        all_rows: list[dict[str, Any]] = []
        seen_snapshots: set[str] = set()

        for entry in history:
            if not isinstance(entry, Mapping):
                continue
            snap_id = str(entry.get("snapshot_id", ""))
            if not snap_id or snap_id in seen_snapshots or "expired_at" in entry:
                continue
            seen_snapshots.add(snap_id)
            snap_recorded = str(entry.get("recorded_at", ""))
            schema = entry.get("schema")
            if isinstance(schema, Mapping):
                for col in schema.get("columns", ()):
                    if isinstance(col, Mapping) and col.get("name") and col.get("unit"):
                        units[str(col["name"])] = str(col["unit"])

            snap_dir = asset_dir / "snapshots" / snap_id
            data_file = next(
                (
                    snap_dir / name
                    for name in ("data.parquet", "data.json", "data.jsonl", "data.csv")
                    if (snap_dir / name).is_file()
                ),
                None,
            )
            if data_file is None:
                continue
            for row in _read_file_rows(data_file):
                enriched = dict(row)
                enriched.setdefault("__snapshot_id", snap_id)
                if snap_recorded:
                    enriched.setdefault("__snapshot_recorded_at", snap_recorded)
                all_rows.append(enriched)
        return all_rows, units

    # Direct file fallback under metron_root
    candidates = [
        metron_root / f"{asset}.parquet",
        metron_root / f"{asset}.json",
        metron_root / f"{asset}.jsonl",
        metron_root / f"{asset}.csv",
        asset_dir / "data.parquet",
        asset_dir / "data.json",
        asset_dir / "data.jsonl",
        asset_dir / "data.csv",
    ]
    for candidate in candidates:
        if candidate.is_file():
            rows = _read_file_rows(candidate)
            for row in rows:
                row.setdefault("__snapshot_id", candidate.name)
            return rows, {}

    return [], {}


def _resolve_column(row: Mapping[str, Any], preferred: str, fallbacks: Sequence[str]) -> str | None:
    if preferred in row:
        return preferred
    for name in fallbacks:
        if name in row:
            return name
    return None


def _normalize_timestamp(raw: Any, *, end_of_day: bool = False) -> str | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, datetime):
        return parse(raw.isoformat(), end_of_day=end_of_day)
    if isinstance(raw, date):
        return parse(raw.isoformat(), end_of_day=end_of_day)
    text = str(raw).strip()
    if not text:
        return None
    try:
        return parse(text, end_of_day=end_of_day)
    except NoesisError:
        return None


def _evaluate_honesty_envelope(
    row: Mapping[str, Any],
    *,
    value: float,
    unit_from_schema: str | None,
    honesty_metadata: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Evaluate INV-05 statistical completeness: n, CI/variance, estimator/methodology, unit."""
    merged: dict[str, Any] = dict(row)
    if honesty_metadata:
        for k, v in honesty_metadata.items():
            if merged.get(k) in (None, ""):
                merged[k] = v

    flags: list[str] = []

    n_val = _as_float(
        merged.get("n") if merged.get("n") not in (None, "") else merged.get("sample_size", merged.get("sample"))
    )
    if n_val is None or n_val < 1:
        flags.append("missing_sample_size_n")

    low_val = _as_float(merged.get("low") if merged.get("low") not in (None, "") else merged.get("ci_low"))
    high_val = _as_float(merged.get("high") if merged.get("high") not in (None, "") else merged.get("ci_high"))
    level_val = _as_float(
        merged.get("level") if merged.get("level") not in (None, "") else merged.get("confidence_level")
    )
    variance_val = _as_float(merged.get("variance"))
    std_err_val = _as_float(
        merged.get("std_err")
        if merged.get("std_err") not in (None, "")
        else merged.get("se", merged.get("margin_of_error"))
    )

    has_valid_ci = (
        low_val is not None
        and high_val is not None
        and low_val <= value <= high_val
        and (level_val is None or 0.0 < level_val < 1.0)
    )
    has_valid_variance = (variance_val is not None and variance_val >= 0.0) or (
        std_err_val is not None and std_err_val >= 0.0
    )
    if not (has_valid_ci or has_valid_variance):
        flags.append("missing_interval_or_variance")
    elif low_val is not None and high_val is not None and level_val is not None and not (0.0 < level_val < 1.0):
        flags.append("invalid_confidence_level")

    estimator_raw = merged.get("estimator") or merged.get("methodology") or merged.get("method")
    estimator = str(estimator_raw).strip() if isinstance(estimator_raw, str) and estimator_raw.strip() else None
    if estimator is None:
        flags.append("missing_estimator_or_methodology")

    unit_raw = merged.get("unit") or merged.get("units") or unit_from_schema
    unit = str(unit_raw).strip() if isinstance(unit_raw, str) and unit_raw.strip() else None
    if unit is None:
        flags.append("missing_unit")

    return {
        "complete": not flags,
        "degraded_numeracy": bool(flags),
        "degraded_numeracy_flags": flags,
        "fields": {
            "n": n_val,
            "low": low_val,
            "high": high_val,
            "level": level_val,
            "variance": variance_val,
            "std_err": std_err_val,
            "estimator": estimator,
            "unit": unit,
        },
    }


def _matches_vintage(
    observed: float,
    claimed: float,
    tolerance: float,
    comparison: str,
    *,
    low: float | None = None,
    high: float | None = None,
) -> bool:
    room = tolerance + abs(claimed) * 1e-12
    if comparison == "equals":
        return abs(observed - claimed) <= room
    if comparison == "above":
        if low is not None:
            return low > claimed
        return observed > claimed + room
    if comparison == "below":
        if high is not None:
            return high < claimed
        return observed < claimed - room
    raise NoesisError("invalid_quantity", f"comparison must be one of {', '.join(quantities.COMPARISONS)}")


def _vintage_summary(
    row: Mapping[str, Any],
    *,
    released_at: str,
    value: float,
    honesty: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "snapshot_id": row.get("__snapshot_id"),
        "released_at": released_at,
        "value": value,
        "honesty_complete": bool(honesty.get("complete")),
        "missing_fields": list(honesty.get("degraded_numeracy_flags", ())),
    }


def verify_quantitative_claim(
    asset: str,
    series_id: str,
    period_start: str,
    claimed_value: str | int | float,
    claim_timestamp: str,
    *,
    metron_root: Path | str | None = None,
    snapshot_path: Path | str | None = None,
    comparison: Literal["equals", "above", "below"] = "equals",
    tolerance: float | None = None,
    claim: str | None = None,
    where: Mapping[str, Any] | None = None,
    value_column: str = "value",
    series_column: str = "series_id",
    period_column: str = "period_start",
    released_column: str = "released_at",
    honesty_metadata: Mapping[str, Any] | None = None,
    statistical: bool = True,
) -> dict[str, Any]:
    """Cross-check a numeric claim against bitemporal Metron snapshots (INV-04 + INV-05)."""
    if comparison not in quantities.COMPARISONS:
        raise NoesisError("invalid_quantity", f"comparison must be one of {', '.join(quantities.COMPARISONS)}")

    claimed_str = str(claimed_value)
    claimed_num, rounding_half = quantities.stated(claimed_str)
    tol = rounding_half if tolerance is None else float(tolerance)
    if tol < 0 or not math.isfinite(tol):
        raise NoesisError("invalid_quantity", "tolerance must be a non-negative finite number")

    claim_ts = parse(claim_timestamp, end_of_day=True)
    resolved_root = (
        Path(metron_root) if metron_root is not None else Path(os.environ.get("NOESIS_METRON_ROOT", "/srv/data/metron"))
    )
    resolved_snap = Path(snapshot_path) if snapshot_path is not None else None

    rows, units = _load_metron_rows(resolved_root, asset, snapshot_path=resolved_snap)

    # Filter rows matching (series_id, period_start) + optional extra where predicates
    matched_vintages: list[tuple[str, float, dict[str, Any]]] = []
    for row in rows:
        s_col = _resolve_column(row, series_column, ("series", "indicator", "metric"))
        p_col = _resolve_column(row, period_column, ("period", "date", "obs_date"))
        v_col = _resolve_column(row, value_column, ("val", "estimate", "growth", "share"))
        r_col = _resolve_column(row, released_column, ("recorded_at", "vintage_at", "published_at"))

        if s_col is not None and str(row.get(s_col)) != str(series_id):
            continue
        if s_col is None and series_id:
            continue
        if p_col is not None and str(row.get(p_col)) != str(period_start):
            continue
        if p_col is None and period_start:
            continue
        if where and any(str(row.get(k)) != str(v) for k, v in where.items()):
            continue

        val = _as_float(row.get(v_col)) if v_col is not None else None
        if val is None:
            continue

        rel_raw = row.get(r_col) if r_col is not None else row.get("__snapshot_recorded_at")
        rel_ts = _normalize_timestamp(rel_raw, end_of_day=False)
        if rel_ts is None:
            continue
        matched_vintages.append((rel_ts, val, row))

    matched_vintages.sort(key=lambda item: (item[0], str(item[2].get("__snapshot_id", ""))))

    # Bitemporal selection (INV-04):
    # - publication vintage: latest release with released_at <= claim_timestamp
    # - current vintage: latest release available across all vintages
    known_at_pub = [item for item in matched_vintages if item[0] <= claim_ts]
    pub_entry = known_at_pub[-1] if known_at_pub else None
    cur_entry = matched_vintages[-1] if matched_vintages else None

    unit_from_schema = units.get(value_column)

    pub_honesty = (
        _evaluate_honesty_envelope(
            pub_entry[2], value=pub_entry[1], unit_from_schema=unit_from_schema, honesty_metadata=honesty_metadata
        )
        if pub_entry is not None
        else None
    )
    cur_honesty = (
        _evaluate_honesty_envelope(
            cur_entry[2], value=cur_entry[1], unit_from_schema=unit_from_schema, honesty_metadata=honesty_metadata
        )
        if cur_entry is not None
        else None
    )

    if pub_entry is None or cur_entry is None or pub_honesty is None or cur_honesty is None:
        reason = (
            "no vintage was released on or before claim_timestamp (look-ahead excluded)"
            if cur_entry is not None
            else f"no matching Metron vintage rows found for asset={asset!r}, series_id={series_id!r}, period_start={period_start!r}"
        )
        return {
            "contract": CONTRACT,
            "claim": claim,
            "asset": asset,
            "series_id": series_id,
            "period_start": period_start,
            "claimed_value": claimed_num,
            "claim_timestamp": claim_ts,
            "comparison": comparison,
            "tolerance": tol,
            "verdict": "ABSTAIN",
            "classification": "abstain",
            "raw_vintage_classification": "abstain",
            "reason": reason,
            "degraded_numeracy": False,
            "degraded_numeracy_flags": [],
            "honesty_envelope": {
                "complete": False,
                "degraded_numeracy": False,
                "degraded_numeracy_flags": [],
                "fields": {},
            },
            "vintage_at_publication": None,
            "current_vintage": (
                _vintage_summary(cur_entry[2], released_at=cur_entry[0], value=cur_entry[1], honesty=cur_honesty)
                if cur_entry is not None and cur_honesty is not None
                else None
            ),
            "was_revised": False,
            "revision_delta": None,
        }

    pub_ts, pub_val, pub_row = pub_entry
    cur_ts, cur_val, cur_row = cur_entry

    matches_pub = _matches_vintage(
        pub_val,
        claimed_num,
        tol,
        comparison,
        low=pub_honesty["fields"]["low"],
        high=pub_honesty["fields"]["high"],
    )
    matches_cur = _matches_vintage(
        cur_val,
        claimed_num,
        tol,
        comparison,
        low=cur_honesty["fields"]["low"],
        high=cur_honesty["fields"]["high"],
    )

    raw_classification: Classification
    if matches_pub and matches_cur:
        raw_classification = "supported_current"
    elif matches_pub and not matches_cur:
        raw_classification = "true_at_vintage_later_revised"
    else:
        raw_classification = "false_at_publication"

    # Combine honesty flags from publication & current vintages (primary gate is current + pub completeness)
    combined_flags = sorted(set(pub_honesty["degraded_numeracy_flags"]) | set(cur_honesty["degraded_numeracy_flags"]))
    degraded = bool(statistical and combined_flags)

    classification: Classification
    verdict: Verdict
    if degraded:
        if raw_classification == "supported_current":
            classification = "abstain"
            verdict = "ABSTAIN"
            reason = (
                "degraded_numeracy: claim matches point estimate but cannot upgrade to SUPPORTED "
                f"due to incomplete honesty_envelope ({', '.join(combined_flags)})"
            )
        elif raw_classification == "true_at_vintage_later_revised":
            classification = "true_at_vintage_later_revised"
            verdict = "ABSTAIN"
            reason = (
                "claim matched publication vintage and diverged after revision; "
                f"degraded_numeracy ({', '.join(combined_flags)})"
            )
        else:
            classification = "false_at_publication"
            verdict = "REFUTED"
            reason = (
                "claim diverged from the vintage already known at publication; "
                f"degraded_numeracy ({', '.join(combined_flags)})"
            )
    else:
        classification = raw_classification
        if classification == "supported_current":
            verdict = "SUPPORTED"
            reason = "claim matches both publication vintage and current vintage with complete honesty_envelope"
        elif classification == "true_at_vintage_later_revised":
            verdict = "ABSTAIN"
            reason = "claim was true under the vintage known at publication but diverged after subsequent revision"
        else:
            verdict = "REFUTED"
            reason = "claim diverged from the vintage known at publication"

    return {
        "contract": CONTRACT,
        "claim": claim,
        "asset": asset,
        "series_id": series_id,
        "period_start": period_start,
        "claimed_value": claimed_num,
        "claim_timestamp": claim_ts,
        "comparison": comparison,
        "tolerance": tol,
        "verdict": verdict,
        "classification": classification,
        "raw_vintage_classification": raw_classification,
        "reason": reason,
        "degraded_numeracy": degraded,
        "degraded_numeracy_flags": combined_flags if statistical else [],
        "honesty_envelope": {
            "complete": not combined_flags,
            "degraded_numeracy": degraded,
            "degraded_numeracy_flags": combined_flags if statistical else [],
            "fields": cur_honesty["fields"],
        },
        "vintage_at_publication": _vintage_summary(pub_row, released_at=pub_ts, value=pub_val, honesty=pub_honesty),
        "current_vintage": _vintage_summary(cur_row, released_at=cur_ts, value=cur_val, honesty=cur_honesty),
        "was_revised": pub_ts != cur_ts or pub_val != cur_val,
        "revision_delta": round(cur_val - pub_val, 12),
    }

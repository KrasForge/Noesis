"""Tests for bitemporal Metron vintage claim verifier (NOESIS-3202 / #3020)."""

from __future__ import annotations

import asyncio
import csv
import json
from pathlib import Path

from fastmcp import Client
from support import publish

from noesis.mcp.server import build
from noesis.verifier import verify_quantitative_claim

MACRO_VINTAGES_SQL = """
SELECT * FROM (VALUES
  ('ea_unemp', '2024-03-01', TIMESTAMP '2024-04-30', 6.5, 6.2, 6.8, 0.95, 120000, 'ILO LFS seasonally adjusted', 'percent'),
  ('ea_unemp', '2024-03-01', TIMESTAMP '2024-09-30', 6.1, 5.9, 6.3, 0.95, 125000, 'ILO LFS seasonally adjusted', 'percent'),
  ('ea_cpi',   '2024-06-01', TIMESTAMP '2024-07-15', 2.5, 2.4, 2.6, 0.95, 85000,  'HICP Laspeyres index',        'percent'),
  ('ea_cpi',   '2024-06-01', TIMESTAMP '2024-10-15', 2.5, 2.4, 2.6, 0.95, 86000,  'HICP Laspeyres index',        'percent'),
  ('bare_gdp', '2024-03-01', TIMESTAMP '2024-05-01', 1.2, NULL, NULL, NULL, NULL, NULL,                          NULL)
) t(series_id, period_start, released_at, value, low, high, level, n, estimator, unit)
"""


def test_bitemporal_classifications_parquet_metron_gold(tmp_path: Path) -> None:
    metron = tmp_path / "metron"
    publish(metron, "macro_vintages", MACRO_VINTAGES_SQL, "2024-10-20T00:00:00")

    # 1. supported_current: matches both publication vintage and current vintage, complete honesty envelope
    supported = verify_quantitative_claim(
        "macro_vintages",
        "ea_cpi",
        "2024-06-01",
        "2.5",
        "2024-08-01",
        metron_root=metron,
    )
    assert supported["classification"] == "supported_current"
    assert supported["verdict"] == "SUPPORTED"
    assert supported["degraded_numeracy"] is False
    assert supported["honesty_envelope"]["complete"] is True

    # 2. true_at_vintage_later_revised: 6.5 matched the 2024-04-30 release known on 2024-05-15,
    #    but diverged from the later 2024-09-30 revision (6.1)
    revised = verify_quantitative_claim(
        "macro_vintages",
        "ea_unemp",
        "2024-03-01",
        "6.5",
        "2024-05-15",
        metron_root=metron,
    )
    assert revised["classification"] == "true_at_vintage_later_revised"
    assert revised["verdict"] == "ABSTAIN"
    assert revised["was_revised"] is True
    assert revised["vintage_at_publication"]["value"] == 6.5
    assert revised["current_vintage"]["value"] == 6.1
    assert revised["revision_delta"] == -0.4

    # 3. false_at_publication: 6.1 was NOT released yet on 2024-05-15 (look-ahead excluded!),
    #    and 7.9 was wrong even at publication vintage
    wrong = verify_quantitative_claim(
        "macro_vintages",
        "ea_unemp",
        "2024-03-01",
        "7.9",
        "2024-05-15",
        metron_root=metron,
    )
    assert wrong["classification"] == "false_at_publication"
    assert wrong["verdict"] == "REFUTED"

    # Look-ahead contamination test: claiming the future revised figure (6.1) before it was released
    lookahead = verify_quantitative_claim(
        "macro_vintages",
        "ea_unemp",
        "2024-03-01",
        "6.1",
        "2024-05-15",
        metron_root=metron,
    )
    assert lookahead["classification"] == "false_at_publication"
    assert lookahead["verdict"] == "REFUTED"

    # 4. abstain: claim timestamp before ANY release existed for that series/period
    too_early = verify_quantitative_claim(
        "macro_vintages",
        "ea_unemp",
        "2024-03-01",
        "6.5",
        "2024-04-01",
        metron_root=metron,
    )
    assert too_early["classification"] == "abstain"
    assert too_early["verdict"] == "ABSTAIN"
    assert too_early["vintage_at_publication"] is None
    assert too_early["current_vintage"]["value"] == 6.1

    # 5. abstain: missing series
    missing = verify_quantitative_claim(
        "macro_vintages",
        "unknown_series",
        "2024-03-01",
        "1.0",
        "2024-08-01",
        metron_root=metron,
    )
    assert missing["classification"] == "abstain"
    assert missing["verdict"] == "ABSTAIN"


def test_inv05_honesty_envelope_blocks_supported_upgrade(tmp_path: Path) -> None:
    metron = tmp_path / "metron"
    publish(metron, "macro_vintages", MACRO_VINTAGES_SQL, "2024-10-20T00:00:00")

    # bare_gdp matches point estimate 1.2 exactly, but lacks n, CI/variance, estimator, and unit!
    bare = verify_quantitative_claim(
        "macro_vintages",
        "bare_gdp",
        "2024-03-01",
        "1.2",
        "2024-06-01",
        metron_root=metron,
    )
    assert bare["degraded_numeracy"] is True
    assert set(bare["degraded_numeracy_flags"]) == {
        "missing_sample_size_n",
        "missing_interval_or_variance",
        "missing_estimator_or_methodology",
        "missing_unit",
    }
    assert bare["verdict"] == "ABSTAIN"
    assert bare["classification"] == "abstain"
    assert bare["raw_vintage_classification"] == "supported_current"

    # Providing full honesty_metadata upgrades the same claim to SUPPORTED
    upgraded = verify_quantitative_claim(
        "macro_vintages",
        "bare_gdp",
        "2024-03-01",
        "1.2",
        "2024-06-01",
        metron_root=metron,
        honesty_metadata={
            "n": 4500,
            "variance": 0.04,
            "methodology": "chained-volume national accounts",
            "unit": "percent_yoy",
        },
    )
    assert upgraded["degraded_numeracy"] is False
    assert upgraded["verdict"] == "SUPPORTED"
    assert upgraded["classification"] == "supported_current"


def test_json_and_csv_snapshot_fixtures(tmp_path: Path) -> None:
    metron = tmp_path / "metron"
    metron.mkdir()

    # JSON snapshot fixture
    (metron / "tvl_series.json").write_text(
        json.dumps(
            [
                {
                    "series_id": "proto_tvl",
                    "period_start": "2025-01-01",
                    "released_at": "2025-01-05T00:00:00Z",
                    "value": 100.0,
                    "std_err": 1.5,
                    "n": 500,
                    "estimator": "onchain-block-snapshot",
                    "unit": "USD_millions",
                },
                {
                    "series_id": "proto_tvl",
                    "period_start": "2025-01-01",
                    "released_at": "2025-02-01T00:00:00Z",
                    "value": 92.0,
                    "std_err": 1.2,
                    "n": 500,
                    "estimator": "onchain-block-snapshot",
                    "unit": "USD_millions",
                },
            ]
        ),
        encoding="utf-8",
    )
    res_json = verify_quantitative_claim(
        "tvl_series", "proto_tvl", "2025-01-01", 100.0, "2025-01-10", metron_root=metron
    )
    assert res_json["classification"] == "true_at_vintage_later_revised"
    assert res_json["verdict"] == "ABSTAIN"

    # CSV snapshot fixture
    csv_path = metron / "cpi_csv.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["series_id", "period_start", "released_at", "value", "ci_low", "ci_high", "level", "n", "estimator", "unit"],
        )
        writer.writeheader()
        writer.writerow(
            {
                "series_id": "de_cpi",
                "period_start": "2025-02-01",
                "released_at": "2025-03-01T08:00:00Z",
                "value": "2.3",
                "ci_low": "2.2",
                "ci_high": "2.4",
                "level": "0.95",
                "n": "40000",
                "estimator": "Destatis VPI",
                "unit": "percent",
            }
        )
    res_csv = verify_quantitative_claim(
        "cpi_csv", "de_cpi", "2025-02-01", "2.3", "2025-03-10", metron_root=metron
    )
    assert res_csv["classification"] == "supported_current"
    assert res_csv["verdict"] == "SUPPORTED"


def test_verify_quantitative_claim_over_mcp(service, tmp_path: Path) -> None:
    publish(service.settings.metron, "macro_vintages", MACRO_VINTAGES_SQL, "2024-10-20T00:00:00")

    async def work() -> None:
        async with Client(build(service, background=False)) as client:
            res = (
                await client.call_tool(
                    "verify_quantitative_claim",
                    {
                        "asset": "macro_vintages",
                        "series_id": "ea_unemp",
                        "period_start": "2024-03-01",
                        "claimed_value": "6.5",
                        "claim_timestamp": "2024-05-15",
                    },
                )
            ).data
            assert res["classification"] == "true_at_vintage_later_revised"
            assert res["verdict"] == "ABSTAIN"

    asyncio.run(work())

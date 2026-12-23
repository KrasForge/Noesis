"""A small world to test in: the demo pack, a lakehouse as Metron leaves it, a frozen area, and an empty warehouse."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import duckdb

from noesis.federation import cold
from noesis.kb.store import Document
from noesis.service import Service
from noesis.settings import Settings

PACKS = Path(__file__).parents[1] / "fixtures" / "demo_pack"
CLAIM = "Acme acquired Beta in 2024."
SURVEY = """SELECT * FROM (VALUES ('north', 2023, DATE '2023-12-31', 41.5, 39.0, 44.0, 1200),
  ('north', 2024, DATE '2024-12-31', 43.2, 41.0, 45.4, 1300), ('south', 2024, DATE '2024-12-31', 30.1, 28.0, 32.2, 900))
  t(region, year, year_end, share, ci_low, ci_high, sample)"""
VINTAGES = """SELECT * FROM (VALUES ('2024-Q1', TIMESTAMP '2024-05-01', 1.0), ('2024-Q1', TIMESTAMP '2024-08-01', 1.4),
  ('2024-Q2', TIMESTAMP '2024-08-01', 0.7)) t(period, released_at, growth)"""
CLUSTERS = """SELECT * FROM (VALUES ('F1', 'F1', 2), ('F2', 'F1', 2), ('F3', 'F3', 1), ('F4', 'F4', 1))
  t(record_key, cluster_id, cluster_size)"""
REVIEW = """SELECT * FROM (VALUES ('F3', 'F4', 0.71, '{"name:token_set": 0.71}'), ('F1', 'F4', 0.62, '{"name:token_set": 0.62}'))
  t(left_key, right_key, score, evidence)"""


def publish(root: Path, asset: str, sql: str, at: str = "2025-01-02T03:04:05") -> str:
    """What Metron does when it publishes a snapshot."""
    data = hashlib.sha256((sql + at).encode()).hexdigest()
    name = f"{at.replace('-', '').replace(':', '')}-{data[:12]}"
    directory = root / asset / "snapshots" / name
    directory.mkdir(parents=True)
    file = directory / "data.parquet"
    duckdb.sql(f"COPY ({sql}) TO '{file}' (FORMAT parquet)")
    rows, columns = duckdb.sql(f"SELECT count(*) FROM '{file}'").fetchone()[0], duckdb.sql(f"DESCRIBE FROM '{file}'").fetchall()
    digest = hashlib.sha256(file.read_bytes()).hexdigest()
    (directory / "receipt.json").write_text(json.dumps({"asset": asset, "data_sha256": data, "files": {"data.parquet": digest}}))
    path = root / asset / "current_manifest.json"
    history = json.loads(path.read_text())["history"] if path.exists() else []
    history.append({"snapshot_id": name, "recorded_at": at, "rows": rows, "data_sha256": data,
                    "schema": {"version": 1, "columns": [{"name": c[0], "type": "text"} for c in columns]}})
    path.write_text(json.dumps({"contract": "metron-manifest-v1", "asset": asset, "current": name,
                                "data": f"snapshots/{name}/data.parquet", "history": history}))
    return name


def world(tmp_path: Path, **settings: Any) -> Service:
    metron, frozen = tmp_path / "metron", tmp_path / "cold"
    shutil.copytree(PACKS, tmp_path / "packs")
    publish(metron, "survey", SURVEY)
    publish(metron, "vintages", VINTAGES)
    publish(metron, "demo_same_firms_clusters", CLUSTERS)
    publish(metron, "demo_same_firms_review", REVIEW)
    with duckdb.connect(str(tmp_path / "old.duckdb")) as db:
        db.execute("CREATE TABLE vessels AS SELECT 'V' || i AS vessel_id, 'Boat ' || i AS name, i * 1.5 AS tonnes FROM range(7) t(i)")
    cold.export(tmp_path / "old.duckdb", "fisheries", ["vessels"], frozen)
    return Service(Settings(tmp_path / "home", tmp_path / "packs", metron, frozen, memory="512MB", threads=2, **{"areas": "all"} | settings))


def article(number: int, text: str, **more: Any) -> Document:
    """A story of a paper of its own."""
    return Document(**{"text": text, "source_key": f"paper{number}", "title": f"Story {number}", "publisher": f"Paper {number}",
                       "url": f"https://paper{number}.example/story", "valid_at": "2024-06-01"} | more)


REPORTS = ("The takeover is done. Acme acquired Beta in 2024. Our reporter saw the signed contract in the land registry.",
           "Staff were told on Monday morning. In 2024 Acme acquired Beta. Two members of the works council confirmed it to us.")


def two_reports(service: Service) -> list[Any]:
    return [service.warehouse.ingest(article(n, text)) for n, text in enumerate(REPORTS, 1)]

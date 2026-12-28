"""Settings, all from ``NOESIS_*`` environment variables. The profiles are in deploy/engine/.env.*."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .errors import NoesisError

_MEMORY = re.compile(r"[1-9][0-9]*(MB|GB)")


@dataclass(frozen=True)
class Settings:
    home: Path
    packs: Path
    metron: Path
    cold: Path
    memory: str = "2GB"
    threads: int = 3
    min_origins: int = 2
    tick_seconds: float = 30.0
    host: str = "127.0.0.1"
    port: int = 8100
    areas: str = ""  # NOESIS_AREAS, comma-separated active area ids or "all"
    tls_cert: Path | None = None
    tls_key: Path | None = None
    tls_client_ca: Path | None = None
    health_port: int | None = None
    publish_gate_key: Path | None = None  # Ed25519, PEM: what Praxis trusts the receipts of the career gate by

    @property
    def warehouse(self) -> Path:
        return self.home / "local_warehouse.duckdb"

    @property
    def control(self) -> Path:
        return self.home / "control_state.sqlite"

    @property
    def artifacts(self) -> Path:
        return self.home / "artifacts"

    @property
    def kbs(self) -> Path:
        return self.home / "kbs"

    @property
    def airgap_registry(self) -> Path:
        return self.home / "custody" / "engagement_airgap_registry.duckdb"

    @property
    def airgap_bloom(self) -> Path:
        return self.home / "custody" / "engagement_airgap.bloom"

    @classmethod
    def load(cls, environment: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if environment is None else environment

        def text(name: str, default: str) -> str:
            return env.get(f"NOESIS_{name}", "").strip() or default

        def number(name: str, default: str, least: float) -> float:
            try:
                value = float(text(name, default))
            except ValueError:
                value = float("nan")
            if not least <= value < float("inf"):
                raise NoesisError("invalid_setting", f"NOESIS_{name} is a number of at least {least:g}")
            return value

        def optional_path(name: str) -> Path | None:
            raw = env.get(f"NOESIS_{name}", "").strip()
            return Path(raw).expanduser() if raw else None

        def optional_port(name: str) -> int | None:
            raw = env.get(f"NOESIS_{name}", "").strip()
            if not raw:
                return None
            try:
                value = int(raw)
            except ValueError:
                value = 0
            if not 1 <= value <= 65535:
                raise NoesisError("invalid_setting", f"NOESIS_{name} is a TCP port between 1 and 65535")
            return value

        memory = text("DUCKDB_MEM", "2GB").upper()
        if not _MEMORY.fullmatch(memory):
            raise NoesisError("invalid_setting", "NOESIS_DUCKDB_MEM is a size like 2GB or 512MB")
        return cls(
            home=Path(text("HOME", "data/engine")).expanduser(),
            packs=Path(text("PACKS_ROOT", "/srv/packs")).expanduser(),
            metron=Path(text("METRON_ROOT", "/srv/data/metron")).expanduser(),
            cold=Path(text("COLD_ROOT", "/srv/data/cold")).expanduser(),
            memory=memory,
            threads=int(number("DUCKDB_THREADS", "3", 1)),
            min_origins=int(number("MIN_ORIGINS", "2", 1)),
            tick_seconds=number("TICK_SECONDS", "30", 0.05),
            host=text("MCP_HOST", "127.0.0.1"),
            port=int(number("MCP_PORT", "8100", 1)),
            areas=text("AREAS", ""),
            tls_cert=optional_path("TLS_CERT"),
            tls_key=optional_path("TLS_KEY"),
            tls_client_ca=optional_path("TLS_CLIENT_CA"),
            health_port=optional_port("HEALTH_PORT"),
            publish_gate_key=optional_path("PUBLISH_GATE_KEY"),
        )

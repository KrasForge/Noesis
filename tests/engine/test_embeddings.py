"""Tests for the v2.1 `:8100` cutover and `noesis-embeddings-v1` endpoint."""

from __future__ import annotations

import base64
import json
import math
import os
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from support import world

from noesis import embeddings
from noesis.mcp import auth
from noesis.settings import Settings


def _decode(encoded: str) -> list[float]:
    raw = base64.b64decode(encoded)
    return list(struct.unpack(f"<{len(raw) // 4}f", raw))


def test_default_port_is_8100(monkeypatch):
    monkeypatch.delenv("NOESIS_MCP_PORT", raising=False)
    assert Settings.load({}).port == 8100


def test_hashing_embeddings_are_unit_length_and_ordered(monkeypatch):
    monkeypatch.setenv("NOESIS_EMBEDDINGS_API_PROVIDER", "hashing")
    monkeypatch.delenv("NOESIS_EMBEDDINGS_API_MODEL", raising=False)
    answer = embeddings.embed_texts(["the train is late", "bread", "the train is late"])
    assert (answer["contract"], answer["kind"], answer["model"]) == ("noesis-embeddings-v1", "lexical", "hashing")
    first, second, third = (_decode(vector) for vector in answer["vectors"])
    assert len(first) == answer["dimensions"] == embeddings.HASHING_DIMENSIONS
    assert math.sqrt(sum(v * v for v in first)) == pytest.approx(1.0, abs=1e-6)
    assert first == third and first != second


def test_non_local_embedding_provider_is_refused(monkeypatch):
    monkeypatch.setenv("NOESIS_EMBEDDINGS_API_PROVIDER", "openai")
    with pytest.raises(embeddings.EmbeddingError) as error:
        embeddings.embed_texts(["hello"])
    assert (error.value.status, error.value.detail["code"]) == (503, "embeddings_provider_not_local")


def test_unavailable_semantic_model_returns_503(monkeypatch):
    monkeypatch.setenv("NOESIS_EMBEDDINGS_API_PROVIDER", "local")
    monkeypatch.setattr(embeddings, "_loaded", None)

    def broken(_: str) -> object:
        raise OSError("no model files")

    monkeypatch.setattr(embeddings, "_load_sentence_transformer", broken)
    with pytest.raises(embeddings.EmbeddingError) as error:
        embeddings.embed_texts(["hello"])
    assert (error.value.status, error.value.detail["code"]) == (503, "embeddings_unavailable")


def test_embeddings_http_route_enforces_scope_and_limits(tmp_path):
    world(tmp_path).close()
    tokens = tmp_path / "tokens.json"
    tokens.write_text(
        json.dumps(
            {
                "reader-0123456789abcdef": {"client_id": "techne", "scopes": [auth.READ]},
                "modulo-0123456789abcdef": {"client_id": "modulo", "scopes": [auth.READ, auth.EMBEDDINGS]},
            }
        )
    )
    tokens.chmod(0o600)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {
        **os.environ,
        "PYTHONPATH": str(Path(auth.__file__).parents[2]),
        "NOESIS_HOME": str(tmp_path / "home"),
        "NOESIS_PACKS_ROOT": str(tmp_path / "packs"),
        "NOESIS_METRON_ROOT": str(tmp_path / "metron"),
        "NOESIS_COLD_ROOT": str(tmp_path / "cold"),
        "NOESIS_AREAS": "all",
        "NOESIS_DUCKDB_MEM": "512MB",
        "NOESIS_MCP_PORT": str(port),
        "NOESIS_EMBEDDINGS_API_PROVIDER": "hashing",
        auth.FILE: str(tokens),
    }
    server = subprocess.Popen([sys.executable, "-m", "noesis", "serve", "--transport", "http"], env=env, stderr=subprocess.PIPE)
    url = f"http://127.0.0.1:{port}"

    def post(body: dict[str, object], headers: dict[str, str] | None = None) -> tuple[int, dict[str, object]]:
        req = urllib.request.Request(
            f"{url}/api/v1/embeddings",
            json.dumps(body).encode("utf-8"),
            {"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    try:
        for _ in range(150):
            try:
                urllib.request.urlopen(f"{url}/health", timeout=1).close()
                break
            except OSError:
                assert server.poll() is None, server.stderr.read().decode()
                time.sleep(0.1)

        # Missing token and token without embeddings:create both fail closed with 403.
        assert post({"texts": ["hello"]})[0] == 403
        assert post({"texts": ["hello"]}, {"Authorization": "Bearer reader-0123456789abcdef"})[0] == 403

        # Valid token succeeds via Bearer or X-API-Key.
        status, payload = post(
            {"texts": ["Der Zug ist verspätet", "The train is late"]},
            {"Authorization": "Bearer modulo-0123456789abcdef"},
        )
        assert status == 200 and payload["contract"] == "noesis-embeddings-v1" and payload["kind"] == "lexical"
        assert len(payload["vectors"]) == 2
        status_key, _ = post({"texts": ["ok"]}, {"X-API-Key": "modulo-0123456789abcdef"})
        assert status_key == 200

        # Request limits are enforced with 422.
        for bad in ([], ["a"] * 401, ["a" * 2001]):
            assert post({"texts": bad}, {"Authorization": "Bearer modulo-0123456789abcdef"})[0] == 422
    finally:
        server.terminate()
        assert server.wait(20) in (0, -15, 143)

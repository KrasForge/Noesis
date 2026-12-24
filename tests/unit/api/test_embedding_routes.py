"""POST /api/v1/embeddings: vectors for texts of other systems, made in this process."""

from __future__ import annotations

import base64

import numpy as np
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from src.api.routes import embedding_routes


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("NOESIS_EMBEDDINGS_API_PROVIDER", "hashing")
    monkeypatch.delenv("NOESIS_EMBEDDINGS_API_MODEL", raising=False)
    monkeypatch.setattr(embedding_routes, "_loaded", None)
    app = FastAPI()
    permissions = {"value": ["embeddings:create"]}

    @app.middleware("http")
    async def api_key(request: Request, call_next):
        if permissions["value"] is not None:  # what the API-key authentication middleware sets
            request.state.api_key_auth = True
            request.state.api_key_permissions = permissions["value"]
        return await call_next(request)
    app.include_router(embedding_routes.router)
    test_client = TestClient(app)
    test_client.permissions = permissions
    return test_client


def test_vectors_have_length_one_and_the_order_of_the_texts(client):
    answer = client.post("/api/v1/embeddings", json={"texts": ["the train is late", "bread", "the train is late"]}).json()
    assert (answer["contract"], answer["kind"], answer["model"]) == ("noesis-embeddings-v1", "lexical", "hashing")
    first, second, third = (np.frombuffer(base64.b64decode(v), "<f4") for v in answer["vectors"])
    assert len(first) == answer["dimensions"]
    assert np.linalg.norm(first) == pytest.approx(1, abs=1e-6)
    assert np.array_equal(first, third) and not np.array_equal(first, second)


@pytest.mark.parametrize("permissions", [None, [], ["kb:read:*"]])
def test_needs_the_permission(client, permissions):
    client.permissions["value"] = permissions
    assert client.post("/api/v1/embeddings", json={"texts": ["a"]}).status_code == 403


@pytest.mark.parametrize("texts", [[], ["a"] * 401, ["a" * 2001], "a"])
def test_limits(client, texts):
    assert client.post("/api/v1/embeddings", json={"texts": texts}).status_code == 422


def test_private_text_never_goes_to_another_company(client, monkeypatch):
    monkeypatch.setenv("NOESIS_EMBEDDINGS_API_PROVIDER", "openai")
    answer = client.post("/api/v1/embeddings", json={"texts": ["a"]})
    assert (answer.status_code, answer.json()["detail"]["code"]) == (503, "embeddings_provider_not_local")


def test_a_model_that_cannot_be_loaded(client, monkeypatch):
    def broken(*_, **__):
        raise OSError("no model files")
    monkeypatch.setattr("services.embeddings.provider.EmbeddingProvider", broken)
    answer = client.post("/api/v1/embeddings", json={"texts": ["a"]})
    assert (answer.status_code, answer.json()["detail"]["code"]) == (503, "embeddings_unavailable")


def test_the_server_has_the_route_and_wants_a_key():
    from src.api.app import check_all_imports, include_core_routers

    check_all_imports()
    app = FastAPI()
    include_core_routers(app)
    assert TestClient(app).post("/api/v1/embeddings", json={"texts": ["a"]}).status_code == 403

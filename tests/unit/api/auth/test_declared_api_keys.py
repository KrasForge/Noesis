"""Keys an operator declares, and verification from many threads at once."""

from concurrent.futures import ThreadPoolExecutor

import duckdb
import pytest

pytest.importorskip("bcrypt")
from src.api.auth import local_api_keys as keys

OLD, NEW, OTHER = ("nn_" + letter * 40 for letter in "abc")


@pytest.fixture(autouse=True)
def store(monkeypatch):
    conn = duckdb.connect(":memory:")
    monkeypatch.setattr("src.database.local_analytics_connector.get_shared_connection", lambda: conn)
    return conn


def test_declared_keys_are_active_rotated_and_not_stored(store):
    entry = {"name": "praxis", "permissions": ["documents:ingest"]}
    keys.declare_api_keys({OLD: entry})
    first = keys.verify_api_key(OLD)
    assert first["permissions"] == ["documents:ingest"]
    keys.declare_api_keys({OLD: {**entry, "permissions": ["kb:read:*"]}})
    assert keys.verify_api_key(OLD) == {**first, "permissions": ["kb:read:*"]}
    keys.declare_api_keys({NEW: entry})
    assert keys.verify_api_key(OLD) is None and keys.verify_api_key(NEW)["name"] == "praxis"
    assert OLD not in str(store.execute("SELECT * FROM local_api_keys").fetchall())
    for bad in ({"short": entry}, {OLD: {"name": "", "permissions": []}}, {OLD: entry, NEW: entry}):
        with pytest.raises(ValueError):
            keys.declare_api_keys(bad)


def test_many_requests_at_once_get_their_own_answer():
    keys.declare_api_keys({OLD: {"name": "one", "permissions": ["kb:read:one"]},
                           OTHER: {"name": "two", "permissions": ["kb:read:two"]}})
    with ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(keys.verify_api_key, [OLD, OTHER] * 6))
    assert [a and a["name"] for a in answers] == ["one", "two"] * 6


def test_a_declared_key_is_limited_as_a_service_not_as_an_anonymous_visitor():
    fastapi = pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from src.api.auth.api_key_middleware import APIKeyAuthMiddleware
    from src.api.middleware.rate_limit_middleware import RateLimitMiddleware

    keys.declare_api_keys({OLD: {"name": "praxis", "permissions": ["kb:read:*"]}})
    person = keys.create_api_key("person", permissions=["kb:read:*"])["raw_key"]
    app = fastapi.FastAPI()
    app.add_api_route("/x", lambda: {})
    app.add_api_route("/metrics", lambda: {})
    app.add_middleware(RateLimitMiddleware)

    @app.middleware("http")
    async def role_check(request, call_next):  # it runs in between and leaves this for an API key
        request.state.user = {"sub": "api-key", "auth": "api_key"}
        return await call_next(request)

    app.add_middleware(APIKeyAuthMiddleware)      # added last, so it runs first, as in src/api/app.py
    client = TestClient(app)

    def statuses(key):
        return {client.get("/x", headers={"Authorization": f"Bearer {key}"}).status_code for _ in range(25)}
    assert statuses(OLD) == {200}
    assert statuses(person) == {200, 429}
    assert statuses("nn_" + "z" * 40) == {401}
    assert {client.get("/metrics").status_code for _ in range(150)} == {200}

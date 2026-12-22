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

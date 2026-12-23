"""The role check on the real application: who gets past it, for every route it serves.

The handlers never run: a request that would reach one is answered with 299 instead. The
measurement runs in a process of its own, because other test modules replace parts of the
application with mocks.
"""

import asyncio
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
from unittest import mock

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from src.api.rbac import rbac_middleware
from src.api.rbac.rbac_middleware import PUBLIC_PATHS, EnhancedRBACMiddleware

REFUSED = {401, 403}
ROOT = pathlib.Path(__file__).resolve().parents[2]


def measure():
    """{"METHOD /path": {caller: status}} and the order in which the middlewares run."""
    from src.api.app import app
    from src.api.auth.jwt_auth import auth_handler

    async def stop(*_args, **_kwargs):
        raise HTTPException(299, "reached")

    order = [m.cls.__name__ for m in app.user_middleware]
    # Their limits would answer before the check that is tested here.
    app.user_middleware = [m for m in app.user_middleware if not re.search("RateLimit|WAF", m.cls.__name__)]
    client = TestClient(app, raise_server_exceptions=False)
    callers = {"anonymous": {}}
    for role in ("free", "admin", "no-such-role"):
        callers[role] = {"Authorization": "Bearer " + auth_handler.create_access_token({"sub": "u1", "role": role})}
    result = {}
    with mock.patch("fastapi.routing.run_endpoint_function", stop):
        for path, methods in app.openapi()["paths"].items():
            for method in {"get", "post", "put", "patch", "delete"} & set(methods):
                body = {} if method in ("get", "delete") else {"json": {}}
                url = re.sub(r"\{[^}]+\}", "1", path)
                result[f"{method.upper()} {path}"] = {
                    who: client.request(method, url, headers=headers, **body).status_code for who, headers in callers.items()}
    return {"order": order, "status": result}


@pytest.fixture(scope="module")
def measured(tmp_path_factory):
    folder = tmp_path_factory.mktemp("rbac")
    env = {**os.environ, "NEURONEWS_DEV_MODE": "false", "NOESIS_DEV_MODE": "false", "NOESIS_MCP_HOST": "off",
           "NOESIS_DB_PATH": str(folder / "w.duckdb"), "NEURONEWS_DB_PATH": str(folder / "w.duckdb"),
           "JWT_SECRET_KEY": "test-" * 8, "API_KEY_SALT": "test-" * 8, "PYTHONPATH": str(ROOT)}
    for name in ("NOESIS_PUBLIC_PATHS", "TESTING", "PYTEST_CURRENT_TEST"):  # with TESTING the application is an empty shell
        env.pop(name, None)
    run = subprocess.run([sys.executable, __file__, str(folder / "out.json")], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stderr[-3000:]
    return json.loads((folder / "out.json").read_text())


def test_the_api_key_is_known_before_the_role_check(measured):
    assert measured["order"].index("APIKeyAuthMiddleware") < measured["order"].index("EnhancedRBACMiddleware")


def test_without_credentials_only_public_paths_answer(measured):
    assert len(measured["status"]) > 150  # the real application, not an empty one
    reached = {op.split(" ", 1)[1] for op, status in measured["status"].items() if status["anonymous"] not in REFUSED}
    assert reached - set(PUBLIC_PATHS) == set()
    assert {"/", "/health", "/auth/login"} <= reached


@pytest.mark.parametrize("operation", [
    "DELETE /documents/{document_id}", "DELETE /api/v1/documents/{document_id}", "DELETE /api/v1/packs/{name}",
    "POST /documents/ingest", "POST /api/v1/packs/install", "POST /api/keys/admin/cleanup",
])
def test_only_admins_change_what_everybody_uses(measured, operation):
    assert measured["status"][operation]["free"] == 403
    assert measured["status"][operation]["admin"] not in REFUSED


def test_a_login_opens_ordinary_routes(measured):
    assert measured["status"]["GET /documents"]["free"] not in REFUSED
    assert measured["status"]["GET /documents"]["no-such-role"] == 403


def small_app(**state):
    """RBAC alone, behind a stand-in for the API key check."""
    app = FastAPI()
    for path in ("/documents", "/documents/ingest", "/documents/{id}", "/api/v1/kb/brief", "/api/v1/kb/briefing"):
        app.api_route(path, methods=["GET", "POST", "DELETE"])(lambda: "ok")
    app.add_middleware(EnhancedRBACMiddleware)

    @app.middleware("http")
    async def key(request, call_next):
        for name, value in state.items():
            setattr(request.state, name, value)
        return await call_next(request)

    return TestClient(app)


def test_an_api_key_reads_and_ingests_but_never_administers():
    client = small_app(api_key_auth=True, api_key_id="k1", user_id="praxis", api_key_permissions=["documents:ingest"])
    assert client.get("/documents").status_code == 200
    assert client.post("/documents/ingest").status_code == 200  # the route checks the key's permission
    assert client.delete("/documents/d1").status_code == 403


@pytest.mark.parametrize(("state", "expected"), [
    ({"user": {"sub": "u1", "role": "free"}}, "u1"),
    ({"user": {"sub": "u2", "role": "free"}}, "u2"),  # users do not share one limit
    ({"user": {"sub": "praxis", "auth": "api_key"}, "api_key_auth": True}, hashlib.md5(b"nn_k").hexdigest()[:12]),
])
def test_the_rate_limiter_tells_callers_apart(state, expected):
    from src.api.middleware.rate_limit_middleware import RateLimitConfig, RateLimitMiddleware

    limiter = RateLimitMiddleware(FastAPI(), RateLimitConfig())
    request = Request({"type": "http", "method": "GET", "path": "/", "headers": [(b"authorization", b"Bearer nn_k")], "state": state})
    assert asyncio.run(limiter._get_user_info(request))[0] == expected


def test_configured_public_paths(monkeypatch):
    monkeypatch.setenv("NOESIS_PUBLIC_PATHS", "/api/v1/kb/brief")
    client = small_app()
    assert client.get("/api/v1/kb/brief").status_code == 200
    assert client.get("/api/v1/kb/briefing").status_code == 401  # not a prefix
    assert client.get("/documents").status_code == 401


@pytest.mark.parametrize("value", ["/*", "documents", "/a,/*"])
def test_a_setting_cannot_open_everything(monkeypatch, value):
    monkeypatch.setenv("NOESIS_PUBLIC_PATHS", value)
    with pytest.raises(ValueError):
        rbac_middleware.configured_public_paths()


def test_nobody_registers_as_administrator():
    from src.api.routes.auth_routes import NEW_USER_ROLE, UserCreate

    assert "role" not in UserCreate.model_fields
    assert NEW_USER_ROLE == "user"


if __name__ == "__main__":
    pathlib.Path(sys.argv[1]).write_text(json.dumps(measure()))

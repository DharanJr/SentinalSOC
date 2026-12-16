"""Authentication regression tests use a stub database and signed test JWTs."""
import sys
import types
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from jose import jwt
from pydantic import ValidationError


class FakeResponse:
    def __init__(self, data):
        self.data = data


class FakeQuery:
    def __init__(self, database, table):
        self.database = database
        self.table_name = table
        self.username = None
        self.inserted = None

    def select(self, *_args, **_kwargs):
        return self

    def eq(self, key, value):
        if key == "username":
            self.username = value
        return self

    def insert(self, data):
        self.inserted = data
        return self

    def execute(self):
        if self.inserted is not None:
            self.database.created_users.append(self.inserted)
            return FakeResponse([{"id": "new-user"}])
        users = [user for user in self.database.users if user["username"] == self.username]
        return FakeResponse(users)


class FakeDatabase:
    def __init__(self):
        self.created_users = []
        self.users = [{"username": "analyst", "hashed_password": "bcrypt-hash", "role": "analyst"}]

    def table(self, name):
        return FakeQuery(self, name)


database_stub = types.ModuleType("backend.database")
database_stub.get_database = lambda: None
database_stub.init_db = lambda: None
database_stub.close_db = lambda: None
with patch.dict(sys.modules, {"backend.database": database_stub}):
    from backend.auth import auth_routes
    from backend.auth.auth_utils import create_access_token, hash_password, verify_password
    from backend.auth.deps import get_current_user, require_role
    from backend.config import settings
    from backend.config import Settings
    from backend.main import app as application


def make_auth_app(database):
    app = FastAPI()
    app.include_router(auth_routes.router, prefix="/auth")
    app.dependency_overrides[auth_routes.get_database] = lambda: database

    @app.get("/analyst-only")
    async def analyst_only(user=Depends(require_role(["analyst"]))):
        return {"username": user["username"]}

    @app.get("/admin-only")
    async def admin_only(user=Depends(require_role(["admin"]))):
        return {"username": user["username"]}

    return app


@pytest.fixture
def auth_client():
    database = FakeDatabase()
    with TestClient(make_auth_app(database)) as client:
        yield client, database


def bearer(username, role):
    return {"Authorization": f"Bearer {create_access_token({'sub': username, 'role': role})}"}


def test_public_registration_always_creates_an_analyst(auth_client, monkeypatch):
    client, database = auth_client
    monkeypatch.setattr(auth_routes, "hash_password", lambda _password: "test-bcrypt-hash")

    response = client.post("/auth/register", json={"username": "new-admin", "password": "secret", "role": "admin"})

    assert response.status_code == 200
    assert response.json() == {"message": "User created", "username": "new-admin", "id": "new-user"}
    assert database.created_users[0]["role"] == "analyst"
    assert database.created_users[0]["hashed_password"] == "test-bcrypt-hash"


def test_analyst_can_use_analyst_route_but_is_denied_admin_route(auth_client):
    client, _database = auth_client
    headers = bearer("analyst", "analyst")

    assert client.get("/analyst-only", headers=headers).status_code == 200
    assert client.get("/admin-only", headers=headers).status_code == 403


def test_admin_can_use_admin_only_route(auth_client):
    client, _database = auth_client

    response = client.get("/admin-only", headers=bearer("existing-admin", "admin"))

    assert response.status_code == 200
    assert response.json()["username"] == "existing-admin"


@pytest.mark.parametrize("token", ["not-a-jwt", jwt.encode(
    {"sub": "analyst", "role": "analyst", "exp": datetime.now(timezone.utc) - timedelta(minutes=1)},
    settings.SECRET_KEY,
    algorithm=settings.ALGORITHM,
)])
def test_invalid_and_expired_tokens_are_rejected(auth_client, token):
    client, _database = auth_client

    response = client.get("/analyst-only", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


@pytest.mark.parametrize("claims", [{"sub": "analyst", "role": "analyst"}, {"sub": "", "role": "analyst", "exp": datetime.now(timezone.utc) + timedelta(minutes=5)}, {"sub": "analyst", "role": "root", "exp": datetime.now(timezone.utc) + timedelta(minutes=5)}])
def test_tokens_missing_exp_or_with_invalid_identity_or_role_are_rejected(auth_client, claims):
    client, _database = auth_client
    token = jwt.encode(claims, settings.SECRET_KEY, algorithm=settings.ALGORITHM)

    response = client.get("/analyst-only", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


@pytest.mark.parametrize("headers", [None, {"Authorization": "Basic abc"}, {"Authorization": "Bearer"}, {"Authorization": "Bearer "}])
def test_missing_or_malformed_authorization_headers_are_rejected(auth_client, headers):
    client, _database = auth_client

    response = client.get("/analyst-only", headers=headers)

    assert response.status_code == 401


def test_login_contract_and_bcrypt_password_hashing(auth_client, monkeypatch):
    client, _database = auth_client
    monkeypatch.setattr(auth_routes, "verify_password", lambda password, stored: password == "correct" and stored == "bcrypt-hash")

    response = client.post("/auth/login", json={"username": "analyst", "password": "correct"})

    assert response.status_code == 200
    result = response.json()
    assert set(result) == {"access_token", "token_type", "username", "role"}
    assert result["token_type"] == "bearer"
    assert result["username"] == "analyst"
    assert result["role"] == "analyst"
    hashed = hash_password("bcrypt-regression")
    assert hashed.startswith("$2")
    assert verify_password("bcrypt-regression", hashed)


def test_cors_allows_configured_local_origin_and_rejects_untrusted_origin():
    client = TestClient(application)

    allowed = client.options(
        "/",
        headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"},
    )
    denied = client.options(
        "/",
        headers={"Origin": "https://untrusted.example", "Access-Control-Request-Method": "GET"},
    )

    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert denied.headers.get("access-control-allow-origin") is None
    assert "*" not in settings.CORS_ORIGINS


def test_settings_reject_wildcard_cors_and_weak_jwt_secrets():
    with pytest.raises(ValidationError):
        Settings(SECRET_KEY="short", CORS_ORIGINS=["http://localhost:3000"])
    with pytest.raises(ValidationError):
        Settings(SECRET_KEY="a-private-test-secret-with-sufficient-length", CORS_ORIGINS=["*"])

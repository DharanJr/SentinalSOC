"""Route authorization tests using dependency overrides and mocked decisions."""
import types
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

# The routes module only needs get_database as a dependency. Stub it so tests
# never initialize or connect to Supabase.
database_stub = types.ModuleType("backend.database")
database_stub.get_database = lambda: None
with patch.dict("sys.modules", {"backend.database": database_stub}):
    from backend.auth.deps import get_current_user
    from backend.routes import incidents


@pytest.fixture
def route_client(monkeypatch):
    app = FastAPI()
    app.include_router(incidents.router, prefix="/incidents")
    user = {"username": "verified-analyst", "role": "analyst"}
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[incidents.get_database] = lambda: object()

    async def fake_decision(incident_id, analyst_username, _db):
        return {"id": incident_id, "approved_by": analyst_username}

    monkeypatch.setattr(incidents.human_approval, "approve", fake_decision)
    monkeypatch.setattr(incidents.human_approval, "reject", fake_decision)
    with TestClient(app) as client:
        yield client, user


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_viewer_is_denied_approval_and_rejection(route_client, decision):
    client, user = route_client
    user.update(username="viewer", role="viewer")

    response = client.post(f"/incidents/incident-1/{decision}")

    assert response.status_code == 403


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_analyst_is_authorized_for_approval_and_rejection(route_client, decision):
    client, _user = route_client

    response = client.post(f"/incidents/incident-1/{decision}")

    assert response.status_code == 200
    assert response.json()["approved_by"] == "verified-analyst"


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_missing_authenticated_username_is_unauthorized(route_client, decision):
    client, user = route_client
    user.pop("username")

    response = client.post(f"/incidents/incident-1/{decision}")

    assert response.status_code == 401


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_client_supplied_identity_does_not_override_authenticated_analyst(route_client, decision):
    client, _user = route_client

    response = client.post(
        f"/incidents/incident-1/{decision}",
        json={"username": "attacker", "analyst_username": "attacker"},
    )

    assert response.status_code == 200
    assert response.json()["approved_by"] == "verified-analyst"

"""Isolated approval workflow tests; no production database is accessed."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from threading import Barrier, Lock

import pytest
from fastapi import HTTPException

from backend.modules import human_approval
from backend.auth import deps as auth_deps


class FakeResponse:
    def __init__(self, data):
        self.data = data


class FakeQuery:
    def __init__(self, database):
        self.database = database
        self.filters = {}
        self.operation = "select"
        self.update_data = None
        self.returning = False

    def select(self, _columns):
        self.returning = True
        return self

    def update(self, values):
        self.operation = "update"
        self.update_data = values
        return self

    def eq(self, field, value):
        self.filters[field] = value
        return self

    def execute(self):
        record = self.database.record
        if self.operation == "select":
            if self.database.read_barrier:
                self.database.read_barrier.wait(timeout=5)
            matches = all(record.get(key) == value for key, value in self.filters.items())
            return FakeResponse([deepcopy(record)] if matches else [])

        with self.database.lock:
            matches = all(record.get(key) == value for key, value in self.filters.items())
            if not matches:
                return FakeResponse([])
            record.update(self.update_data)
            return FakeResponse([deepcopy(record)] if self.returning else [])


class FakeDatabase:
    def __init__(self, decision="PENDING_APPROVAL", read_barrier=None):
        self.record = {"id": "incident-1", "decision": decision, "approved_by": None, "status": "OPEN"}
        self.lock = Lock()
        self.read_barrier = read_barrier

    def table(self, _name):
        return FakeQuery(self)


@pytest.mark.parametrize(
    ("action", "decision"),
    [(human_approval.approve, "APPROVED_SIMULATED"), (human_approval.reject, "REJECTED")],
)
def test_pending_incident_transitions_record_authenticated_analyst(action, decision):
    database = FakeDatabase()

    result = asyncio.run(action("incident-1", "analyst-from-token", database))

    assert result["decision"] == decision
    assert result["approved_by"] == "analyst-from-token"
    assert result["status"] == "RESOLVED"


@pytest.mark.parametrize("action", [human_approval.approve, human_approval.reject])
@pytest.mark.parametrize("decision", ["APPROVED_SIMULATED", "REJECTED", "AUTO_EXECUTED"])
def test_non_pending_incident_cannot_be_reviewed_again(action, decision):
    database = FakeDatabase(decision=decision)

    with pytest.raises(ValueError, match="not pending approval"):
        asyncio.run(action("incident-1", "analyst", database))

    assert database.record["decision"] == decision
    assert database.record["approved_by"] is None


@pytest.mark.parametrize("action", [human_approval.approve, human_approval.reject])
def test_missing_incident_is_reported(action):
    database = FakeDatabase()
    database.record["id"] = "another-incident"

    with pytest.raises(ValueError, match="Incident not found"):
        asyncio.run(action("incident-1", "analyst", database))


def test_concurrent_approval_and_rejection_have_one_compare_and_set_winner():
    database = FakeDatabase(read_barrier=Barrier(2))

    def perform(action, analyst):
        try:
            return asyncio.run(action("incident-1", analyst, database))
        except ValueError as error:
            return error

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(
            lambda args: perform(*args),
            [(human_approval.approve, "analyst-a"), (human_approval.reject, "analyst-b")],
        ))

    assert sum(isinstance(result, dict) for result in results) == 1
    assert sum(isinstance(result, ValueError) for result in results) == 1
    assert database.record["decision"] in {"APPROVED_SIMULATED", "REJECTED"}
    assert database.record["approved_by"] in {"analyst-a", "analyst-b"}


def test_analyst_identity_is_taken_from_authenticated_token_subject(monkeypatch):
    monkeypatch.setattr(auth_deps, "decode_access_token", lambda _token: {"sub": "verified-analyst", "role": "analyst"})

    user = asyncio.run(auth_deps.get_current_user(type("Credentials", (), {"credentials": "test-token"})()))

    assert user == {"username": "verified-analyst", "role": "analyst"}


@pytest.mark.parametrize("role", ["viewer", "operator", ""])
def test_non_analyst_roles_cannot_review_incidents(role):
    check_role = auth_deps.require_role(["analyst", "admin"])

    with pytest.raises(HTTPException) as error:
        asyncio.run(check_role({"username": "user", "role": role}))

    assert getattr(error.value, "status_code", None) == 403

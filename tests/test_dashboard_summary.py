"""Dashboard count tests use an in-memory database fake only."""
import asyncio
import sys
import types
from unittest.mock import patch

import pytest


class FakeResponse:
    def __init__(self, count):
        self.count = count
        self.data = []


class FakeQuery:
    def __init__(self, database, table):
        self.database = database
        self.table_name = table
        self.filters = {}

    def select(self, _columns, count=None):
        return self

    def eq(self, column, value):
        self.filters[column] = value
        return self

    def limit(self, _limit):
        return self

    def execute(self):
        records = self.database.records[self.table_name]
        return FakeResponse(sum(
            all(record.get(key) == value for key, value in self.filters.items())
            for record in records
        ))


class FakeDatabase:
    def __init__(self, incidents):
        self.records = {"alerts": [{}, {}], "incidents": incidents}

    def table(self, name):
        return FakeQuery(self, name)


database_stub = types.ModuleType("backend.database")
database_stub.get_database = lambda: None
with patch.dict(sys.modules, {"backend.database": database_stub}):
    from backend.routes.dashboard import summary


@pytest.mark.parametrize("incidents", [[], [{"decision": "PENDING_APPROVAL"}]])
def test_all_decision_counts_are_zero_when_state_is_absent(incidents):
    result = asyncio.run(summary(FakeDatabase(incidents), {}))

    assert result["approved_simulated"] == 0
    assert result["rejected"] == 0
    if not incidents:
        assert result["pending_approval"] == 0
        assert result["auto_resolved"] == 0


def test_mixed_counts_use_current_decision_values_and_preserve_existing_fields():
    database = FakeDatabase([
        {"decision": "PENDING_APPROVAL", "report_text": "Decision: REJECTED"},
        {"decision": "APPROVED_SIMULATED", "report_text": "Decision: PENDING_APPROVAL"},
        {"decision": "APPROVED_SIMULATED"},
        {"decision": "REJECTED", "report_text": "Decision: APPROVED_SIMULATED"},
        {"decision": "AUTO_EXECUTED", "report_text": "Decision: REJECTED"},
        {"decision": "AUTO_EXECUTED"},
    ])

    result = asyncio.run(summary(database, {}))

    assert result == {
        "total_alerts": 2,
        "total_incidents": 6,
        "pending_approval": 1,
        "approved_simulated": 2,
        "rejected": 1,
        "auto_resolved": 2,
    }

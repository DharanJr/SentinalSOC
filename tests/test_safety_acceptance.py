"""
Acceptance tests for detection + decision safety (Priority 1).

These use fake models, so they run in seconds and need no dataset, no trained
model files, no Supabase and no LLM.

Run (PowerShell, project root):
    .\venv\Scripts\python.exe -m pytest tests\test_safety_acceptance.py -q
"""
import numpy as np
import pytest

from backend.agents import crew_setup, decision_agent, investigation_agent
from backend.modules import (
    decision_engine,
    incident_response,
    threat_detection,
)

N = len(threat_detection.FEATURE_COLUMNS)
GOOD = [1.0] * N
THRESHOLD = -0.1


# --------------------------------------------------------------------------- fakes
class FakeRF:
    def __init__(self, classes, proba, pred):
        self.classes_ = np.array(classes)
        self._proba = proba
        self._pred = pred
        self.calls = 0

    def predict_proba(self, X):
        self.calls += 1
        return np.array([self._proba])

    def predict(self, X):
        self.calls += 1
        return np.array([self._pred])


class FakeIF:
    def __init__(self, score):
        self._score = score
        self.calls = 0

    def decision_function(self, X):
        self.calls += 1
        return np.array([self._score])


def install(monkeypatch, rf, iso):
    monkeypatch.setattr(threat_detection, "_load_models", lambda: (rf, iso, THRESHOLD))


# --------------------------------------------------------------------------- detection
def test_known_attack(monkeypatch):
    install(monkeypatch, FakeRF([0, 1], [0.03, 0.97], 1), FakeIF(0.05))
    out = threat_detection.predict(GOOD)
    assert out["is_attack"] is True
    assert out["detection_layer"] == "known_attack"
    assert out["confidence"] == pytest.approx(0.97)


def test_benign(monkeypatch):
    install(monkeypatch, FakeRF([0, 1], [0.99, 0.01], 0), FakeIF(0.05))
    out = threat_detection.predict(GOOD)
    assert out["is_attack"] is False
    assert out["detection_layer"] == "benign"
    assert out["confidence"] == pytest.approx(0.01)  # attack probability, not max()


def test_novel_anomaly_confidence_is_attack_probability(monkeypatch):
    install(monkeypatch, FakeRF([0, 1], [0.98, 0.02], 0), FakeIF(-0.2))
    out = threat_detection.predict(GOOD)
    assert out["is_attack"] is True
    assert out["detection_layer"] == "novel_anomaly"
    assert out["confidence"] == pytest.approx(0.02)  # old code returned 0.98
    assert out["anomaly_score"] == pytest.approx(-0.2)


def test_reversed_class_order(monkeypatch):
    # classes_ = [1, 0] means predict_proba columns are [P(attack), P(benign)]
    install(monkeypatch, FakeRF([1, 0], [0.97, 0.03], 1), FakeIF(0.05))
    out = threat_detection.predict(GOOD)
    assert out["confidence"] == pytest.approx(0.97)


def test_missing_attack_class_raises(monkeypatch):
    install(monkeypatch, FakeRF([0], [1.0], 0), FakeIF(0.05))
    with pytest.raises(ValueError):
        threat_detection.predict(GOOD)


def test_output_keys_unchanged(monkeypatch):
    install(monkeypatch, FakeRF([0, 1], [0.03, 0.97], 1), FakeIF(0.05))
    out = threat_detection.predict(GOOD)
    assert set(out) == {"is_attack", "confidence", "detection_layer", "anomaly_score"}


def test_valid_input_types(monkeypatch):
    install(monkeypatch, FakeRF([0, 1], [0.03, 0.97], 1), FakeIF(0.05))
    assert threat_detection.predict(np.ones(N))["is_attack"] is True
    assert threat_detection.predict([1] * N)["is_attack"] is True
    assert threat_detection.predict(tuple([np.float32(1.0)] * N))["is_attack"] is True
    assert threat_detection.predict([np.int64(2)] * N)["is_attack"] is True


def _bad_inputs():
    with_bad = lambda v: [1.0] * (N - 1) + [v]  # noqa: E731
    return {
        "77 features": [1.0] * (N - 1),
        "79 features": [1.0] * (N + 1),
        "empty": [],
        "nested list": [[1.0] * N],
        "2-D array": np.ones((1, N)),
        "bool True": with_bad(True),
        "bool False": with_bad(False),
        "numpy bool": with_bad(np.bool_(True)),
        "string number": with_bad("1.0"),
        "string": with_bad("abc"),
        "None element": with_bad(None),
        "NaN": with_bad(float("nan")),
        "+inf": with_bad(float("inf")),
        "-inf": with_bad(float("-inf")),
        "numpy NaN": with_bad(np.float64("nan")),
        "dict element": with_bad({"a": 1}),
        "list element": with_bad([1.0]),
        "None input": None,
        "dict input": {"a": 1},
        "string input": "x" * N,
        "number input": 5,
    }


@pytest.mark.parametrize("name", list(_bad_inputs()))
def test_invalid_features_rejected_before_models_run(monkeypatch, name):
    rf, iso = FakeRF([0, 1], [0.03, 0.97], 1), FakeIF(0.05)
    install(monkeypatch, rf, iso)
    with pytest.raises((ValueError, TypeError)):
        threat_detection.predict(_bad_inputs()[name])
    assert rf.calls == 0 and iso.calls == 0


# --------------------------------------------------------------------------- decision engine
def best(action):
    return {"action": action, "net_benefit": 0.5}


def test_known_attack_policy_preserved():
    d = decision_engine.decide(best("block_ip"), 0.90, detection_layer="known_attack")
    assert d["decision"] == "AUTO_EXECUTED"
    d = decision_engine.decide(best("monitor_only"), 0.90, detection_layer="known_attack")
    assert d["decision"] == "AUTO_EXECUTED"
    d = decision_engine.decide(best("block_ip"), 0.85, detection_layer="known_attack")
    assert d["decision"] == "AUTO_EXECUTED"  # threshold is inclusive (>= 0.85)


def test_known_attack_low_confidence_needs_approval():
    d = decision_engine.decide(best("block_ip"), 0.84, detection_layer="known_attack")
    assert d["decision"] == "PENDING_APPROVAL"


def test_isolate_host_always_needs_approval():
    d = decision_engine.decide(best("isolate_host"), 0.99, detection_layer="known_attack")
    assert d["decision"] == "PENDING_APPROVAL"


@pytest.mark.parametrize("layer", ["novel_anomaly", "benign", "something_else", "", None])
def test_non_known_layers_never_auto_execute(layer):
    for action in ("block_ip", "monitor_only", "isolate_host"):
        d = decision_engine.decide(best(action), 0.99, detection_layer=layer)
        assert d["decision"] == "PENDING_APPROVAL", (layer, action)


def test_missing_detection_layer_never_auto_executes():
    d = decision_engine.decide(best("block_ip"), 0.99)
    assert d["decision"] == "PENDING_APPROVAL"


def test_unknown_action_never_auto_executes():
    d = decision_engine.decide(best("format_disk"), 0.99, detection_layer="known_attack")
    assert d["decision"] == "PENDING_APPROVAL"


def test_decision_contract_and_risk_score():
    d = decision_engine.decide(best("block_ip"), 0.9234, detection_layer="known_attack")
    assert set(d) == {"action", "decision", "risk_score"}
    assert d["risk_score"] == round(1 - 0.9234, 3)
    d = decision_engine.decide(best("block_ip"), 0.02, detection_layer="novel_anomaly")
    assert d["risk_score"] == round(1 - 0.02, 3)


# --------------------------------------------------------------------------- pipeline
RECORDS = [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.5", "attack_type": "PortScan"}]
PIPELINE_KEYS = {
    "detection", "attack_path", "investigation_note", "simulated_actions",
    "decision", "decision_justification", "execution_result", "report_text",
}


@pytest.fixture
def pipeline_env(monkeypatch):
    """Stub the LLM agents and record executions. Detection is set per test."""
    executed = []
    explained = []
    monkeypatch.setattr(investigation_agent, "investigate", lambda *a, **k: "note")
    monkeypatch.setattr(
        decision_agent, "explain_decision",
        lambda decision, simulated: explained.append(dict(decision)) or "why",
    )
    monkeypatch.setattr(
        incident_response, "execute_action",
        lambda action, ip: executed.append((action, ip)) or {"status": "executed"},
    )

    def set_detection(layer, confidence):
        monkeypatch.setattr(
            threat_detection, "predict",
            lambda features: {
                "is_attack": layer != "benign", "confidence": confidence,
                "detection_layer": layer, "anomaly_score": -0.2,
            },
        )

    return set_detection, executed, explained


def test_pipeline_known_attack_auto_executes(pipeline_env):
    set_detection, executed, _ = pipeline_env
    set_detection("known_attack", 0.97)
    out = crew_setup.run_pipeline(RECORDS, "10.0.0.1", GOOD)
    assert set(out) == PIPELINE_KEYS
    assert out["decision"]["decision"] == "AUTO_EXECUTED"
    assert executed == [("block_ip", "10.0.0.1")]
    assert out["execution_result"] is not None


def test_pipeline_novel_anomaly_cannot_auto_execute(pipeline_env):
    set_detection, executed, _ = pipeline_env
    set_detection("novel_anomaly", 0.02)
    out = crew_setup.run_pipeline(RECORDS, "10.0.0.1", GOOD)
    assert set(out) == PIPELINE_KEYS
    assert out["decision"]["decision"] == "PENDING_APPROVAL"
    assert executed == []
    assert out["execution_result"] is None


def test_pipeline_benign_never_executes(pipeline_env):
    set_detection, executed, _ = pipeline_env
    set_detection("benign", 0.01)
    out = crew_setup.run_pipeline(RECORDS, "10.0.0.1", GOOD)
    assert out["decision"]["decision"] == "PENDING_APPROVAL"
    assert executed == []


def test_guard_downgrades_even_if_decision_engine_misbehaves(pipeline_env, monkeypatch):
    """If decide() ever wrongly says AUTO_EXECUTED for a novel anomaly, the final
    guard must DOWNGRADE the stored decision, not merely skip execution."""
    set_detection, executed, explained = pipeline_env
    set_detection("novel_anomaly", 0.99)
    monkeypatch.setattr(
        decision_engine, "decide",
        lambda best_action, confidence, *a, **k: {
            "action": "block_ip", "decision": "AUTO_EXECUTED", "risk_score": 0.01,
        },
    )
    out = crew_setup.run_pipeline(RECORDS, "10.0.0.1", GOOD)
    assert out["decision"]["decision"] == "PENDING_APPROVAL"
    assert executed == []
    assert out["execution_result"] is None
    assert "PENDING_APPROVAL" in out["report_text"]
    # the LLM explanation must describe the FINAL decision, not the unsafe one
    assert explained and explained[-1]["decision"] == "PENDING_APPROVAL"
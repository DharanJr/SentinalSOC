from unittest.mock import patch

import numpy as np
import pytest

from backend.agents import crew_setup
from backend.modules import decision_engine, threat_detection


class _StubRF:
    def __init__(self, classes, proba, pred):
        if classes is not None:
            self.classes_ = np.array(classes)
        self._proba = np.array([proba], dtype=float)
        self._pred = np.array([pred])

    def predict_proba(self, X):
        return self._proba

    def predict(self, X):
        return self._pred


class _StubISO:
    def __init__(self, score: float):
        self._score = score

    def decision_function(self, X):
        return np.array([self._score], dtype=float)


def _valid_vector(fill: float = 0.0) -> list[float]:
    return [fill] * len(threat_detection.FEATURE_COLUMNS)


def test_predict_known_attack():
    rf = _StubRF([0, 1], [0.08, 0.92], 1)
    iso = _StubISO(0.15)
    with patch.object(threat_detection, "_load_models", return_value=(rf, iso, -0.10)):
        result = threat_detection.predict(_valid_vector(1.0))

    assert set(result.keys()) == {"is_attack", "confidence", "detection_layer", "anomaly_score"}
    assert result["is_attack"] is True
    assert result["detection_layer"] == "known_attack"
    assert result["confidence"] == pytest.approx(0.92)
    assert result["anomaly_score"] == pytest.approx(0.15)


def test_predict_benign_uses_attack_class_probability():
    rf = _StubRF([0, 1], [0.96, 0.04], 0)
    iso = _StubISO(0.15)
    with patch.object(threat_detection, "_load_models", return_value=(rf, iso, -0.10)):
        result = threat_detection.predict(_valid_vector(0.0))

    assert result["is_attack"] is False
    assert result["detection_layer"] == "benign"
    assert result["confidence"] == pytest.approx(0.04)


def test_predict_novel_anomaly_uses_attack_class_probability():
    rf = _StubRF([0, 1], [0.96, 0.04], 0)
    iso = _StubISO(-0.25)
    with patch.object(threat_detection, "_load_models", return_value=(rf, iso, -0.10)):
        result = threat_detection.predict(_valid_vector(0.0))

    assert result["is_attack"] is True
    assert result["detection_layer"] == "novel_anomaly"
    assert result["confidence"] == pytest.approx(0.04)
    assert result["anomaly_score"] == pytest.approx(-0.25)


def test_predict_reversed_classes_ordering():
    rf = _StubRF([1, 0], [0.92, 0.08], 1)
    iso = _StubISO(0.10)
    with patch.object(threat_detection, "_load_models", return_value=(rf, iso, -0.10)):
        result = threat_detection.predict(_valid_vector(0.0))

    assert result["is_attack"] is True
    assert result["detection_layer"] == "known_attack"
    assert result["confidence"] == pytest.approx(0.92)


@pytest.mark.parametrize("classes", [[0], [0, 2], None])
def test_predict_missing_attack_class_raises(classes):
    rf = _StubRF(classes, [1.0], 0)
    iso = _StubISO(0.10)
    with patch.object(threat_detection, "_load_models", return_value=(rf, iso, -0.10)):
        with pytest.raises(ValueError, match="ATTACK class 1|classes_"):
            threat_detection.predict(_valid_vector(0.0))


def test_predict_accepts_1d_numpy_and_numeric_types():
    rf = _StubRF([0, 1], [0.96, 0.04], 0)
    iso = _StubISO(0.10)
    vec = np.zeros(78, dtype=np.float32)
    with patch.object(threat_detection, "_load_models", return_value=(rf, iso, -0.10)):
        result = threat_detection.predict(vec)
    assert result["confidence"] == pytest.approx(0.04)


@pytest.mark.parametrize("length", [77, 79])
def test_predict_rejects_invalid_lengths(length):
    with pytest.raises(ValueError, match="78"):
        threat_detection.predict([0.0] * length)


@pytest.mark.parametrize(
    "bad_input",
    [
        [[0.0] * 78],
        np.zeros((1, 78)),
        [[0.0]] + [0.0] * 77,
        {"a": 1.0},
        "not_a_vector",
        ["0.0"] + [0.0] * 77,
        [True] + [0.0] * 77,
        [np.bool_(False)] + [0.0] * 77,
        [None] + [0.0] * 77,
        None,
    ],
)
def test_predict_rejects_non_numeric_nested_and_special_types(bad_input):
    with pytest.raises(ValueError):
        threat_detection.predict(bad_input)


@pytest.mark.parametrize("bad_val", [float("nan"), float("inf"), float("-inf"), np.nan, np.inf, -np.inf])
def test_predict_rejects_nan_and_infinity(bad_val):
    vec = _valid_vector(0.0)
    vec[10] = bad_val
    with pytest.raises(ValueError, match="finite"):
        threat_detection.predict(vec)


def test_decision_engine_known_attack_policy_preserved():
    auto_res = decision_engine.decide({"action": "block_ip"}, 0.90, detection_layer="known_attack")
    assert auto_res == {"action": "block_ip", "decision": "AUTO_EXECUTED", "risk_score": 0.1}

    esc_action = decision_engine.decide({"action": "isolate_host"}, 0.99, detection_layer="known_attack")
    assert esc_action == {"action": "isolate_host", "decision": "PENDING_APPROVAL", "risk_score": 0.01}

    low_conf = decision_engine.decide({"action": "block_ip"}, 0.80, detection_layer="known_attack")
    assert low_conf == {"action": "block_ip", "decision": "PENDING_APPROVAL", "risk_score": 0.2}


@pytest.mark.parametrize("action", ["block_ip", "monitor_only", "isolate_host"])
def test_decision_engine_novel_anomaly_never_auto_executes(action):
    res = decision_engine.decide({"action": action}, 0.99, detection_layer="novel_anomaly")
    assert res["decision"] == "PENDING_APPROVAL"
    assert set(res.keys()) == {"action", "decision", "risk_score"}


@pytest.mark.parametrize("layer", ["benign", None, "unknown", ""])
@pytest.mark.parametrize("action", ["block_ip", "monitor_only", "isolate_host"])
def test_decision_engine_non_known_attack_layers_never_auto_execute(layer, action):
    res = decision_engine.decide({"action": action}, 0.99, detection_layer=layer)
    assert res["decision"] == "PENDING_APPROVAL"


def test_pipeline_novel_anomaly_never_executes_action():
    flagged = [{"src_ip": "10.0.0.5", "dst_ip": "10.0.0.10", "attack_type": "unknown"}]
    detection_result = {
        "is_attack": True,
        "confidence": 0.04,
        "detection_layer": "novel_anomaly",
        "anomaly_score": -0.25,
    }
    with patch.object(crew_setup.threat_detection, "predict", return_value=detection_result), \
         patch.object(crew_setup.investigation_agent, "investigate", return_value="note"), \
         patch.object(crew_setup.decision_agent, "explain_decision", return_value="justification"), \
         patch.object(crew_setup.incident_response, "execute_action") as mock_exec:
        out = crew_setup.run_pipeline(flagged, "10.0.0.5", _valid_vector(0.0))

    mock_exec.assert_not_called()
    assert out["execution_result"] is None
    assert out["decision"]["decision"] == "PENDING_APPROVAL"
    assert set(out.keys()) == {
        "detection",
        "attack_path",
        "investigation_note",
        "simulated_actions",
        "decision",
        "decision_justification",
        "execution_result",
        "report_text",
    }


@pytest.mark.parametrize("layer", ["novel_anomaly", "benign", "unknown"])
def test_pipeline_stage5_guard_blocks_execute_even_if_decision_forced(layer):
    flagged = [{"src_ip": "10.0.0.5", "dst_ip": "10.0.0.10", "attack_type": "unknown"}]
    detection_result = {
        "is_attack": layer != "benign",
        "confidence": 0.99,
        "detection_layer": layer,
        "anomaly_score": -0.25,
    }
    forced_decision = {"action": "block_ip", "decision": "AUTO_EXECUTED", "risk_score": 0.01}
    with patch.object(crew_setup.threat_detection, "predict", return_value=detection_result), \
         patch.object(crew_setup.decision_engine, "decide", return_value=forced_decision), \
         patch.object(crew_setup.investigation_agent, "investigate", return_value="note"), \
         patch.object(crew_setup.decision_agent, "explain_decision", return_value="justification"), \
         patch.object(crew_setup.incident_response, "execute_action") as mock_exec:
        out = crew_setup.run_pipeline(flagged, "10.0.0.5", _valid_vector(0.0))

    mock_exec.assert_not_called()
    assert out["execution_result"] is None


def test_pipeline_known_attack_auto_executes_when_eligible():
    flagged = [{"src_ip": "10.0.0.5", "dst_ip": "10.0.0.10", "attack_type": "DDoS"}]
    detection_result = {
        "is_attack": True,
        "confidence": 0.95,
        "detection_layer": "known_attack",
        "anomaly_score": -0.20,
    }
    with patch.object(crew_setup.threat_detection, "predict", return_value=detection_result), \
         patch.object(crew_setup.investigation_agent, "investigate", return_value="note"), \
         patch.object(crew_setup.decision_agent, "explain_decision", return_value="justification"), \
         patch.object(
             crew_setup.incident_response,
             "execute_action",
             return_value={"action": "block_ip", "target_ip": "10.0.0.5", "status": "executed"},
         ) as mock_exec:
        out = crew_setup.run_pipeline(flagged, "10.0.0.5", _valid_vector(1.0))

    assert out["decision"]["decision"] == "AUTO_EXECUTED"
    mock_exec.assert_called_once_with(out["decision"]["action"], "10.0.0.5")
    assert out["execution_result"] == {"action": "block_ip", "target_ip": "10.0.0.5", "status": "executed"}

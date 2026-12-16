"""
Module 3 — AI Threat Detection (Hybrid: Layer 1 + Layer 2)

Layer 1: RandomForest — detects KNOWN attack types (high precision/recall
         on attack families present in training data).
Layer 2: IsolationForest — detects NOVEL/unseen attack patterns by flagging
         traffic that deviates from learned BENIGN behavior. Trained only
         on benign traffic, so it has no "unseen attack category" blind
         spot by construction.

Combination rule (deterministic, no ML/LLM involved in the decision):
    is_attack = (Layer1 predicts ATTACK) OR (Layer2 anomaly score < threshold)

This was validated via leave-one-day-out cross-validation on CICIDS2017:
Layer 1 alone showed near-total recall collapse on unseen attack types
(e.g. 7.12% recall on Friday's Bot/PortScan/DDoS, vs. 99.49% on a random
split — a random split leaks near-duplicate sessions across train/test and
overstates real generalization). The hybrid combination recovers partial
to substantial recall depending on attack type (Wednesday: 1.06% -> 53.5%
at this threshold), at a bounded false-positive cost (worst-case ~4.1%
across validated folds). Full validation data: backend/ml/diagnostics/.

Threshold (2nd percentile of Layer 2's train-BENIGN scores) was chosen via
an explicit precision/recall/FPR sweep (backend/ml/diagnostics/
layer2_threshold_sweep.csv) rather than picked arbitrarily.

IMPORTANT: `features` must be built in the exact order below — this MUST
match the column order used in backend/ml/train_production_hybrid.py.
"""
import math
from collections.abc import Sequence
from pathlib import Path

import joblib
import numpy as np

RF_MODEL_PATH = Path(__file__).resolve().parent.parent / "ml" / "saved_models" / "production_rf_model.pkl"
ISO_MODEL_PATH = Path(__file__).resolve().parent.parent / "ml" / "saved_models" / "production_isolation_forest.pkl"
THRESHOLD_PATH = Path(__file__).resolve().parent.parent / "ml" / "saved_models" / "production_layer2_threshold.txt"

# Locked feature order — must match train_production_hybrid.py exactly.
FEATURE_COLUMNS = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Fwd Packet Length Max",
    "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean",
    "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean",
    "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean",
    "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags",
    "Fwd URG Flags", "Bwd URG Flags", "Fwd Header Length", "Bwd Header Length",
    "Fwd Packets/s", "Bwd Packets/s", "Min Packet Length", "Max Packet Length",
    "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count",
    "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size",
    "Avg Bwd Segment Size", "Fwd Header Length.1", "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate", "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate", "Subflow Fwd Packets",
    "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd",
    "min_seg_size_forward", "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]

_rf_model = None
_iso_model = None
_iso_threshold = None


def _load_models():
    global _rf_model, _iso_model, _iso_threshold
    if _rf_model is None:
        if not RF_MODEL_PATH.exists():
            raise FileNotFoundError(
                f"No production RF model found at {RF_MODEL_PATH}. "
                f"Run backend/ml/train_production_hybrid.py first."
            )
        _rf_model = joblib.load(RF_MODEL_PATH)

    if _iso_model is None:
        if not ISO_MODEL_PATH.exists():
            raise FileNotFoundError(
                f"No production Isolation Forest model found at {ISO_MODEL_PATH}. "
                f"Run backend/ml/train_production_hybrid.py first."
            )
        _iso_model = joblib.load(ISO_MODEL_PATH)

    if _iso_threshold is None:
        if not THRESHOLD_PATH.exists():
            raise FileNotFoundError(
                f"No threshold file found at {THRESHOLD_PATH}. "
                f"Run backend/ml/train_production_hybrid.py first."
            )
        _iso_threshold = float(THRESHOLD_PATH.read_text().strip())

    return _rf_model, _iso_model, _iso_threshold


def _validate_features(features) -> list[float]:
    """Validate and convert a 1D 78-element numeric feature vector into floats."""
    if features is None or isinstance(features, (str, bytes, bytearray, dict)):
        raise ValueError(
            f"Expected a 1D sequence or 1D numpy array of {len(FEATURE_COLUMNS)} "
            f"numeric features, got {type(features).__name__}."
        )

    if isinstance(features, np.ndarray):
        if features.ndim != 1:
            raise ValueError(
                f"Expected a 1D numpy array of {len(FEATURE_COLUMNS)} features, "
                f"got {features.ndim}D array with shape {features.shape}."
            )
        raw_items = features.tolist()
    elif isinstance(features, Sequence):
        raw_items = list(features)
    else:
        raise ValueError(
            f"Expected a 1D sequence or 1D numpy array of {len(FEATURE_COLUMNS)} "
            f"numeric features, got {type(features).__name__}."
        )

    if len(raw_items) != len(FEATURE_COLUMNS):
        raise ValueError(
            f"Expected exactly {len(FEATURE_COLUMNS)} features, got {len(raw_items)}."
        )

    validated: list[float] = []
    for idx, value in enumerate(raw_items):
        col_name = FEATURE_COLUMNS[idx]
        if value is None or isinstance(value, (bool, np.bool_)):
            raise ValueError(
                f"Feature[{idx}] ({col_name}) must be a finite real number, "
                f"got {type(value).__name__}."
            )
        if not isinstance(value, (int, float, np.integer, np.floating)):
            raise ValueError(
                f"Feature[{idx}] ({col_name}) must be a finite real number, "
                f"got {type(value).__name__}."
            )
        num = float(value)
        if not math.isfinite(num):
            raise ValueError(
                f"Feature[{idx}] ({col_name}) must be finite (not NaN or infinity), "
                f"got {value}."
            )
        validated.append(num)

    return validated


def predict(features: list[float]) -> dict:
    """Return detection result for one feature vector, built in the exact
    order of FEATURE_COLUMNS.

    Return shape (same core keys as before, plus new transparency fields):
        is_attack:       bool  - final hybrid decision (unchanged interface)
        confidence:      float - Layer 1 Random Forest ATTACK class (1) probability
        detection_layer: str   - "known_attack" | "novel_anomaly" | "benign"
                                 lets decision_engine.py route novel-anomaly
                                 alerts to a lower-trust / escalate-only tier,
                                 since Layer 2 has lower precision than Layer 1
        anomaly_score:   float - raw Layer 2 decision_function score, for
                                 investigation/report transparency
    """
    validated_features = _validate_features(features)
    rf_model, iso_model, threshold = _load_models()

    classes = getattr(rf_model, "classes_", None)
    if classes is None:
        raise ValueError("Random Forest model is missing 'classes_' metadata.")
    attack_indices = [
        i for i, cls in enumerate(classes)
        if not isinstance(cls, (bool, np.bool_)) and cls == 1
    ]
    if not attack_indices:
        raise ValueError(
            f"Random Forest model classes_ {list(classes)!r} does not contain ATTACK class 1."
        )
    attack_idx = attack_indices[0]

    X = [validated_features]

    rf_proba = rf_model.predict_proba(X)[0]
    rf_pred = rf_model.predict(X)[0]
    attack_confidence = float(rf_proba[attack_idx])
    layer1_attack = bool(rf_pred == 1)

    anomaly_score = float(iso_model.decision_function(X)[0])
    layer2_attack = anomaly_score < threshold

    is_attack = layer1_attack or layer2_attack

    if layer1_attack:
        detection_layer = "known_attack"
    elif layer2_attack:
        detection_layer = "novel_anomaly"
    else:
        detection_layer = "benign"

    return {
        "is_attack": is_attack,
        "confidence": attack_confidence,
        "detection_layer": detection_layer,
        "anomaly_score": anomaly_score,
    }
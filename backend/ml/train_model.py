"""
Module 3 Detection Model Training Script — MachineLearningCVE Dataset

Reads datasets/CICIDS2017/processed/cicids2017_clean.parquet, trains a
RandomForestClassifier (200 estimators, class_weight='balanced') on the 78
feature columns using an 80/20 stratified train/test split, evaluates the model,
prints detailed metrics (classification report, confusion matrix, top 15 feature
importances), and saves the trained model to backend/ml/saved_models/model.pkl.

Usage:
    python backend/ml/train_model.py
"""
import time
import pickle
from pathlib import Path
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

PROCESSED_FILE = (
    Path(__file__).resolve().parent.parent.parent
    / "datasets"
    / "CICIDS2017"
    / "processed"
    / "cicids2017_clean.parquet"
)
MODEL_OUT = Path(__file__).resolve().parent / "saved_models" / "model.pkl"

TARGET_COLUMN = "is_attack"

FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]


def train_model():
    print("=" * 80)
    print("      MODULE 3 MODEL TRAINING: Random Forest Classifier (CICIDS2017)")
    print("=" * 80)
    print(f"Input Parquet File : {PROCESSED_FILE.resolve()}")
    print(f"Output Model Path  : {MODEL_OUT.resolve()}\n")

    if not PROCESSED_FILE.exists():
        raise FileNotFoundError(f"Cleaned dataset not found at {PROCESSED_FILE}. Run preprocess_data.py first.")

    print(f"Loading cleaned dataset from {PROCESSED_FILE.name}...")
    start_load = time.time()
    df = pd.read_parquet(PROCESSED_FILE)
    load_time = time.time() - start_load
    print(f"Loaded {len(df):,} records with {len(df.columns)} columns in {load_time:.2f} seconds.")

    # Verification of feature columns and target
    missing_feats = [c for c in FEATURE_COLUMNS if c not in df.columns]
    if missing_feats:
        raise ValueError(f"Missing required feature columns in parquet: {missing_feats}")
    if TARGET_COLUMN not in df.columns:
        raise ValueError(f"Target column '{TARGET_COLUMN}' not found in parquet.")

    X = df[FEATURE_COLUMNS]
    y = df[TARGET_COLUMN]

    print(f"Features shape: {X.shape}, Target class distribution:")
    class_counts = y.value_counts().to_dict()
    print(f"  - BENIGN (0): {class_counts.get(0, 0):,}")
    print(f"  - ATTACK (1): {class_counts.get(1, 0):,}")

    print("\nSplitting dataset (80% Train / 20% Test, Stratified)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Train samples: {len(X_train):,}, Test samples: {len(X_test):,}")

    print("\nTraining RandomForestClassifier (n_estimators=200, class_weight='balanced', n_jobs=-1)...")
    start_train = time.time()
    model = RandomForestClassifier(
        n_estimators=200, class_weight="balanced", random_state=42, n_jobs=-1
    )
    model.fit(X_train, y_train)
    training_time = time.time() - start_train
    print(f"Training completed in {training_time:.2f} seconds ({training_time/60:.2f} minutes).")

    print("\nEvaluating model on test set...")
    y_pred = model.predict(X_test)

    acc = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=["BENIGN (0)", "ATTACK (1)"], digits=6)
    cm = confusion_matrix(y_test, y_pred)

    print("\n" + "=" * 80)
    print("                      MODEL EVALUATION REPORT                          ")
    print("=" * 80)
    print(f"Overall Accuracy: {acc:.6f} ({acc * 100:.4f}%)\n")
    print("--- CLASSIFICATION REPORT ---")
    print(report)

    print("--- CONFUSION MATRIX ---")
    print(f"TN (True Negatives - Correct Benign)  : {cm[0][0]:,}")
    print(f"FP (False Positives - False Alarms)   : {cm[0][1]:,}")
    print(f"FN (False Negatives - Missed Attacks) : {cm[1][0]:,}")
    print(f"TP (True Positives - Caught Attacks)  : {cm[1][1]:,}\n")

    # Feature Importance Analysis
    importances = model.feature_importances_
    indices = np.argsort(importances)[::-1]
    top15_features = [(FEATURE_COLUMNS[i], importances[i]) for i in indices[:15]]

    print("--- TOP 15 FEATURE IMPORTANCES ---")
    for rank, (feat_name, feat_imp) in enumerate(top15_features, 1):
        print(f"  {rank:2d}. {feat_name:35s}: {feat_imp:.6f} ({feat_imp*100:.2f}%)")

    # Save model artifact
    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(MODEL_OUT, "wb") as f:
        pickle.dump(model, f)
    file_size_mb = MODEL_OUT.stat().st_size / (1024 * 1024)

    print("\n" + "=" * 80)
    print(f"Model saved successfully to : {MODEL_OUT.resolve()}")
    print(f"Model file size             : {file_size_mb:.2f} MB")
    print(f"Total training time         : {training_time:.2f} s")
    print("=" * 80)


if __name__ == "__main__":
    train_model()

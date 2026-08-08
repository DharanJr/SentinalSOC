"""
Module 3 Standalone Diagnostic Script — Day-Based Holdout Validation

This diagnostic script evaluates session/temporal data leakage in the CICIDS2017
dataset by training on Monday–Thursday traffic and testing exclusively on Friday traffic.

Background:
Standard 80/20 random stratified splitting on CICIDS2017 achieves ~99.49% recall on
ATTACK traffic. While exact duplicates were removed prior to splitting (and near-duplicates
were verified to represent only 1.41% of test data), random splitting distributes flow
records from identical attack sessions across both train and test sets.

This script tests out-of-distribution generalization by training on Monday-Thursday data
and testing on Friday's unseen attack sessions (DDoS, PortScan, Bot/Network flows).

Usage:
    python backend/ml/validate_day_holdout.py
"""
import time
import pickle
from pathlib import Path
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

INPUT_DIR = Path(__file__).resolve().parent.parent.parent / "datasets" / "CICIDS2017" / "raw" / "MachineLearningCVE"
MODEL_OUT = Path(__file__).resolve().parent / "saved_models" / "day_holdout_diagnostic.pkl"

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

# File categorization for day-based holdout
TRAIN_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
]

TEST_FILES = [
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]


def sanitize_label(lbl: str) -> str:
    """Standardize label strings identically to preprocess_data.py."""
    lbl_str = str(lbl).strip()
    if "Web Attack" in lbl_str:
        if "Brute Force" in lbl_str:
            return "Web Attack - Brute Force"
        elif "XSS" in lbl_str:
            return "Web Attack - XSS"
        elif "Sql" in lbl_str or "SQL" in lbl_str:
            return "Web Attack - Sql Injection"
        return "Web Attack"
    return lbl_str


def load_and_clean_file_group(file_names: list[str]) -> pd.DataFrame:
    dfs = []
    for name in file_names:
        file_path = INPUT_DIR / name
        if not file_path.exists():
            raise FileNotFoundError(f"Raw CSV file not found: {file_path}")
        try:
            df = pd.read_csv(file_path, low_memory=False, encoding="cp1252")
        except Exception:
            df = pd.read_csv(file_path, low_memory=False, encoding="utf-8", errors="replace")

        df.columns = [c.strip() for c in df.columns]
        dfs.append(df)

    combined = pd.concat(dfs, ignore_index=True)

    # 1. Clean Label Column
    label_col = [c for c in combined.columns if c.lower() == "label"][0]
    combined[label_col] = combined[label_col].apply(sanitize_label)

    # 2. Drop Exact Duplicate Rows
    combined = combined.drop_duplicates()

    # 3. Replace inf / -inf with NaN, then drop NaNs
    num_cols = combined.select_dtypes(include=[np.number]).columns
    combined[num_cols] = combined[num_cols].replace([np.inf, -np.inf], np.nan)
    combined = combined.dropna(subset=[c for c in FEATURE_COLUMNS + [label_col] if c in combined.columns])

    # 4. Binary target
    combined[TARGET_COLUMN] = (combined[label_col] != "BENIGN").astype(int)
    return combined


def validate_day_holdout():
    print("=" * 80)
    print("     DIAGNOSTIC: DAY-BASED HOLDOUT VALIDATION (SESSION LEAKAGE CHECK)")
    print("=" * 80)
    print(f"Raw Data Directory : {INPUT_DIR.resolve()}")
    print(f"Diagnostic Model   : {MODEL_OUT.resolve()}\n")

    print("--- 1. LOADING & CLEANING TRAIN SET (MONDAY - THURSDAY) ---")
    t0 = time.time()
    train_df = load_and_clean_file_group(TRAIN_FILES)
    print(f"Train records: {len(train_df):,} loaded in {time.time() - t0:.2f}s")
    train_class_counts = train_df[TARGET_COLUMN].value_counts().to_dict()
    print(f"  - Train BENIGN (0): {train_class_counts.get(0, 0):,}")
    print(f"  - Train ATTACK (1): {train_class_counts.get(1, 0):,}")

    print("\n--- 2. LOADING & CLEANING TEST SET (FRIDAY ONLY) ---")
    t0 = time.time()
    test_df = load_and_clean_file_group(TEST_FILES)
    print(f"Test records: {len(test_df):,} loaded in {time.time() - t0:.2f}s")
    test_class_counts = test_df[TARGET_COLUMN].value_counts().to_dict()
    print(f"  - Test BENIGN (0) : {test_class_counts.get(0, 0):,}")
    print(f"  - Test ATTACK (1) : {test_class_counts.get(1, 0):,}")

    X_train, y_train = train_df[FEATURE_COLUMNS], train_df[TARGET_COLUMN]
    X_test, y_test = test_df[FEATURE_COLUMNS], test_df[TARGET_COLUMN]

    print("\n--- 3. TRAINING RANDOM FOREST CLASSIFIER (TRAIN SET ONLY) ---")
    print("Hyperparameters: n_estimators=200, class_weight='balanced', random_state=42, n_jobs=-1")
    t_start = time.time()
    model = RandomForestClassifier(
        n_estimators=200, class_weight="balanced", random_state=42, n_jobs=-1
    )
    model.fit(X_train, y_train)
    training_time = time.time() - t_start
    print(f"Training completed in {training_time:.2f}s ({training_time/60:.2f} minutes).")

    print("\n--- 4. EVALUATING ON FRIDAY TEST SET ---")
    y_pred = model.predict(X_test)

    acc = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=["BENIGN (0)", "ATTACK (1)"], digits=6, output_dict=True)
    report_text = classification_report(y_test, y_pred, target_names=["BENIGN (0)", "ATTACK (1)"], digits=6)
    cm = confusion_matrix(y_test, y_pred)

    attack_recall = report["ATTACK (1)"]["recall"]
    attack_precision = report["ATTACK (1)"]["precision"]
    attack_f1 = report["ATTACK (1)"]["f1-score"]

    print("\n" + "=" * 80)
    print("               DAY-BASED HOLDOUT EVALUATION REPORT                     ")
    print("=" * 80)
    print(f"Overall Accuracy on Friday Holdout Set: {acc:.6f} ({acc * 100:.4f}%)\n")

    print("--- CLASSIFICATION REPORT ---")
    print(report_text)

    print("--- CONFUSION MATRIX ---")
    print(f"TN (True Negatives - Correct Benign)  : {cm[0][0]:,}")
    print(f"FP (False Positives - False Alarms)   : {cm[0][1]:,}")
    print(f"FN (False Negatives - Missed Attacks) : {cm[1][0]:,}")
    print(f"TP (True Positives - Caught Attacks)  : {cm[1][1]:,}\n")

    print("=" * 80)
    print("                     ATTACK RECALL COMPARISON                           ")
    print("=" * 80)
    print(f"Original 80/20 Random Split ATTACK Recall : 99.4903% (0.994903)")
    print(f"Day Holdout (Friday) ATTACK Recall        : {attack_recall * 100:.4f}% ({attack_recall:.6f})")
    print(f"Day Holdout (Friday) ATTACK Precision     : {attack_precision * 100:.4f}% ({attack_precision:.6f})")
    print(f"Day Holdout (Friday) ATTACK F1-Score      : {attack_f1 * 100:.4f}% ({attack_f1:.6f})")
    print("=" * 80)

    # Save diagnostic model artifact
    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(MODEL_OUT, "wb") as f:
        pickle.dump(model, f)
    file_size_mb = MODEL_OUT.stat().st_size / (1024 * 1024)

    print(f"\nDiagnostic model saved to : {MODEL_OUT.resolve()}")
    print(f"Model file size           : {file_size_mb:.2f} MB")
    print("=" * 80)


if __name__ == "__main__":
    validate_day_holdout()

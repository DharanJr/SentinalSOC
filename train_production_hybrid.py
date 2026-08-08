"""
Module 3 — PRODUCTION Model Training (Layer 1 + Layer 2, final)

PURPOSE
-------
The leave-one-day-out folds were validation-only diagnostics (each held out
one day to measure generalization). This script trains the FINAL production
models on ALL 5 days combined, which is what threat_detection.py will
actually load and use.

Locked-in design (per validated diagnostics):
- Layer 1: RandomForest, same hyperparameters as before, trained on all data.
- Layer 2: IsolationForest, trained on ALL-days BENIGN rows only.
- Threshold: 2nd percentile of Layer 2's train-BENIGN decision_function
  scores (chosen from the threshold sweep: best balance of recall gain vs.
  FPR discipline - worst-case FPR ~4.1% across validation folds).
- Combination rule (to be implemented in decision_engine.py, NOT here):
  ATTACK if Layer1==1 OR Layer2 anomaly score < threshold.

This script only trains and saves models + the threshold value. It does NOT
modify threat_detection.py or decision_engine.py.

OUTPUT:
    backend/ml/saved_models/production_rf_model.pkl
    backend/ml/saved_models/production_isolation_forest.pkl
    backend/ml/saved_models/production_layer2_threshold.txt

USAGE:
    .\\venv\\Scripts\\Activate.ps1
    python train_production_hybrid.py
"""
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest

INPUT_DIR = Path(__file__).resolve().parent / "datasets" / "CICIDS2017" / "raw" / "MachineLearningCVE"
OUT_DIR = Path(__file__).resolve().parent / "backend" / "ml" / "saved_models"
OUT_DIR.mkdir(parents=True, exist_ok=True)

TARGET_COLUMN = "is_attack"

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

ALL_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]

RF_PARAMS = dict(n_estimators=200, class_weight="balanced", random_state=42, n_jobs=-1)
IF_PARAMS = dict(n_estimators=200, random_state=42, n_jobs=-1, contamination="auto")
LOCKED_PERCENTILE = 2.0  # chosen from layer2_threshold_sweep.py results


def sanitize_label(lbl):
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


def load_and_clean_all():
    dfs = []
    for name in ALL_FILES:
        file_path = INPUT_DIR / name
        if not file_path.exists():
            raise FileNotFoundError(f"Raw CSV file not found: {file_path}")
        try:
            df = pd.read_csv(file_path, low_memory=False, encoding="cp1252")
        except Exception:
            df = pd.read_csv(file_path, low_memory=False, encoding="utf-8", errors="replace")
        df.columns = [c.strip() for c in df.columns]
        print(f"  loaded {name}: {len(df):,} rows")
        dfs.append(df)

    combined = pd.concat(dfs, ignore_index=True)
    label_col = [c for c in combined.columns if c.lower() == "label"][0]
    combined[label_col] = combined[label_col].apply(sanitize_label)

    before = len(combined)
    combined = combined.drop_duplicates()
    print(f"Dropped {before - len(combined):,} exact duplicates")

    num_cols = combined.select_dtypes(include=[np.number]).columns
    combined[num_cols] = combined[num_cols].replace([np.inf, -np.inf], np.nan)
    before = len(combined)
    combined = combined.dropna(subset=[c for c in FEATURE_COLUMNS + [label_col] if c in combined.columns])
    print(f"Dropped {before - len(combined):,} rows with NaN/inf")

    combined[TARGET_COLUMN] = (combined[label_col] != "BENIGN").astype(int)
    return combined, label_col


def main():
    print("=" * 80)
    print("  PRODUCTION HYBRID MODEL TRAINING (Layer 1 + Layer 2, all 5 days)")
    print("=" * 80)
    t0 = time.time()

    print("\nLoading and cleaning all 8 raw files...")
    df, label_col = load_and_clean_all()
    print(f"\nFinal dataset: {len(df):,} rows")
    print(f"  ATTACK: {int(df[TARGET_COLUMN].sum()):,}")
    print(f"  BENIGN: {int((df[TARGET_COLUMN]==0).sum()):,}")

    X = df[FEATURE_COLUMNS]
    y = df[TARGET_COLUMN]
    X_benign = df.loc[df[TARGET_COLUMN] == 0, FEATURE_COLUMNS]

    print(f"\n--- Training Layer 1 (RandomForest) on full dataset ---")
    print(f"Hyperparameters: {RF_PARAMS}")
    t_rf = time.time()
    rf = RandomForestClassifier(**RF_PARAMS)
    rf.fit(X, y)
    print(f"Trained in {time.time() - t_rf:.2f}s")

    print(f"\n--- Training Layer 2 (IsolationForest) on all-days BENIGN ---")
    print(f"Hyperparameters: {IF_PARAMS}")
    print(f"Training rows (BENIGN only): {len(X_benign):,}")
    t_if = time.time()
    iso = IsolationForest(**IF_PARAMS)
    iso.fit(X_benign)
    print(f"Trained in {time.time() - t_if:.2f}s")

    train_scores = iso.decision_function(X_benign)
    threshold = float(np.percentile(train_scores, LOCKED_PERCENTILE))
    print(f"\nLayer 2 threshold (locked at {LOCKED_PERCENTILE}th percentile "
          f"of train-BENIGN scores): {threshold:.6f}")

    rf_path = OUT_DIR / "production_rf_model.pkl"
    iso_path = OUT_DIR / "production_isolation_forest.pkl"
    threshold_path = OUT_DIR / "production_layer2_threshold.txt"

    joblib.dump(rf, rf_path)
    joblib.dump(iso, iso_path)
    threshold_path.write_text(str(threshold))

    print(f"\nSaved:")
    print(f"  {rf_path}")
    print(f"  {iso_path}")
    print(f"  {threshold_path}")

    print(f"\nFeature order (IMPORTANT - threat_detection.py must build input")
    print(f"vectors in this exact order):")
    print(FEATURE_COLUMNS)

    print(f"\nTotal time: {(time.time()-t0)/60:.2f} min")
    print("\nNext step: wire these into backend/modules/threat_detection.py")
    print("using the OR-combination rule documented in train_production_hybrid.py's docstring.")


if __name__ == "__main__":
    main()

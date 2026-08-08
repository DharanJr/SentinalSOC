"""
Module 3 — Threshold Sweep for Isolation Forest (Layer 2)

PURPOSE
-------
The fixed 1st-percentile threshold in layer2_isolation_forest_cv.py gave
mixed hybrid results (Wednesday: strong gain, Friday: modest gain at high
FP cost, Tuesday/Thursday: little gain). This sweeps several thresholds to
check whether a different cutoff meaningfully improves Friday without
destroying precision, using the SAME leakage-free rule: thresholds are
computed only from train-BENIGN scores, never from test-set labels.

This is the FINAL Module 3 diagnostic before locking in the hybrid design
and moving on to Module 4 / migration. Does not retrain Layer 1 (reuses
saved fold models). Refits Layer 2 per fold (same as before) since raw
score arrays weren't persisted by the previous run.

USAGE:
    .\\venv\\Scripts\\Activate.ps1
    python layer2_threshold_sweep.py
"""
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

INPUT_DIR = Path(__file__).resolve().parent / "datasets" / "CICIDS2017" / "raw" / "MachineLearningCVE"
DIAG_DIR = Path(__file__).resolve().parent / "backend" / "ml" / "diagnostics"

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

DAY_GROUPS = {
    "Tuesday":   ["Tuesday-WorkingHours.pcap_ISCX.csv"],
    "Wednesday": ["Wednesday-workingHours.pcap_ISCX.csv"],
    "Thursday":  ["Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
                  "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv"],
    "Friday":    ["Friday-WorkingHours-Morning.pcap_ISCX.csv",
                  "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
                  "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"],
}
ALL_DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]

IF_PARAMS = dict(n_estimators=200, random_state=42, n_jobs=-1, contamination="auto")
PERCENTILES_TO_TEST = [0.5, 1.0, 2.0, 5.0, 10.0]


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


def load_and_clean_file_group(file_names):
    dfs = []
    for name in file_names:
        file_path = INPUT_DIR / name
        try:
            df = pd.read_csv(file_path, low_memory=False, encoding="cp1252")
        except Exception:
            df = pd.read_csv(file_path, low_memory=False, encoding="utf-8", errors="replace")
        df.columns = [c.strip() for c in df.columns]
        dfs.append(df)
    combined = pd.concat(dfs, ignore_index=True)
    label_col = [c for c in combined.columns if c.lower() == "label"][0]
    combined[label_col] = combined[label_col].apply(sanitize_label)
    combined = combined.drop_duplicates()
    num_cols = combined.select_dtypes(include=[np.number]).columns
    combined[num_cols] = combined[num_cols].replace([np.inf, -np.inf], np.nan)
    combined = combined.dropna(subset=[c for c in FEATURE_COLUMNS + [label_col] if c in combined.columns])
    combined[TARGET_COLUMN] = (combined[label_col] != "BENIGN").astype(int)
    return combined, label_col


def run_fold(held_out_day):
    print(f"\n{'='*80}\nFOLD: {held_out_day}\n{'='*80}")
    rf_path = DIAG_DIR / f"loo_cv_fold_{held_out_day.lower()}.pkl"
    if not rf_path.exists():
        print(f"SKIP: no saved model at {rf_path}")
        return []
    rf_model = joblib.load(rf_path)

    train_days = [d for d in ALL_DAYS if d != held_out_day]
    train_files = [f for d in train_days for f in DAY_GROUPS.get(d, [])]
    test_files = DAY_GROUPS.get(held_out_day, [])
    if not test_files:
        print("SKIP: Monday has no attack rows")
        return []

    train_df, label_col = load_and_clean_file_group(train_files)
    test_df, _ = load_and_clean_file_group(test_files)

    X_train_benign = train_df.loc[train_df[TARGET_COLUMN] == 0, FEATURE_COLUMNS]
    X_test = test_df[FEATURE_COLUMNS]
    y_test = test_df[TARGET_COLUMN].reset_index(drop=True).values
    test_labels = test_df[label_col].reset_index(drop=True)

    if y_test.sum() == 0:
        print("SKIP: no attack rows in test")
        return []

    iso = IsolationForest(**IF_PARAMS)
    iso.fit(X_train_benign)
    train_scores = iso.decision_function(X_train_benign)
    test_scores = iso.decision_function(X_test)
    layer1_pred = rf_model.predict(X_test)

    rows = []
    for pct in PERCENTILES_TO_TEST:
        threshold = np.percentile(train_scores, pct)
        layer2_pred = (test_scores < threshold).astype(int)
        hybrid_pred = ((layer1_pred == 1) | (layer2_pred == 1)).astype(int)

        tp = int(((y_test == 1) & (hybrid_pred == 1)).sum())
        fn = int(((y_test == 1) & (hybrid_pred == 0)).sum())
        tn = int(((y_test == 0) & (hybrid_pred == 0)).sum())
        fp = int(((y_test == 0) & (hybrid_pred == 1)).sum())
        recall = tp / (tp + fn) if (tp + fn) else 0
        precision = tp / (tp + fp) if (tp + fp) else 0
        fpr = fp / (fp + tn) if (fp + tn) else 0

        print(f"  pct={pct:5.1f}  hybrid_recall={recall:.4%}  hybrid_precision={precision:.4%}  "
              f"hybrid_FPR={fpr:.4%}  TP={tp} FN={fn} FP={fp}")
        rows.append(dict(fold=held_out_day, percentile=pct, recall=recall,
                          precision=precision, fpr=fpr, tp=tp, fn=fn, fp=fp, tn=tn))
    return rows


def main():
    print("MODULE 3 FINAL CHECK — Isolation Forest threshold sweep")
    t0 = time.time()
    all_rows = []
    for day in ALL_DAYS:
        all_rows.extend(run_fold(day))

    df = pd.DataFrame(all_rows)
    print(f"\n{'='*80}\nFULL SWEEP TABLE\n{'='*80}")
    print(df.to_string(index=False))

    out_path = DIAG_DIR / "layer2_threshold_sweep.csv"
    df.to_csv(out_path, index=False)
    print(f"\nSaved to: {out_path}")
    print(f"Total time: {(time.time()-t0)/60:.2f} min")
    print("\nThis is the FINAL Module 3 diagnostic. Pick the best percentile per")
    print("fold (or one fixed value overall) and lock in the hybrid design.")
    print("Next step: wire into backend/modules/threat_detection.py")


if __name__ == "__main__":
    main()

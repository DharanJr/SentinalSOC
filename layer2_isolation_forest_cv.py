"""
Module 3 — Layer 2 Validation: Isolation Forest + Hybrid Evaluation

PURPOSE
-------
Adds the novelty-detection layer on top of the already-validated Layer 1
(RandomForest) leave-one-day-out results, and measures the HYBRID
(Layer1 OR Layer2) recall against the Layer1-only baseline per fold.

Reuses the RandomForest models already saved by leave_one_day_out_cv.py at
backend/ml/diagnostics/loo_cv_fold_<day>.pkl — does NOT retrain Layer 1.

DATA PER FOLD
-------------
- Layer 1 (already trained): loaded from disk, not retrained.
- Layer 2 (Isolation Forest): fit ONLY on BENIGN rows of the same 4 training
  days used in that fold's Layer 1 model. Held-out day's rows (BENIGN or
  ATTACK) never touch Layer 2 fitting - identical leakage boundary as Layer 1.

THRESHOLD SELECTION (leakage-free)
-----------------------------------
Isolation Forest's anomaly cutoff is chosen using ONLY the training BENIGN
score distribution: the 1st percentile of decision_function scores on
TRAIN-BENIGN becomes the flag threshold (scores below it = anomalous).
This is fixed BEFORE looking at any held-out fold label.

METRICS PER FOLD
-----------------
- Layer 2 alone: false-positive rate on held-out BENIGN, recall on held-out
  ATTACK (including specifically the attack types Layer 1 missed)
- Hybrid (Layer1 OR Layer2): overall ATTACK recall, BENIGN false-positive
  rate - compared directly against the Layer1-only numbers already produced.

DOES NOT MODIFY: decision_engine.py, train_model.py, saved_models/model.pkl,
or any Layer 1 fold model.

USAGE:
    .\\venv\\Scripts\\Activate.ps1
    python layer2_isolation_forest_cv.py
"""
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

# ---------------------------------------------------------------------------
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
    "Monday":    ["Monday-WorkingHours.pcap_ISCX.csv"],
    "Tuesday":   ["Tuesday-WorkingHours.pcap_ISCX.csv"],
    "Wednesday": ["Wednesday-workingHours.pcap_ISCX.csv"],
    "Thursday":  ["Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
                  "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv"],
    "Friday":    ["Friday-WorkingHours-Morning.pcap_ISCX.csv",
                  "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
                  "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"],
}

IF_PARAMS = dict(n_estimators=200, random_state=42, n_jobs=-1, contamination="auto")
THRESHOLD_PERCENTILE = 1.0  # 1st percentile of train-BENIGN scores


def sanitize_label(lbl: str) -> str:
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
        if not file_path.exists():
            raise FileNotFoundError(f"Raw CSV file not found: {file_path}")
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
    print("\n" + "=" * 80)
    print(f"FOLD: holding out {held_out_day}")
    print("=" * 80)

    rf_path = DIAG_DIR / f"loo_cv_fold_{held_out_day.lower()}.pkl"
    if not rf_path.exists():
        print(f"SKIP: no saved Layer 1 model found at {rf_path}")
        return None

    rf_model = joblib.load(rf_path)

    train_days = [d for d in DAY_GROUPS if d != held_out_day]
    train_files = [f for d in train_days for f in DAY_GROUPS[d]]
    test_files = DAY_GROUPS[held_out_day]

    t0 = time.time()
    train_df, label_col = load_and_clean_file_group(train_files)
    test_df, _ = load_and_clean_file_group(test_files)
    print(f"Loaded + cleaned in {time.time() - t0:.2f}s")

    X_train_benign = train_df.loc[train_df[TARGET_COLUMN] == 0, FEATURE_COLUMNS]
    print(f"Layer 2 train (BENIGN only): {len(X_train_benign):,} rows")

    X_test = test_df[FEATURE_COLUMNS]
    y_test = test_df[TARGET_COLUMN].reset_index(drop=True)
    test_labels = test_df[label_col].reset_index(drop=True)

    if len(test_df) == 0 or y_test.sum() == 0:
        print(f"SKIP: {held_out_day} has no ATTACK rows, not informative for this comparison.")
        return None

    print(f"Fitting IsolationForest ({IF_PARAMS})...")
    t_start = time.time()
    iso = IsolationForest(**IF_PARAMS)
    iso.fit(X_train_benign)
    print(f"Fit in {time.time() - t_start:.2f}s")

    # Threshold from TRAIN-BENIGN scores only (leakage-free)
    train_scores = iso.decision_function(X_train_benign)
    threshold = np.percentile(train_scores, THRESHOLD_PERCENTILE)
    print(f"Anomaly threshold (train-BENIGN {THRESHOLD_PERCENTILE}th pct): {threshold:.6f}")

    test_scores = iso.decision_function(X_test)
    layer2_pred = (test_scores < threshold).astype(int)  # 1 = anomalous/flagged

    # Layer 1 predictions on the same test set
    layer1_pred = rf_model.predict(X_test)

    hybrid_pred = ((layer1_pred == 1) | (layer2_pred == 1)).astype(int)

    def metrics(y_true, y_pred, name):
        tp = int(((y_true == 1) & (y_pred == 1)).sum())
        fn = int(((y_true == 1) & (y_pred == 0)).sum())
        tn = int(((y_true == 0) & (y_pred == 0)).sum())
        fp = int(((y_true == 0) & (y_pred == 1)).sum())
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        print(f"{name:12s} recall={recall:.4%}  precision={precision:.4%}  "
              f"FPR={fpr:.4%}  TP={tp} FN={fn} FP={fp} TN={tn}")
        return dict(fold=held_out_day, layer=name, recall=recall, precision=precision,
                     fpr=fp / (fp + tn) if (fp + tn) else 0.0, tp=tp, fn=fn, fp=fp, tn=tn)

    print()
    m1 = metrics(y_test.values, layer1_pred, "Layer1")
    m2 = metrics(y_test.values, layer2_pred, "Layer2")
    m3 = metrics(y_test.values, hybrid_pred, "Hybrid")

    # Recall specifically on attack types Layer 1 missed
    print("\nPer-attack-type recall, Layer1 vs Hybrid:")
    fold_df = pd.DataFrame({"true_label": test_labels, "y_true": y_test.values,
                             "l1": layer1_pred, "hybrid": hybrid_pred})
    for label_name, group in fold_df[fold_df["y_true"] == 1].groupby("true_label"):
        r1 = (group["l1"] == 1).mean()
        rh = (group["hybrid"] == 1).mean()
        print(f"  {label_name:35s} n={len(group):7d}  Layer1={r1:.4%}  Hybrid={rh:.4%}  "
              f"(+{(rh-r1)*100:.2f}pp)")

    return [m1, m2, m3]


def main():
    print("=" * 80)
    print("  LAYER 2 (ISOLATION FOREST) + HYBRID EVALUATION")
    print("  Reuses saved Layer 1 models - does not retrain RandomForest")
    print("=" * 80)

    t0 = time.time()
    all_rows = []
    for day in DAY_GROUPS:
        result = run_fold(day)
        if result:
            all_rows.extend(result)

    if not all_rows:
        print("No folds produced results.")
        return

    summary_df = pd.DataFrame(all_rows)
    print("\n" + "=" * 80)
    print("SUMMARY: Layer1 vs Layer2 vs Hybrid, all folds")
    print("=" * 80)
    print(summary_df.pivot(index="fold", columns="layer", values=["recall", "precision", "fpr"])
          .to_string())

    out_path = DIAG_DIR / "layer2_hybrid_summary.csv"
    summary_df.to_csv(out_path, index=False)
    print(f"\nSaved to: {out_path}")
    print(f"Total time: {(time.time()-t0)/60:.2f} min")


if __name__ == "__main__":
    main()

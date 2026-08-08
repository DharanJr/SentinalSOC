"""
Module 3 — Layer 1 Validation: Leave-One-Day-Out Cross-Validation

PURPOSE
-------
Extends the single Friday-holdout diagnostic (validate_day_holdout.py, which
found 7.12% ATTACK recall vs. 99.49% on a random split) into a full 5-fold
rotation: each of the 5 CICIDS2017 days is held out once, trained on the
other 4, and evaluated — with a per-attack-type breakdown per fold.

This produces the final, trustworthy Layer 1 (Random Forest) numbers that
will be compared against the Layer 2 (Isolation Forest) hybrid results in a
later step. It does NOT implement Layer 2 and does NOT touch decision_engine.py.

DAY GROUPING
------------
Thursday's two files (WebAttacks + Infiltration) are treated as a single
"day" fold, matching how validate_day_holdout.py grouped them for training.
This gives exactly 5 folds:
    Fold 1: hold out Monday
    Fold 2: hold out Tuesday
    Fold 3: hold out Wednesday
    Fold 4: hold out Thursday (both files)
    Fold 5: hold out Friday   (all three files)   <- directly comparable
                                                       to the 7.12% baseline

LEAKAGE PREVENTION
-------------------
- Cleaning (dedup, inf->NaN, dropna) is done PER FOLD, on the train and test
  groups of that fold only — never across the held-out boundary.
- Deduplication logic is copied verbatim in spirit from validate_day_holdout.py
  (drop_duplicates on full raw columns, no source-file tag included, unlike
  the earlier buggy companion script) so fold 5's numbers should reproduce
  the already-validated 7.12% baseline.
- No BENIGN or ATTACK row from a held-out day is ever used for fitting in
  that fold.

WHAT THIS SCRIPT DOES NOT DO
------------------------------
- Does not modify train_model.py, decision_engine.py, or saved_models/model.pkl
- Does not implement Isolation Forest (that is the next planned step)
- Does not select or apply any hybrid decision threshold

OUTPUT
------
- Console: per-fold classification report, confusion matrix, per-attack-type
  recall breakdown, and a final summary table across all 5 folds.
- Disk: backend/ml/diagnostics/loo_cv_fold_<day>.pkl (trained model per fold)
        backend/ml/diagnostics/loo_cv_summary.csv (aggregated metrics)

USAGE (run manually, not automated — expect ~25-30 min total for 5 folds
based on the ~5 min single-fold training time already observed):
    .\\venv\\Scripts\\Activate.ps1
    python leave_one_day_out_cv.py
"""
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

# ---------------------------------------------------------------------------
# CONFIG — paths mirror validate_day_holdout.py exactly
# ---------------------------------------------------------------------------
INPUT_DIR = Path(__file__).resolve().parent / "datasets" / "CICIDS2017" / "raw" / "MachineLearningCVE"
OUT_DIR = Path(__file__).resolve().parent / "backend" / "ml" / "diagnostics"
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

# Day -> file group. Thursday's two files are one fold, matching
# validate_day_holdout.py's training grouping.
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

RF_PARAMS = dict(n_estimators=200, class_weight="balanced", random_state=42, n_jobs=-1)


def sanitize_label(lbl: str) -> str:
    """Identical to validate_day_holdout.py — standardizes Web Attack labels."""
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
    """Mirrors validate_day_holdout.py's load_and_clean_file_group exactly,
    including encoding fallback and duplicate-drop on raw columns only
    (no source-file tag), so results stay consistent with the already
    validated 7.12% Friday baseline."""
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

    train_days = [d for d in DAY_GROUPS if d != held_out_day]
    train_files = [f for d in train_days for f in DAY_GROUPS[d]]
    test_files = DAY_GROUPS[held_out_day]

    print(f"Train days: {train_days}")
    print(f"Test day:   {held_out_day}")

    t0 = time.time()
    train_df, label_col = load_and_clean_file_group(train_files)
    test_df, _ = load_and_clean_file_group(test_files)
    print(f"Loaded + cleaned in {time.time() - t0:.2f}s")
    print(f"Train: {len(train_df):,} rows | ATTACK={int(train_df[TARGET_COLUMN].sum()):,} "
          f"BENIGN={int((train_df[TARGET_COLUMN]==0).sum()):,}")
    print(f"Test:  {len(test_df):,} rows | ATTACK={int(test_df[TARGET_COLUMN].sum()):,} "
          f"BENIGN={int((test_df[TARGET_COLUMN]==0).sum()):,}")

    X_train, y_train = train_df[FEATURE_COLUMNS], train_df[TARGET_COLUMN]
    X_test, y_test = test_df[FEATURE_COLUMNS], test_df[TARGET_COLUMN]
    test_labels = test_df[label_col].reset_index(drop=True)

    print(f"Training RandomForest ({RF_PARAMS})...")
    t_start = time.time()
    model = RandomForestClassifier(**RF_PARAMS)
    model.fit(X_train, y_train)
    train_time = time.time() - t_start
    print(f"Trained in {train_time:.2f}s")

    y_pred = model.predict(X_test)

    acc = accuracy_score(y_test, y_pred)
    report = classification_report(
        y_test, y_pred, target_names=["BENIGN (0)", "ATTACK (1)"],
        digits=6, output_dict=True, zero_division=0,
    )
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()

    print(f"\nAccuracy: {acc:.6f}")
    print(f"ATTACK recall:    {report['ATTACK (1)']['recall']:.6f}")
    print(f"ATTACK precision: {report['ATTACK (1)']['precision']:.6f}")
    print(f"ATTACK f1:        {report['ATTACK (1)']['f1-score']:.6f}")
    print(f"TN={tn} FP={fp} FN={fn} TP={tp}")

    # Per-attack-type recall within this fold's test day
    print("\nPer-attack-type recall (this fold):")
    per_type_rows = []
    fold_df = pd.DataFrame({"true_label": test_labels, "y_true": y_test.reset_index(drop=True),
                             "y_pred": y_pred})
    for label_name, group in fold_df[fold_df["y_true"] == 1].groupby("true_label"):
        recall = (group["y_pred"] == 1).mean()
        print(f"  {label_name:35s} n={len(group):7d}  recall={recall:.4%}")
        per_type_rows.append({"fold": held_out_day, "attack_type": label_name,
                               "n": len(group), "recall": recall})

    model_path = OUT_DIR / f"loo_cv_fold_{held_out_day.lower()}.pkl"
    import joblib
    joblib.dump(model, model_path)
    print(f"\nSaved fold model to: {model_path}")

    return {
        "fold": held_out_day,
        "train_rows": len(train_df),
        "test_rows": len(test_df),
        "test_attack_rows": int(y_test.sum()),
        "test_benign_rows": int((y_test == 0).sum()),
        "accuracy": acc,
        "attack_recall": report["ATTACK (1)"]["recall"],
        "attack_precision": report["ATTACK (1)"]["precision"],
        "attack_f1": report["ATTACK (1)"]["f1-score"],
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        "train_time_sec": train_time,
    }, per_type_rows


def main():
    print("=" * 80)
    print("  LEAVE-ONE-DAY-OUT CROSS-VALIDATION — LAYER 1 (RANDOM FOREST)")
    print("=" * 80)
    print("5 folds, one per day. Fold 'Friday' should reproduce the already")
    print("validated 7.12% ATTACK recall baseline from validate_day_holdout.py.")

    t0 = time.time()
    fold_summaries = []
    per_type_all = []

    for day in DAY_GROUPS:
        summary, per_type = run_fold(day)
        fold_summaries.append(summary)
        per_type_all.extend(per_type)

    summary_df = pd.DataFrame(fold_summaries)
    per_type_df = pd.DataFrame(per_type_all)

    print("\n" + "=" * 80)
    print("SUMMARY ACROSS ALL 5 FOLDS")
    print("=" * 80)
    print(summary_df[["fold", "test_attack_rows", "accuracy", "attack_recall",
                       "attack_precision", "attack_f1", "fn", "tp"]].to_string(index=False))

    friday_row = summary_df[summary_df["fold"] == "Friday"]
    if not friday_row.empty:
        recall_pct = friday_row["attack_recall"].values[0] * 100
        print(f"\nFriday fold ATTACK recall: {recall_pct:.4f}%  "
              f"(compare against validated baseline: 7.1233%)")
        if abs(recall_pct - 7.1233) > 1.0:
            print("WARNING: Friday fold result diverges from the validated baseline "
                  "by more than 1 point — check cleaning logic before trusting other folds.")

    summary_path = OUT_DIR / "loo_cv_summary.csv"
    per_type_path = OUT_DIR / "loo_cv_per_attack_type.csv"
    summary_df.to_csv(summary_path, index=False)
    per_type_df.to_csv(per_type_path, index=False)
    print(f"\nSaved summary to: {summary_path}")
    print(f"Saved per-attack-type breakdown to: {per_type_path}")
    print(f"\nTotal script time: {(time.time() - t0)/60:.2f} minutes")


if __name__ == "__main__":
    main()

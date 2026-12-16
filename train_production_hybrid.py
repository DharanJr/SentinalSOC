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
import argparse
import gc
import os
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
DEFAULT_N_JOBS = max(1, int(os.environ.get("TRAIN_N_JOBS", "2")))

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

RF_PARAMS = dict(n_estimators=200, class_weight="balanced", random_state=42, n_jobs=DEFAULT_N_JOBS)
IF_PARAMS = dict(n_estimators=200, random_state=42, n_jobs=DEFAULT_N_JOBS, contamination="auto")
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


def _downcast_integers_lossless(df: pd.DataFrame) -> pd.DataFrame:
    """Losslessly narrow integer columns per file without altering float64 precision."""
    if len(df) == 0:
        return df
    for col in df.select_dtypes(include=["integer"]).columns:
        cmin = df[col].min()
        cmax = df[col].max()
        if cmin >= -128 and cmax <= 127:
            df[col] = df[col].astype(np.int8)
        elif cmin >= -32768 and cmax <= 32767:
            df[col] = df[col].astype(np.int16)
        elif cmin >= -2147483648 and cmax <= 2147483647:
            df[col] = df[col].astype(np.int32)
    return df


def load_and_clean_all():
    dfs = []
    label_col = None
    missing_label_total = 0
    inf_nan_total = 0
    intra_dups_total = 0

    for name in ALL_FILES:
        file_path = INPUT_DIR / name
        if not file_path.exists():
            raise FileNotFoundError(f"Raw CSV file not found: {file_path}")
        try:
            df = pd.read_csv(file_path, low_memory=False, encoding="cp1252")
        except Exception:
            df = pd.read_csv(
                file_path, low_memory=False, encoding="utf-8", encoding_errors="replace"
            )
        df.columns = [c.strip() for c in df.columns]
        file_label_cols = [c for c in df.columns if c.lower() == "label"]
        if not file_label_cols:
            raise ValueError(f"Missing label column in {name}")
        file_label_col = file_label_cols[0]
        if label_col is None:
            label_col = file_label_col

        missing_feats = [c for c in FEATURE_COLUMNS if c not in df.columns]
        if missing_feats:
            raise ValueError(f"Missing feature columns in {name}: {missing_feats}")

        raw_rows = len(df)
        # Keep only required feature + label columns before cleaning
        df = df[FEATURE_COLUMNS + [file_label_col]]

        # Remove genuinely missing or blank labels before sanitize_label()
        raw_labels = df[file_label_col]
        missing_label_mask = raw_labels.isna() | (raw_labels.astype(str).str.strip() == "")
        if missing_label_mask.any():
            missing_label_total += int(missing_label_mask.sum())
            df = df.loc[~missing_label_mask].copy()

        df[file_label_col] = df[file_label_col].apply(sanitize_label)

        # Clean inf/NaN and intra-file duplicates per file to bound concat memory
        num_cols = df.select_dtypes(include=[np.number]).columns
        df[num_cols] = df[num_cols].replace([np.inf, -np.inf], np.nan)
        before_na = len(df)
        df = df.dropna(subset=FEATURE_COLUMNS + [file_label_col])
        inf_nan_total += before_na - len(df)

        before_dup = len(df)
        df = df.drop_duplicates()
        intra_dups_total += before_dup - len(df)

        # Narrow integers losslessly per file; keep float64 intact until after cross-file dedup.
        df = _downcast_integers_lossless(df)

        print(f"  loaded {name}: {raw_rows:,} raw -> {len(df):,} clean rows")
        dfs.append(df)
        del df

    combined = pd.concat(dfs, ignore_index=True)
    dfs.clear()
    del dfs
    gc.collect()

    before = len(combined)
    combined = combined.drop_duplicates()
    cross_dups = before - len(combined)
    gc.collect()

    print(f"Dropped {missing_label_total:,} rows with missing/blank labels")
    print(f"Dropped {inf_nan_total:,} rows with NaN/inf")
    print(f"Dropped {intra_dups_total + cross_dups:,} exact duplicates")

    y = (combined[label_col] != "BENIGN").to_numpy(dtype=np.int8)

    # Copy features column-by-column into float32 to avoid a full float64 copy
    n_rows = len(combined)
    X = np.empty((n_rows, len(FEATURE_COLUMNS)), dtype=np.float32)
    for idx, col in enumerate(FEATURE_COLUMNS):
        X[:, idx] = combined[col].to_numpy(dtype=np.float32, copy=False)

    del combined
    gc.collect()
    return X, y


def main(n_jobs: int = DEFAULT_N_JOBS):
    n_jobs = max(1, int(n_jobs))
    rf_params = {**RF_PARAMS, "n_jobs": n_jobs}
    if_params = {**IF_PARAMS, "n_jobs": n_jobs}

    print("=" * 80)
    print("  PRODUCTION HYBRID MODEL TRAINING (Layer 1 + Layer 2, all 5 days)")
    print("=" * 80)
    t0 = time.time()

    print("\nLoading and cleaning all 8 raw files...")
    X, y = load_and_clean_all()
    n_total = len(y)
    n_attack = int(y.sum())
    n_benign = n_total - n_attack
    print(f"\nFinal dataset: {n_total:,} rows (X dtype={X.dtype})")
    print(f"  ATTACK: {n_attack:,}")
    print(f"  BENIGN: {n_benign:,}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rf_path = OUT_DIR / "production_rf_model.pkl"
    iso_path = OUT_DIR / "production_isolation_forest.pkl"
    threshold_path = OUT_DIR / "production_layer2_threshold.txt"

    pid = os.getpid()
    rf_tmp = OUT_DIR / f".{rf_path.name}.{pid}.tmp"
    iso_tmp = OUT_DIR / f".{iso_path.name}.{pid}.tmp"
    threshold_tmp = OUT_DIR / f".{threshold_path.name}.{pid}.tmp"
    staged_pairs = [
        (rf_tmp, rf_path),
        (iso_tmp, iso_path),
        (threshold_tmp, threshold_path),
    ]

    try:
        print(f"\n--- Training Layer 1 (RandomForest) on full dataset ---")
        print(f"Hyperparameters: {rf_params}")
        t_rf = time.time()
        rf = RandomForestClassifier(**rf_params)
        rf.fit(X, y)
        print(f"Trained in {time.time() - t_rf:.2f}s")

        # Stage Layer 1 to a temp file immediately and free it before allocating X_benign.
        joblib.dump(rf, rf_tmp)
        del rf
        gc.collect()
        print(f"Staged Layer 1 model: {rf_tmp}")

        benign_mask = y == 0
        del y
        X_benign = np.ascontiguousarray(X[benign_mask], dtype=np.float32)
        del X, benign_mask
        gc.collect()

        print(f"\n--- Training Layer 2 (IsolationForest) on all-days BENIGN ---")
        print(f"Hyperparameters: {if_params}")
        print(f"Training rows (BENIGN only): {len(X_benign):,}")
        t_if = time.time()
        iso = IsolationForest(**if_params)
        iso.fit(X_benign)
        print(f"Trained in {time.time() - t_if:.2f}s")

        train_scores = iso.decision_function(X_benign)
        del X_benign
        gc.collect()
        threshold = float(np.percentile(train_scores, LOCKED_PERCENTILE))
        del train_scores
        gc.collect()
        print(f"\nLayer 2 threshold (locked at {LOCKED_PERCENTILE}th percentile "
              f"of train-BENIGN scores): {threshold:.6f}")

        joblib.dump(iso, iso_tmp)
        del iso
        gc.collect()
        threshold_tmp.write_text(str(threshold))

        # Verify all staged artifacts exist and are non-empty before promoting.
        for tmp_file, _ in staged_pairs:
            if not tmp_file.exists() or tmp_file.stat().st_size == 0:
                raise RuntimeError(f"Staged artifact missing or empty: {tmp_file}")

        for tmp_file, prod_file in staged_pairs:
            os.replace(tmp_file, prod_file)
    finally:
        for tmp_file, _ in staged_pairs:
            tmp_file.unlink(missing_ok=True)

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
    parser = argparse.ArgumentParser(description="Train SentinelSOC production hybrid models.")
    parser.add_argument(
        "--n-jobs",
        type=int,
        default=DEFAULT_N_JOBS,
        help=f"Parallel worker count for estimators (default: {DEFAULT_N_JOBS}, or TRAIN_N_JOBS env var).",
    )
    args = parser.parse_args()
    main(n_jobs=args.n_jobs)

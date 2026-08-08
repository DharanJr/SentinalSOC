"""
SentinelSOC — Day-Holdout Diagnostic (companion to validate_day_holdout.py)

PURPOSE
-------
The base day-holdout run showed:
    ATTACK precision: 99.44%   |   ATTACK recall: 7.12%
High precision + collapsed recall suggests the model has essentially never
seen Friday's attack *types* during training (PortScan / Bot / DDoS-LOIT),
rather than a threshold or calibration issue.

This script re-trains an IDENTICAL model (same hyperparameters, same
random_state=42, same Mon-Thu / Fri split) so the result is reproducible,
but additionally:
    1. Preserves per-file origin (day + attack scenario) for every row,
       since CICIDS2017's Friday files are attack-type-specific:
         - Friday-WorkingHours-Morning.pcap_ISCX.csv            -> Bot
         - Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv -> PortScan
         - Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv     -> DDoS
    2. Reports ATTACK recall broken down PER SOURCE FILE (i.e. per attack
       type), not just an aggregate Friday number.
    3. Saves predict_proba() scores for every false negative, and prints
       their distribution, to distinguish:
         - probabilities clustered near 0.4-0.5  -> partially recoverable
           via threshold tuning
         - probabilities clustered near 0.0-0.1  -> genuine feature-space
           mismatch; threshold tuning won't fix it, training data needs
           these attack types represented
    4. Saves the trained diagnostic model + Friday predictions/probabilities
       to disk under backend/ml/diagnostics/ (NOT saved_models/model.pkl —
       this never touches the production model).

DOES NOT MODIFY:
    - backend/ml/train_model.py
    - backend/ml/saved_models/model.pkl (production model)
    - backend/ml/validate_day_holdout.py
    - any raw dataset file

RUNTIME: comparable to validate_day_holdout.py (~1.9M row RandomForest
train), expect several minutes. Run manually per project policy.
"""

import glob
import os
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

# ---------------------------------------------------------------------------
# CONFIG — adjust RAW_DIR only if your folder layout differs
# ---------------------------------------------------------------------------
RAW_DIR = os.path.join("datasets", "CICIDS2017", "raw", "MachineLearningCVE")
OUT_DIR = os.path.join("backend", "ml", "diagnostics")
os.makedirs(OUT_DIR, exist_ok=True)

TRAIN_DAY_KEYWORDS = ["Monday", "Tuesday", "Wednesday", "Thursday"]
TEST_DAY_KEYWORD = "Friday"

RF_PARAMS = dict(
    n_estimators=200,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1,
)


def clean_columns(df):
    """Strip leading/trailing whitespace from column names (known dataset quirk)."""
    df.columns = df.columns.str.strip()
    return df


def load_day_files(keyword):
    """Load and concatenate all raw CSVs whose filename contains `keyword`,
    tagging each row with its source filename for later per-file breakdown."""
    pattern = os.path.join(RAW_DIR, f"*{keyword}*.csv")
    files = sorted(glob.glob(pattern))
    if not files:
        raise FileNotFoundError(
            f"No files matched pattern '{pattern}'. "
            f"Check RAW_DIR / filenames in your MachineLearningCVE folder."
        )
    frames = []
    for f in files:
        print(f"  loading {os.path.basename(f)}")
        df = pd.read_csv(f, low_memory=False)
        df = clean_columns(df)
        df["__source_file"] = os.path.basename(f)
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def basic_clean(df):
    """Mirror the known cleaning steps: drop exact duplicates, handle inf/-inf,
    drop fully-blank rows. Keeps this diagnostic consistent with the
    production cleaning logic described in the project handoff."""
    before = len(df)
    df = df.drop_duplicates()
    print(f"  dropped {before - len(df)} exact duplicate rows")

    df = df.replace([np.inf, -np.inf], np.nan)

    label_col = "Label"
    non_label_cols = [c for c in df.columns if c not in (label_col, "__source_file")]
    before = len(df)
    df = df.dropna(subset=non_label_cols, how="all")
    print(f"  dropped {before - len(df)} fully-blank feature rows")

    # Row-level NaNs remaining (from inf conversion) -> drop those rows,
    # since RandomForestClassifier cannot handle NaN.
    before = len(df)
    df = df.dropna(subset=non_label_cols)
    print(f"  dropped {before - len(df)} rows with remaining NaN values")

    return df


def main():
    t0 = time.time()

    print("Loading TRAIN days (Monday-Thursday)...")
    train_frames = []
    for kw in TRAIN_DAY_KEYWORDS:
        train_frames.append(load_day_files(kw))
    train_df = pd.concat(train_frames, ignore_index=True)
    print(f"Train raw shape: {train_df.shape}")

    print("\nLoading TEST day (Friday)...")
    test_df = load_day_files(TEST_DAY_KEYWORD)
    print(f"Test raw shape: {test_df.shape}")

    print("\nCleaning TRAIN...")
    train_df = basic_clean(train_df)
    print("\nCleaning TEST...")
    test_df = basic_clean(test_df)

    label_col = "Label"

    # Binary label
    train_df["label_binary"] = np.where(train_df[label_col].str.strip() == "BENIGN", 0, 1)
    test_df["label_binary"] = np.where(test_df[label_col].str.strip() == "BENIGN", 0, 1)

    # Keep source file + original multiclass label for later breakdown, then drop from features
    test_sources = test_df["__source_file"].reset_index(drop=True)
    test_multiclass = test_df[label_col].str.strip().reset_index(drop=True)

    drop_cols = [label_col, "__source_file", "label_binary"]
    feature_cols = [c for c in train_df.columns if c not in drop_cols]

    # Align test columns to train columns (defensive, in case of stray col diffs)
    feature_cols = [c for c in feature_cols if c in test_df.columns]

    X_train = train_df[feature_cols]
    y_train = train_df["label_binary"]
    X_test = test_df[feature_cols]
    y_test = test_df["label_binary"].reset_index(drop=True)

    print(f"\nFeature count: {len(feature_cols)}")
    print(f"Train: {X_train.shape}, ATTACK={int(y_train.sum())}, BENIGN={int((y_train==0).sum())}")
    print(f"Test:  {X_test.shape}, ATTACK={int(y_test.sum())}, BENIGN={int((y_test==0).sum())}")

    print("\nTRAINING RANDOM FOREST CLASSIFIER (TRAIN SET ONLY)")
    print(f"Hyperparameters: {RF_PARAMS}")
    train_start = time.time()
    clf = RandomForestClassifier(**RF_PARAMS)
    clf.fit(X_train, y_train)
    print(f"Training time: {time.time() - train_start:.2f} seconds")

    print("\nPredicting on Friday holdout...")
    y_pred = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)[:, 1]  # P(ATTACK)

    # ---- Overall metrics (should reproduce the base run's numbers) ----
    print("\n" + "=" * 70)
    print("OVERALL FRIDAY HOLDOUT METRICS (should match validate_day_holdout.py)")
    print("=" * 70)
    print(classification_report(y_test, y_pred, target_names=["BENIGN", "ATTACK"], digits=4))
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    print(f"TN={tn}  FP={fp}  FN={fn}  TP={tp}")

    # ---- Per-source-file (= per attack scenario) recall breakdown ----
    print("\n" + "=" * 70)
    print("PER-SOURCE-FILE BREAKDOWN (Friday attack scenarios)")
    print("=" * 70)
    results_df = pd.DataFrame({
        "source_file": test_sources,
        "multiclass_label": test_multiclass,
        "y_true": y_test,
        "y_pred": y_pred,
        "p_attack": y_proba,
    })

    for fname, group in results_df.groupby("source_file"):
        attack_rows = group[group["y_true"] == 1]
        if len(attack_rows) == 0:
            print(f"{fname}: no ATTACK rows in this file, skipping")
            continue
        recall = (attack_rows["y_pred"] == 1).mean()
        n_attack = len(attack_rows)
        n_caught = int((attack_rows["y_pred"] == 1).sum())
        print(f"{fname}")
        print(f"    ATTACK rows: {n_attack}  |  caught: {n_caught}  |  recall: {recall:.4%}")
        # multiclass label composition within this file (top 5)
        top_labels = attack_rows["multiclass_label"].value_counts().head(5)
        print(f"    top labels: {dict(top_labels)}")

    # ---- False negative probability distribution ----
    print("\n" + "=" * 70)
    print("FALSE NEGATIVE P(ATTACK) DISTRIBUTION")
    print("=" * 70)
    fn_mask = (results_df["y_true"] == 1) & (results_df["y_pred"] == 0)
    fn_proba = results_df.loc[fn_mask, "p_attack"]
    print(f"False negatives: {len(fn_proba)}")
    if len(fn_proba) > 0:
        print(fn_proba.describe())
        bins = [0, 0.1, 0.2, 0.3, 0.4, 0.5]
        hist = pd.cut(fn_proba, bins=bins, include_lowest=True).value_counts().sort_index()
        print("\nHistogram of P(ATTACK) among false negatives:")
        print(hist)
        print(
            "\nInterpretation guide:"
            "\n  - Mass concentrated in 0.0-0.1 -> genuine feature-space mismatch;"
            "\n    threshold tuning will NOT meaningfully recover these."
            "\n  - Meaningful mass in 0.3-0.5   -> some recall recoverable via"
            "\n    threshold tuning, but underlying representation gap still exists."
        )

    # ---- Save artifacts (diagnostic only, never touches production model) ----
    model_path = os.path.join(OUT_DIR, "day_holdout_diagnostic_model.pkl")
    preds_path = os.path.join(OUT_DIR, "friday_predictions.parquet")
    joblib.dump(clf, model_path)
    results_df.to_parquet(preds_path, index=False)
    print(f"\nSaved diagnostic model to: {model_path}")
    print(f"Saved Friday predictions to: {preds_path}")

    print(f"\nTotal script time: {time.time() - t0:.2f} seconds")


if __name__ == "__main__":
    main()

"""
Module 3 Preprocessing Script — MachineLearningCVE Dataset

Reads raw CSV files from datasets/CICIDS2017/raw/MachineLearningCVE/,
cleans headers, handles NaNs and infinite values, removes duplicate records,
and outputs datasets/CICIDS2017/processed/cicids2017_clean.parquet for model training.

Usage:
    python backend/ml/preprocess_data.py
"""
import sys
from pathlib import Path
import pandas as pd
import numpy as np

# Ensure UTF-8 output encoding
if sys.stdout.encoding and sys.stdout.encoding.lower() != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

INPUT_DIR = Path(__file__).resolve().parent.parent.parent / "datasets" / "CICIDS2017" / "raw" / "MachineLearningCVE"
OUTPUT_DIR = Path(__file__).resolve().parent.parent.parent / "datasets" / "CICIDS2017" / "processed"
OUTPUT_FILE = OUTPUT_DIR / "cicids2017_clean.parquet"


def sanitize_label(lbl: str) -> str:
    """Standardize label strings."""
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


def preprocess_data():
    print("=" * 80)
    print("      MODULE 3 PREPROCESSING: MachineLearningCVE Dataset")
    print("=" * 80)
    print(f"Input Directory  : {INPUT_DIR.resolve()}")
    print(f"Output File      : {OUTPUT_FILE.resolve()}\n")

    csv_files = sorted(list(INPUT_DIR.glob("*.csv")))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {INPUT_DIR}")

    print(f"Found {len(csv_files)} raw CSV files. Loading data...")

    dfs = []
    total_raw_rows = 0

    for f in csv_files:
        try:
            df = pd.read_csv(f, low_memory=False, encoding='cp1252')
        except Exception:
            df = pd.read_csv(f, low_memory=False, encoding='utf-8', errors='replace')
        
        # Clean column headers
        df.columns = [c.strip() for c in df.columns]
        raw_count = len(df)
        total_raw_rows += raw_count
        dfs.append(df)
        print(f"  - Loaded {f.name}: {raw_count:,} rows")

    combined_df = pd.concat(dfs, ignore_index=True)
    print(f"\nTotal Raw Records Loaded: {total_raw_rows:,}")

    # 1. Clean Label Column
    label_col = [c for c in combined_df.columns if c.lower() == "label"][0]
    combined_df[label_col] = combined_df[label_col].apply(sanitize_label)

    # 2. Drop Exact Duplicate Rows
    rows_before_dup = len(combined_df)
    combined_df = combined_df.drop_duplicates()
    duplicates_removed = rows_before_dup - len(combined_df)
    print(f"Removed {duplicates_removed:,} exact duplicate rows.")

    # 3. Replace inf / -inf with NaN in numeric columns, then drop NaNs
    rows_before_na = len(combined_df)
    num_cols = combined_df.select_dtypes(include=[np.number]).columns
    combined_df[num_cols] = combined_df[num_cols].replace([np.inf, -np.inf], np.nan)
    combined_df = combined_df.dropna()
    inf_nan_removed = rows_before_na - len(combined_df)
    print(f"Removed {inf_nan_removed:,} rows containing missing or infinite values.")

    # 4. Add standardized binary and multiclass label columns
    combined_df["is_attack"] = (combined_df[label_col] != "BENIGN").astype(int)
    combined_df["label_category"] = combined_df[label_col]

    # Save to Parquet
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    combined_df.to_parquet(OUTPUT_FILE, index=False)

    print("\n" + "=" * 80)
    print("                    PREPROCESSING SUMMARY REPORT                         ")
    print("=" * 80)
    print(f"Total Raw Input Rows      : {total_raw_rows:,}")
    print(f"Duplicates Removed        : {duplicates_removed:,}")
    print(f"Inf/NaN Rows Removed      : {inf_nan_removed:,}")
    print(f"Final Clean Output Rows   : {len(combined_df):,}")
    print(f"Final Feature Columns     : {len(combined_df.columns)}")
    print(f"Cleaned Dataset Saved To  : {OUTPUT_FILE.name}")
    print("=" * 80)


if __name__ == "__main__":
    preprocess_data()

"""
Dataset Inspection Script for CICIDS2017
Detects all CSV files, evaluates dataset dimensions, column names, class distribution,
missing/infinite values, and dataset quality metrics without modifying any files.
"""
import sys
import os
import glob
from pathlib import Path
import pandas as pd
import numpy as np
from collections import Counter

# Ensure UTF-8 output encoding for Windows terminal compatibility
if sys.stdout.encoding and sys.stdout.encoding.lower() != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

DATASET_DIR = Path(__file__).resolve().parent.parent / "datasets" / "CICIDS2017"


def sanitize_label(lbl: str) -> str:
    """Sanitize attack label strings cleanly for reporting."""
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


def inspect_dataset():
    print("=" * 80)
    print("           SENTINEL SOC - CICIDS2017 DATASET INSPECTION PIPELINE          ")
    print("=" * 80)
    print(f"Target Directory: {DATASET_DIR.resolve()}\n")

    # 1. Detect all CSV files under datasets/CICIDS2017 (excluding processed/)
    csv_files = [f for f in DATASET_DIR.glob("*.csv") if "processed" not in f.parts]
    csv_files = sorted(csv_files)

    if not csv_files:
        print("ERROR: No CSV files found in datasets/CICIDS2017/")
        return

    print(f"Found {len(csv_files)} CSV file(s):\n")
    for f in csv_files:
        size_mb = f.stat().st_size / (1024 * 1024)
        print(f"  - {f.name} ({size_mb:.2f} MB)")
    print("-" * 80)

    total_records = 0
    total_duplicates = 0
    all_label_counts = Counter()
    missing_value_summary = {}
    infinite_value_summary = {}
    non_numeric_cols_summary = {}
    first_file_columns = None
    label_col_name = None
    sample_df = None

    for i, file_path in enumerate(csv_files, 1):
        print(f"\n[{i}/{len(csv_files)}] Inspecting: {file_path.name}...")
        
        # Read CSV with encoding fallback
        try:
            df = pd.read_csv(file_path, low_memory=False, encoding='cp1252')
        except Exception:
            df = pd.read_csv(file_path, low_memory=False, encoding='utf-8', errors='replace')

        num_rows, num_cols = df.shape
        total_records += num_rows
        print(f"    - Dimensions: {num_rows:,} rows x {num_cols} columns")

        # Clean leading/trailing spaces in column headers
        df.columns = [c.strip() for c in df.columns]

        if first_file_columns is None:
            first_file_columns = list(df.columns)
            sample_df = df.copy()

        # Identify Label Column
        current_label_col = None
        for col in df.columns:
            if col.lower() == "label":
                current_label_col = col
                break

        if current_label_col:
            label_col_name = current_label_col
            # Standardize label strings
            df[current_label_col] = df[current_label_col].apply(sanitize_label)
            counts = df[current_label_col].value_counts()
            for lbl, cnt in counts.items():
                all_label_counts[lbl] += cnt
            print(f"    - Label Column Identified: '{current_label_col}'")
            print("    - Class Distribution in this file:")
            for lbl, cnt in counts.items():
                pct = (cnt / num_rows) * 100
                print(f"        * {lbl:35s}: {cnt:10,} ({pct:6.2f}%)")

        # Check Duplicate Rows
        num_duplicates = df.duplicated().sum()
        total_duplicates += num_duplicates
        print(f"    - Duplicate rows: {num_duplicates:,}")

        # Check Missing (Null / NaN) Values
        missing_per_col = df.isnull().sum()
        cols_with_missing = missing_per_col[missing_per_col > 0]
        if not cols_with_missing.empty:
            print(f"    - Missing values found in {len(cols_with_missing)} columns:")
            for col, count in cols_with_missing.items():
                missing_value_summary[col] = missing_value_summary.get(col, 0) + count
                print(f"        * {col}: {count:,} missing")
        else:
            print("    - Missing values: 0")

        # Check Infinite Values
        numeric_df = df.select_dtypes(include=[np.number])
        if not numeric_df.empty:
            inf_mask = np.isinf(numeric_df.to_numpy())
            inf_counts = inf_mask.sum(axis=0)
            cols_with_inf = {numeric_df.columns[j]: inf_counts[j] for j in range(len(numeric_df.columns)) if inf_counts[j] > 0}
            if cols_with_inf:
                print(f"    - Infinite values (inf / -inf) found in {len(cols_with_inf)} columns:")
                for col, count in cols_with_inf.items():
                    infinite_value_summary[col] = infinite_value_summary.get(col, 0) + count
                    print(f"        * {col}: {count:,} infinite values")
            else:
                print("    - Infinite values: 0")

        # Check Non-Numeric Feature Columns
        non_num = [c for c in df.columns if not np.issubdtype(df[c].dtype, np.number) and c != current_label_col]
        if non_num:
            for c in non_num:
                non_numeric_cols_summary[c] = df[c].dtype
            print(f"    - Non-numeric feature columns ({len(non_num)}): {non_num}")

    # Comprehensive Report Summary
    print("\n" + "=" * 80)
    print("                    DATASET INSPECTION SUMMARY REPORT                    ")
    print("=" * 80)
    print(f"Total CSV Files Processed  : {len(csv_files)}")
    print(f"Total Records (Flows)      : {total_records:,}")
    feature_count = len(first_file_columns) - 1 if label_col_name in first_file_columns else len(first_file_columns)
    print(f"Total Feature Columns      : {feature_count}")
    print(f"Label Column Name          : '{label_col_name}'")
    print(f"Total Exact Duplicate Rows : {total_duplicates:,}")

    print("\n--- ATTACK CATEGORIES & CLASS DISTRIBUTION ---")
    benign_count = all_label_counts.get("BENIGN", 0)
    attack_count = total_records - benign_count

    print(f"Total BENIGN Records  : {benign_count:,} ({benign_count / total_records * 100:.2f}%)")
    print(f"Total ATTACK Records  : {attack_count:,} ({attack_count / total_records * 100:.2f}%)")
    print("\nAll Unique Categories Across All Files:")
    sorted_labels = sorted(all_label_counts.items(), key=lambda x: x[1], reverse=True)
    for lbl, cnt in sorted_labels:
        pct = (cnt / total_records) * 100
        print(f"  - {lbl:35s}: {cnt:10,} ({pct:6.2f}%)")

    print("\n--- MISSING & INFINITE VALUES SUMMARY ---")
    if missing_value_summary:
        print("Missing (NaN / Null) Values:")
        for col, cnt in missing_value_summary.items():
            print(f"  - {col:35s}: {cnt:,} missing")
    else:
        print("No missing values found across any columns.")

    if infinite_value_summary:
        print("\nInfinite (inf / -inf) Values:")
        for col, cnt in infinite_value_summary.items():
            print(f"  - {col:35s}: {cnt:,} infinite values")
    else:
        print("No infinite values found across any columns.")

    if non_numeric_cols_summary:
        print("\nNon-Numeric Columns (Need type conversion or encoding):")
        for col, dtype in non_numeric_cols_summary.items():
            print(f"  - {col:35s}: dtype {dtype}")

    print("\n--- BASIC FEATURE STATISTICS (Sample View) ---")
    if sample_df is not None:
        numeric_sample = sample_df.select_dtypes(include=[np.number])
        stats = numeric_sample.describe().T[["mean", "std", "min", "max"]]
        print(f"Sample Stats for first 10 numerical features in {csv_files[0].name}:")
        print(stats.head(10).to_string())

    print("\n--- ALL COLUMN NAMES LIST ({}) ---".format(len(first_file_columns)))
    for idx, col in enumerate(first_file_columns, 1):
        print(f"  {idx:2d}. {col}")

    print("\n" + "=" * 80)
    print("Dataset inspection completed cleanly. No original files were modified.")
    print("=" * 80)


if __name__ == "__main__":
    inspect_dataset()

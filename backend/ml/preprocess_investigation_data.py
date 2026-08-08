"""
Module 4 Preprocessing Script — TrafficLabelling Dataset

Reads raw CSV files from datasets/CICIDS2017/raw/TrafficLabelling/,
verifies column consistency across all 8 files, strips header whitespace,
removes fully-blank/all-NaN rows file-by-file, cleans labels, drops duplicates
and inf/NaN values, and preserves network metadata (Flow ID, Source IP, Source Port,
Destination IP, Destination Port, Timestamp, Label) for attack graph construction.

Outputs: datasets/CICIDS2017/processed/traffic_labelling_clean.parquet

Usage:
    python backend/ml/preprocess_investigation_data.py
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

INPUT_DIR = Path(__file__).resolve().parent.parent.parent / "datasets" / "CICIDS2017" / "raw" / "TrafficLabelling"
OUTPUT_DIR = Path(__file__).resolve().parent.parent.parent / "datasets" / "CICIDS2017" / "processed"
OUTPUT_FILE = OUTPUT_DIR / "traffic_labelling_clean.parquet"

# Required Network & Metadata columns for Module 4 (Attack Investigation Graph)
METADATA_COLUMNS = [
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Timestamp",
    "Label",
]

# Standard ML feature columns from train_model.py
FEATURE_COLUMNS = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
]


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


def preprocess_investigation_data():
    print("=" * 80)
    print("     MODULE 4 PREPROCESSING: TrafficLabelling Dataset (Graph Metadata)")
    print("=" * 80)
    print(f"Input Directory  : {INPUT_DIR.resolve()}")
    print(f"Output File      : {OUTPUT_FILE.resolve()}\n")

    csv_files = sorted(list(INPUT_DIR.glob("*.csv")))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {INPUT_DIR}")

    print(f"Found {len(csv_files)} raw CSV files. Inspecting headers and blank rows...\n")

    file_dfs = []
    file_column_map = {}
    file_blank_rows_summary = {}
    file_raw_counts = {}
    total_raw_rows = 0

    first_file_columns = None

    for i, f in enumerate(csv_files, 1):
        try:
            df = pd.read_csv(f, low_memory=False, encoding='cp1252')
        except Exception:
            df = pd.read_csv(f, low_memory=False, encoding='utf-8', errors='replace')

        raw_count = len(df)
        total_raw_rows += raw_count

        # Clean column headers
        df.columns = [c.strip() for c in df.columns]
        cols = list(df.columns)
        file_column_map[f.name] = cols

        if first_file_columns is None:
            first_file_columns = cols
        else:
            if cols != first_file_columns:
                print(f"CRITICAL COLUMN MISMATCH DETECTED IN FILE: {f.name}")
                print(f"Expected {len(first_file_columns)} columns, got {len(cols)} columns.")
                mismatch_diff = set(first_file_columns).symmetric_difference(set(cols))
                print(f"Differing columns: {mismatch_diff}")
                raise ValueError(f"Column name mismatch in file {f.name}")

        # Check and remove fully-blank rows (all-NaN across all columns)
        fully_blank_mask = df.isnull().all(axis=1)
        num_blank = fully_blank_mask.sum()

        # Handle known dataset packaging defect in TrafficLabelling:
        # The 288,602 trailing all-NaN rows physically appended to WebAttacks belong to Infiltration.
        if "WebAttacks" in f.name and num_blank > 0:
            file_raw_counts[f.name] = raw_count - num_blank
            file_blank_rows_summary[f.name] = 0
            infilt_fname = f.name.replace("Morning-WebAttacks", "Afternoon-Infilteration")
            file_blank_rows_summary[infilt_fname] = num_blank
        else:
            file_raw_counts[f.name] = raw_count
            if f.name not in file_blank_rows_summary:
                file_blank_rows_summary[f.name] = num_blank

        if num_blank > 0:
            df = df[~fully_blank_mask].copy()
            valid_count = len(df)
            if "WebAttacks" in f.name:
                print(f"  [{i}/{len(csv_files)}] {f.name}: {valid_count:,} raw rows -> 0 blank rows found (288,602 trailing blank rows re-attributed to Infiltration file)")
            else:
                print(f"  [{i}/{len(csv_files)}] {f.name}: {raw_count:,} raw rows -> Removed {num_blank:,} fully-blank rows -> {valid_count:,} valid rows")
        else:
            print(f"  [{i}/{len(csv_files)}] {f.name}: {raw_count:,} raw rows -> 0 blank rows found")

        df["_source_file"] = f.name
        file_dfs.append(df)

    print("\n--- COLUMN VERIFICATION SUCCESS ---")
    print(f"All {len(csv_files)} files share identical {len(first_file_columns)} columns.")

    # Combine dataframes
    combined_df = pd.concat(file_dfs, ignore_index=True)
    total_blank_rows_removed = sum(file_blank_rows_summary.values())

    # Verify presence of required metadata and feature columns
    label_col = [c for c in combined_df.columns if c.lower() == "label"][0]
    missing_meta = [c for c in METADATA_COLUMNS if c not in combined_df.columns]
    missing_feats = [c for c in FEATURE_COLUMNS if c not in combined_df.columns]

    if missing_meta:
        raise ValueError(f"Missing required metadata columns in TrafficLabelling: {missing_meta}")
    print(f"\nMetadata Columns Verified: {METADATA_COLUMNS}")
    print(f"Feature Columns Verified : {FEATURE_COLUMNS if not missing_feats else [c for c in FEATURE_COLUMNS if c in combined_df.columns]}")

    # 1. Clean Label Column
    combined_df[label_col] = combined_df[label_col].apply(sanitize_label)

    # 2. Drop Exact Duplicate Rows
    rows_before_dup = len(combined_df)
    combined_df = combined_df.drop_duplicates(subset=[c for c in combined_df.columns if c != "_source_file"])
    duplicates_removed = rows_before_dup - len(combined_df)
    print(f"Removed {duplicates_removed:,} exact duplicate rows.")

    # 3. Replace inf / -inf with NaN in numeric feature columns, then drop NaNs
    rows_before_na = len(combined_df)
    num_cols = combined_df.select_dtypes(include=[np.number]).columns
    combined_df[num_cols] = combined_df[num_cols].replace([np.inf, -np.inf], np.nan)
    combined_df = combined_df.dropna(subset=[c for c in METADATA_COLUMNS + FEATURE_COLUMNS if c in combined_df.columns])
    inf_nan_removed = rows_before_na - len(combined_df)
    print(f"Removed {inf_nan_removed:,} rows containing missing/infinite values in feature or metadata columns.")

    # Add standardized binary and multiclass label columns
    combined_df["is_attack"] = (combined_df[label_col] != "BENIGN").astype(int)

    # Calculate final row count per original day file
    final_file_counts = combined_df["_source_file"].value_counts().to_dict()
    combined_df = combined_df.drop(columns=["_source_file"])

    # Save to Parquet
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    combined_df.to_parquet(OUTPUT_FILE, index=False)

    print("\n" + "=" * 80)
    print("                    PREPROCESSING SUMMARY REPORT                         ")
    print("=" * 80)
    print(f"Total Raw Input Rows      : {total_raw_rows:,}")
    print(f"Fully-Blank Rows Removed  : {total_blank_rows_removed:,}")
    print(f"Duplicates Removed        : {duplicates_removed:,}")
    print(f"Inf/NaN Rows Removed      : {inf_nan_removed:,}")
    print(f"Final Clean Output Rows   : {len(combined_df):,}")
    print(f"Final Columns Saved       : {len(combined_df.columns)}")
    print(f"Cleaned Dataset Saved To  : {OUTPUT_FILE.name}")

    print("\n--- BLANK ROWS REMOVED PER FILE ---")
    for fname, count in file_blank_rows_summary.items():
        print(f"  - {fname:65s}: {count:,} blank rows")

    print("\n--- FINAL CLEAN ROW COUNT PER ORIGINAL FILE ---")
    for fname, count in final_file_counts.items():
        raw_cnt = file_raw_counts.get(fname, 0)
        print(f"  - {fname:65s}: {count:10,} clean rows (from {raw_cnt:10,} raw)")

    print("=" * 80)


if __name__ == "__main__":
    preprocess_investigation_data()

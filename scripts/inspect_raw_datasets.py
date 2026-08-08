"""
Inspection Script for Both MachineLearningCVE and TrafficLabelling Datasets
Strictly inspection-only. Reads actual CSV files under datasets/CICIDS2017/raw/
and outputs complete statistics for both datasets.
"""
import sys
from pathlib import Path
import pandas as pd
import numpy as np
from collections import Counter

# Ensure UTF-8 output encoding
if sys.stdout.encoding and sys.stdout.encoding.lower() != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

BASE_DIR = Path(__file__).resolve().parent.parent / "datasets" / "CICIDS2017" / "raw"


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


def inspect_dataset_folder(folder_path: Path, folder_label: str):
    print("=" * 80)
    print(f"       INSPECTING DATASET: {folder_label} ({folder_path.name})")
    print("=" * 80)

    if not folder_path.exists():
        print(f"ERROR: Directory {folder_path} does not exist!")
        return None

    csv_files = sorted(list(folder_path.glob("*.csv")))
    if not csv_files:
        print(f"No CSV files found in {folder_path}")
        return None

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
    columns_per_file = {}
    file_stats = []

    # IP & Flow column presence flags
    has_src_ip = None
    has_dst_ip = None
    has_src_port = None
    has_dst_port = None
    has_timestamp = None
    has_flow_id = None
    label_col_name = None

    for i, file_path in enumerate(csv_files, 1):
        print(f"\n[{i}/{len(csv_files)}] Inspecting: {file_path.name}...")
        try:
            df = pd.read_csv(file_path, low_memory=False, encoding='cp1252')
        except Exception:
            df = pd.read_csv(file_path, low_memory=False, encoding='utf-8', errors='replace')

        num_rows, num_cols = df.shape
        total_records += num_rows
        cleaned_cols = [c.strip() for c in df.columns]
        columns_per_file[file_path.name] = cleaned_cols

        # Check special metadata columns
        for c in cleaned_cols:
            cl = c.lower()
            if cl in ["source ip", "src ip", "sourceip", "srcip"]:
                has_src_ip = c
            elif cl in ["destination ip", "dst ip", "destinationip", "dstip"]:
                has_dst_ip = c
            elif cl in ["source port", "src port", "sourceport", "srcport"]:
                has_src_port = c
            elif cl in ["destination port", "dst port", "destinationport", "dstport"]:
                has_dst_port = c
            elif cl in ["timestamp", "time stamp"]:
                has_timestamp = c
            elif cl in ["flow id", "flowid"]:
                has_flow_id = c
            elif cl == "label":
                label_col_name = c

        # Class counts
        if label_col_name and label_col_name in cleaned_cols:
            # Match the exact column name in df (original or stripped)
            actual_col = [c for c in df.columns if c.strip() == label_col_name][0]
            df[actual_col] = df[actual_col].apply(sanitize_label)
            counts = df[actual_col].value_counts()
            for lbl, cnt in counts.items():
                all_label_counts[lbl] += cnt
        else:
            counts = {}

        # Duplicates
        num_dup = df.duplicated().sum()
        total_duplicates += num_dup

        # Missing values
        df.columns = cleaned_cols
        missing = df.isnull().sum()
        for col, cnt in missing[missing > 0].items():
            missing_value_summary[col] = missing_value_summary.get(col, 0) + cnt

        # Infinite values
        num_df = df.select_dtypes(include=[np.number])
        if not num_df.empty:
            inf_mask = np.isinf(num_df.to_numpy())
            inf_counts = inf_mask.sum(axis=0)
            for j in range(len(num_df.columns)):
                if inf_counts[j] > 0:
                    cname = num_df.columns[j]
                    infinite_value_summary[cname] = infinite_value_summary.get(cname, 0) + inf_counts[j]

        file_stats.append({
            "file": file_path.name,
            "size_mb": round(file_path.stat().st_size / (1024 * 1024), 2),
            "rows": num_rows,
            "cols": num_cols,
            "duplicates": num_dup,
        })

    # Output Summary
    print("\n" + "=" * 80)
    print(f"                   SUMMARY FOR: {folder_label}")
    print("=" * 80)
    print(f"Total Files       : {len(csv_files)}")
    print(f"Total Rows        : {total_records:,}")
    print(f"Total Duplicates  : {total_duplicates:,}")
    print(f"Label Column      : {label_col_name if label_col_name else 'NOT FOUND'}")
    print(f"Source IP Col     : {has_src_ip if has_src_ip else 'NOT PRESENT'}")
    print(f"Destination IP Col: {has_dst_ip if has_dst_ip else 'NOT PRESENT'}")
    print(f"Source Port Col   : {has_src_port if has_src_port else 'NOT PRESENT'}")
    print(f"Destination Port  : {has_dst_port if has_dst_port else 'NOT PRESENT'}")
    print(f"Timestamp Col     : {has_timestamp if has_timestamp else 'NOT PRESENT'}")
    print(f"Flow ID Col       : {has_flow_id if has_flow_id else 'NOT PRESENT'}")

    # Check column consistency
    first_cols = list(columns_per_file.values())[0]
    cols_differ = False
    for fname, cols in columns_per_file.items():
        if cols != first_cols:
            cols_differ = True
            print(f"WARNING: Columns in {fname} differ from first file!")

    if not cols_differ:
        print(f"Column Consistency: All {len(csv_files)} files have identical column names ({len(first_cols)} columns).")

    print("\nAttack Category Breakdown:")
    for lbl, cnt in sorted(all_label_counts.items(), key=lambda x: x[1], reverse=True):
        pct = (cnt / total_records) * 100
        print(f"  - {lbl:35s}: {cnt:10,} ({pct:6.2f}%)")

    print("\nMissing Values Summary:")
    if missing_value_summary:
        for col, cnt in missing_value_summary.items():
            print(f"  - {col:35s}: {cnt:,}")
    else:
        print("  None")

    print("\nInfinite Values Summary:")
    if infinite_value_summary:
        for col, cnt in infinite_value_summary.items():
            print(f"  - {col:35s}: {cnt:,}")
    else:
        print("  None")

    return {
        "folder": folder_path.name,
        "files": file_stats,
        "total_rows": total_records,
        "total_duplicates": total_duplicates,
        "first_cols": first_cols,
        "has_src_ip": has_src_ip,
        "has_dst_ip": has_dst_ip,
        "has_src_port": has_src_port,
        "has_dst_port": has_dst_port,
        "has_timestamp": has_timestamp,
        "has_flow_id": has_flow_id,
        "label_col": label_col_name,
        "attack_counts": dict(all_label_counts),
        "missing": missing_value_summary,
        "infinite": infinite_value_summary,
    }


if __name__ == "__main__":
    mcve_path = BASE_DIR / "MachineLearningCVE"
    tlab_path = BASE_DIR / "TrafficLabelling"

    res_mcve = inspect_dataset_folder(mcve_path, "MachineLearningCVE (MachineLearningCSV)")
    print("\n\n")
    res_tlab = inspect_dataset_folder(tlab_path, "TrafficLabelling")

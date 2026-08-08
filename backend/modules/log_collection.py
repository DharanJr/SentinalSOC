"""
Module 2 — Security Log Collection

Reads raw log/network-flow records and normalizes them into a common dict format
that the rest of the pipeline (detection, investigation) expects.

For this scope, "collection" means reading rows from a dataset CSV rather than
live agents on real machines — that's a deliberate simplification for a
final-year project (see docs/MODULES.md).
"""
import pandas as pd


def load_logs(csv_path: str, limit: int | None = None) -> pd.DataFrame:
    """Load a CICIDS2017-style CSV and return a cleaned DataFrame."""
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = [c.strip() for c in df.columns]  # CICIDS CSVs often have leading spaces
    if limit:
        df = df.head(limit)
    return df


def normalize_record(row: dict) -> dict:
    """Map a raw dataset row to the fields the rest of the system uses.

    Edit the right-hand-side keys to match whatever column names your actual
    CICIDS2017/UNSW-NB15 CSV uses — they vary slightly by release.
    """
    return {
        "src_ip": row.get("Source IP", row.get("srcip", "unknown")),
        "dst_ip": row.get("Destination IP", row.get("dstip", "unknown")),
        "label": row.get("Label", row.get("label", "Unknown")),
    }


"""
READ-ONLY Supabase inventory for SentinelSOC.
 
What it does
------------
Only runs SELECT queries. It never inserts, updates or deletes anything.
It prints:
  - how many rows are in users / alerts / incidents
  - which values appear in the key columns (attack_type, decision, status ...)
  - the shape of 2 sample rows (long text is shortened, IDs are shortened)
  - whether the key looks blocked by Row Level Security (RLS)
 
It never prints passwords, password hashes, or your Supabase key.
 
How to run (PowerShell, from the project root, venv active):
    python scripts\\inspect_supabase_readonly.py
 
Then paste the printed output back (it is safe to share).
"""
import sys
from collections import Counter
from pathlib import Path
 
# Make "import backend" work when running as: python scripts\inspect_supabase_readonly.py
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
 
from backend.database import get_database  # noqa: E402
 
SECRET_COLUMNS = {"hashed_password", "password", "token"}
MAX_ROWS_FOR_COUNTER = 1000
 
 
def short(value, limit=70):
    text = str(value)
    return text if len(text) <= limit else text[:limit] + f"...(+{len(text) - limit} chars)"
 
 
def mask_row(row: dict) -> dict:
    masked = {}
    for key, value in row.items():
        if key in SECRET_COLUMNS:
            masked[key] = "<hidden>"
        elif key == "id" or key.endswith("_id"):
            masked[key] = short(value, 8)
        else:
            masked[key] = short(value)
    return masked
 
 
def count_rows(db, table: str):
    try:
        res = db.table(table).select("*", count="exact").limit(1).execute()
        return res.count if res.count is not None else len(res.data or [])
    except Exception as exc:  # noqa: BLE001
        return f"ERROR: {short(exc, 120)}"
 
 
def summarize_column(db, table: str, column: str):
    try:
        res = db.table(table).select(column).limit(MAX_ROWS_FOR_COUNTER).execute()
        values = [row.get(column) for row in (res.data or [])]
        counter = Counter(str(v) for v in values)
        print(f"    {column}: {dict(counter.most_common(12))}"
              + ("  (first 1000 rows only)" if len(values) >= MAX_ROWS_FOR_COUNTER else ""))
    except Exception as exc:  # noqa: BLE001
        print(f"    {column}: ERROR {short(exc, 120)}")
 
 
def sample_rows(db, table: str, order_col: str):
    try:
        res = db.table(table).select("*").order(order_col, desc=True).limit(2).execute()
        rows = res.data or []
        if not rows:
            print("    (no rows returned)")
        for i, row in enumerate(rows, 1):
            print(f"    sample {i}: {mask_row(row)}")
    except Exception as exc:  # noqa: BLE001
        print(f"    ERROR reading samples: {short(exc, 120)}")
 
 
def main():
    print("=" * 70)
    print("SentinelSOC Supabase READ-ONLY inventory")
    print("=" * 70)
    db = get_database()
 
    counts = {t: count_rows(db, t) for t in ("users", "alerts", "incidents")}
    for table, count in counts.items():
        print(f"{table:10s} rows: {count}")
 
    print()
    print("--- alerts ---")
    summarize_column(db, "alerts", "attack_type")
    summarize_column(db, "alerts", "status")
    sample_rows(db, "alerts", "timestamp")
 
    print()
    print("--- incidents ---")
    summarize_column(db, "incidents", "decision")
    summarize_column(db, "incidents", "status")
    summarize_column(db, "incidents", "recommended_action")
    sample_rows(db, "incidents", "created_at")
 
    print()
    print("--- users (usernames and roles only) ---")
    try:
        res = db.table("users").select("username,role").limit(20).execute()
        for row in res.data or []:
            print(f"    {row.get('username')} ({row.get('role')})")
    except Exception as exc:  # noqa: BLE001
        print(f"    ERROR: {short(exc, 120)}")
 
    print()
    numeric = [c for c in counts.values() if isinstance(c, int)]
    if numeric and all(c == 0 for c in numeric):
        print("WARNING: every table shows 0 rows, but you said data exists.")
        print("This usually means Row Level Security is hiding rows from the key in .env")
        print("(an anon key with RLS on). Check the Supabase dashboard -> Table editor.")
    print("Done. Nothing was written.")
 
 
if __name__ == "__main__":
    main()
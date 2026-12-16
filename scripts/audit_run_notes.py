r"""
Audit and repair the investigation notes of ONE pipeline run.

Safety
------
- Only touches incidents whose IDs are in the manifest file.
- Only changes the incidents.report_text column, and only the "Investigation notes"
  paragraph inside it. Nothing else.
- DRY RUN by default: it prints old vs new text and changes nothing.
- --apply saves a backup of the old text first, then asks you to type UPDATE.
- Never inserts or deletes anything.

Usage (PowerShell, project root):
    .\venv\Scripts\python.exe scripts\audit_run_notes.py datasets\pipeline_runs\run_XXXX.json
    .\venv\Scripts\python.exe scripts\audit_run_notes.py datasets\pipeline_runs\run_XXXX.json --apply
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.agents import investigation_agent as ia  # noqa: E402

NOTES_RE = re.compile(r"(Investigation notes:\n)(.*?)(\n\nDecision justification:)", re.DOTALL)
TYPE_RE = re.compile(r"^Attack type: (.+)$", re.MULTILINE)
CONF_RE = re.compile(r"^Detection confidence: ([0-9.]+)$", re.MULTILINE)


def find_changes(rows):
    """Return (changes, skipped). A change replaces a note that fails the checker."""
    changes, skipped = [], []
    for row in rows:
        text = row.get("report_text") or ""
        path = row.get("attack_path")
        notes = NOTES_RE.search(text)
        a_type, conf = TYPE_RE.search(text), CONF_RE.search(text)
        if not (notes and a_type and conf and isinstance(path, list)):
            skipped.append(row.get("id"))
            continue
        facts = ia._facts(path, a_type.group(1).strip(), float(conf.group(1)))
        old_note = notes.group(2)
        if ia._is_acceptable(old_note, facts):
            continue
        new_note = ia._template(facts)
        new_text = text[: notes.start(2)] + new_note + text[notes.end(2):]
        changes.append({
            "id": row["id"], "attack_type": facts["attack_type"],
            "old_note": old_note, "new_note": new_note,
            "old_report_text": text, "new_report_text": new_text,
        })
    return changes, skipped


def apply_changes(db, changes, backup_path):
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    backup_path.write_text(json.dumps(
        [{"id": c["id"], "old_report_text": c["old_report_text"]} for c in changes], indent=2))
    for c in changes:
        db.table("incidents").update({"report_text": c["new_report_text"]}).eq("id", c["id"]).execute()
        print(f"  updated report_text of incident {str(c['id'])[:8]}...")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("manifest")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    manifest_path = Path(args.manifest)
    ids = json.loads(manifest_path.read_text()).get("incidents", [])
    if not ids:
        sys.exit("No incident IDs in that manifest.")

    from backend.database import get_database

    db = get_database()
    rows = db.table("incidents").select("id,attack_path,report_text").in_("id", ids).execute().data or []
    print(f"Checked {len(rows)} of {len(ids)} incidents from the manifest.")
    changes, skipped = find_changes(rows)
    if skipped:
        print(f"Could not parse {len(skipped)} incident(s); left untouched.")
    if not changes:
        print("All stored notes pass the checker. Nothing to change.")
        return

    for c in changes:
        print("\n" + "-" * 80)
        print(f"incident {str(c['id'])[:8]}...  ({c['attack_type']})")
        print(f"OLD: {c['old_note']}")
        print(f"NEW: {c['new_note']}")
    print(f"\n{len(changes)} incident(s) would change (report_text only).")

    if not args.apply:
        print("DRY RUN ONLY. Nothing was written. Add --apply to update.")
        return
    if input("Type UPDATE to apply these changes: ").strip() != "UPDATE":
        print("Cancelled. Nothing was written.")
        return
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup = manifest_path.parent / f"notes_backup_{stamp}.json"
    apply_changes(db, changes, backup)
    print(f"Done. Old text saved to {backup}")


if __name__ == "__main__":
    main()
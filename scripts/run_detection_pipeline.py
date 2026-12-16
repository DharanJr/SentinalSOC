r"""
SentinelSOC: flow replay -> hybrid detection -> investigation -> decision -> Supabase.

DRY RUN BY DEFAULT. Without --commit this script never connects to Supabase and
writes nothing. It prints what it WOULD insert so you can inspect every payload.

What it does
------------
1. Loads cleaned TrafficLabelling flows (real CICIDS2017 IPs) from
   datasets/CICIDS2017/processed/traffic_labelling_clean.parquet
2. Takes a random sample, scores it with the production RF + Isolation Forest
   (batch, only to FIND good demo flows), then runs each chosen flow through the
   official pipeline: threat_detection.predict() -> investigation graph ->
   simulation -> decision -> guard -> (simulated) response -> report.
3. Builds one alert + one linked incident per chosen flow, in the exact format
   of your existing Supabase rows. Only INSERTs. Never updates or deletes.
4. With --commit (after you type INSERT) it writes them and saves the new IDs to
   datasets/pipeline_runs/run_<time>.json so exactly these rows can be found later.

Honest notes
------------
- The RF is binary. attack_type for a known attack is the dataset's ground-truth
  label from the replayed flow, and the report says so. Novel anomalies are stored
  as attack_type "novel_anomaly".
- The models were trained on CICIDS2017, so this is a demo replay, not a test of
  accuracy. The summary it prints is an observation on a sample, not a metric.
- Responses are SIMULATED. Nothing touches a firewall or any device.

Usage (PowerShell, project root):
    .\venv\Scripts\python.exe scripts\run_detection_pipeline.py                 # dry run
    .\venv\Scripts\python.exe scripts\run_detection_pipeline.py --no-llm        # dry run, faster
    .\venv\Scripts\python.exe scripts\run_detection_pipeline.py --known 3 --novel 2 --seed 42
    .\venv\Scripts\python.exe scripts\run_detection_pipeline.py --commit        # live insert (asks first)
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

PARQUET_PATH = (
    PROJECT_ROOT / "datasets" / "CICIDS2017" / "processed" / "traffic_labelling_clean.parquet"
)
RUNS_DIR = PROJECT_ROOT / "datasets" / "pipeline_runs"
META_COLUMNS = [
    "Source IP", "Destination IP", "Source Port", "Destination Port",
    "Timestamp", "Label", "is_attack",
]
CONFIDENCE_FOR_KNOWN = 0.85


def parse_args():
    p = argparse.ArgumentParser(description="SentinelSOC detection-to-Supabase pipeline")
    p.add_argument("--known", type=int, default=3, help="known-attack flows to run (default 3)")
    p.add_argument("--novel", type=int, default=2, help="novel-anomaly flows to run (default 2)")
    p.add_argument("--pool", type=int, default=12000, help="sample size used to find demo flows")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--no-llm", action="store_true", help="skip Ollama, use template explanations")
    p.add_argument("--commit", action="store_true", help="LIVE: insert into Supabase (asks first)")
    return p.parse_args()


# --------------------------------------------------------------------------- data
def load_flows(feature_columns):
    import pandas as pd
    import pyarrow.parquet as pq

    if not PARQUET_PATH.exists():
        sys.exit(f"STOP: parquet not found: {PARQUET_PATH}")
    wanted = list(dict.fromkeys(feature_columns + META_COLUMNS))
    available = set(pq.ParquetFile(PARQUET_PATH).schema_arrow.names)
    missing = [c for c in wanted if c not in available]
    if missing:
        sys.exit(
            "STOP: the parquet is missing required columns, so nothing was run.\n"
            f"Missing: {missing}\nPaste this message back; do not guess column names."
        )
    print(f"Loading {len(wanted)} columns from {PARQUET_PATH.name} ...")
    return pd.read_parquet(PARQUET_PATH, columns=wanted)


def build_pool(df, feature_columns, pool_size, seed):
    import numpy as np
    import pandas as pd

    half = max(1, pool_size // 2)
    attacks = df[df["is_attack"] == 1]
    benign = df[df["is_attack"] == 0]
    pool = pd.concat(
        [
            attacks.sample(min(half, len(attacks)), random_state=seed),
            benign.sample(min(half, len(benign)), random_state=seed),
        ]
    )
    features = pool[feature_columns].apply(pd.to_numeric, errors="coerce").astype("float64")
    finite = np.isfinite(features.to_numpy()).all(axis=1)
    return pool[finite], features[finite]


def classify_pool(threat_detection, pool, features):
    """Batch-score the pool with the same rule as threat_detection.predict()."""
    import numpy as np

    rf, iso, threshold = threat_detection._load_models()
    classes = list(rf.classes_)
    if 1 not in classes:
        sys.exit(f"STOP: RF classes {classes} do not contain attack class 1")
    attack_index = classes.index(1)
    X = features.to_numpy()  # models were fitted without feature names; column ORDER is what matters
    confidence = rf.predict_proba(X)[:, attack_index]
    layer1 = np.asarray(rf.predict(X)) == 1
    anomaly = iso.decision_function(X)
    layer2 = anomaly < threshold

    out = pool.copy()
    out["confidence"] = confidence
    out["anomaly_score"] = anomaly
    out["layer"] = np.where(layer1, "known_attack", np.where(layer2, "novel_anomaly", "benign"))
    return out


def print_pool_summary(classified):
    print("\nSample summary (what the models did on this random sample; NOT a performance claim):")
    for truth, name in ((1, "ATTACK-labelled flows"), (0, "BENIGN-labelled flows")):
        part = classified[classified["is_attack"] == truth]
        counts = part["layer"].value_counts().to_dict()
        print(f"  {name} (n={len(part)}): {counts}")


def select_flows(classified, n_known, n_novel, seed):
    known = classified[
        (classified["layer"] == "known_attack")
        & (classified["is_attack"] == 1)
        & (classified["confidence"] >= CONFIDENCE_FOR_KNOWN)
    ].sample(frac=1, random_state=seed)
    picked, seen = [], set()
    for idx, row in known.iterrows():           # one per attack label first
        if row["Label"] not in seen:
            picked.append(idx)
            seen.add(row["Label"])
        if len(picked) >= n_known:
            break
    for idx in known.index:                      # then fill up
        if len(picked) >= n_known:
            break
        if idx not in picked:
            picked.append(idx)
    known_rows = classified.loc[picked]

    novel = classified[classified["layer"] == "novel_anomaly"].copy()
    novel["_rank"] = (novel["is_attack"] == 0).astype(int)   # attack-labelled first
    novel = novel.sample(frac=1, random_state=seed).sort_values("_rank", kind="stable")
    novel_rows = novel.head(n_novel).drop(columns="_rank")
    return known_rows, novel_rows


# --------------------------------------------------------------------------- pipeline
def flow_records(attacks, row):
    """Graph input: this flow plus attack flows from the same source IP."""
    src = row["Source IP"]
    same = attacks[attacks["Source IP"] == src].head(200)
    records = [{
        "src_ip": str(row["Source IP"]), "dst_ip": str(row["Destination IP"]),
        "src_port": int(row["Source Port"]), "dst_port": int(row["Destination Port"]),
        "timestamp": str(row["Timestamp"]), "attack_type": str(row["Label"]),
    }]
    for _, r in same.iterrows():
        records.append({
            "src_ip": str(r["Source IP"]), "dst_ip": str(r["Destination IP"]),
            "src_port": int(r["Source Port"]), "dst_port": int(r["Destination Port"]),
            "timestamp": str(r["Timestamp"]), "attack_type": str(r["Label"]),
        })
    return records


def build_plan(crew_setup, feature_columns, attacks, row, expected_layer):
    features = [float(row[c]) for c in feature_columns]
    src_ip = str(row["Source IP"])
    label = str(row["Label"])
    attack_type = label if expected_layer == "known_attack" else None   # None -> "novel_anomaly"

    result = crew_setup.run_pipeline(flow_records(attacks, row), src_ip, features, attack_type=attack_type)
    detection, decision = result["detection"], result["decision"]
    if detection["detection_layer"] != expected_layer:
        return None, (
            f"layer mismatch for {src_ip}: batch said {expected_layer}, "
            f"official predict() said {detection['detection_layer']}"
        )

    stored_type = label if expected_layer == "known_attack" else "novel_anomaly"
    execution = result["execution_result"]
    if execution:
        response_line = (
            f"Response (SIMULATED): {execution.get('action')} on {execution.get('target_ip')}. "
            f"{execution.get('note', '')}"
        )
    else:
        response_line = "Response: none executed. Awaiting analyst approval."

    header = (
        "Source: SentinelSOC hybrid pipeline (Random Forest + Isolation Forest), replayed CICIDS2017 flow\n"
        f"Detection layer: {detection['detection_layer']}\n"
        f"Layer 1 attack probability: {detection['confidence']:.4f}\n"
        f"Layer 2 anomaly score: {detection['anomaly_score']:.4f}\n"
        f"Replay ground-truth label (from dataset, not predicted by the model): {label}\n\n"
    )
    report_text = header + result["report_text"].rstrip() + "\n\n" + response_line

    plan = {
        "meta": {
            "layer": detection["detection_layer"], "label": label,
            "confidence": detection["confidence"], "anomaly": detection["anomaly_score"],
            "action": decision["action"], "decision": decision["decision"],
            "risk_score": decision["risk_score"], "path": result["attack_path"],
        },
        "alert": {
            "src_ip": src_ip,
            "dst_ip": str(row["Destination IP"]),
            "attack_type": stored_type,
            "confidence_score": round(float(detection["confidence"]), 4),
            "status": "NEW",
        },
        "incident": {
            "alert_id": "<filled with the new alert id at insert time>",
            "attack_path": list(result["attack_path"]),
            "recommended_action": decision["action"],
            "risk_score": float(decision["risk_score"]),
            "decision": decision["decision"],
            "approved_by": None,
            "report_text": report_text,
            "status": "RESOLVED" if decision["decision"] == "AUTO_EXECUTED" else "OPEN",
        },
    }
    return plan, None


# --------------------------------------------------------------------------- output
def print_plans(plans):
    print("\n" + "=" * 100)
    print("PLANNED INSERTS (dry run unless you pass --commit)")
    print("=" * 100)
    header = f"{'#':>2}  {'layer':14} {'replay label':26} {'P(attack)':>9} {'anomaly':>8}  {'action':13} {'decision':17} {'risk':>6}"
    print(header)
    for i, p in enumerate(plans, 1):
        m = p["meta"]
        print(f"{i:>2}  {m['layer']:14} {m['label'][:26]:26} {m['confidence']:>9.4f} {m['anomaly']:>8.4f}  "
              f"{m['action']:13} {m['decision']:17} {m['risk_score']:>6}")
    print("\nFull payloads:")
    for i, p in enumerate(plans, 1):
        print(f"\n--- plan {i}: alert ---")
        print(json.dumps(p["alert"], indent=2, default=str))
        print(f"--- plan {i}: incident ---")
        print(json.dumps(p["incident"], indent=2, default=str))


def count_rows(db, table):
    res = db.table(table).select("*", count="exact").limit(1).execute()
    return res.count if res.count is not None else len(res.data or [])


def write_plans(db, plans, manifest_path):
    """INSERT only. Saves every new id to the manifest right after each insert."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest = {"created_utc": datetime.now(timezone.utc).isoformat(), "alerts": [], "incidents": []}

    def save():
        manifest_path.write_text(json.dumps(manifest, indent=2))

    save()
    for i, plan in enumerate(plans, 1):
        alert_res = db.table("alerts").insert(plan["alert"]).execute()
        alert_id = str(alert_res.data[0]["id"])
        manifest["alerts"].append(alert_id)
        save()

        incident = dict(plan["incident"])
        incident["alert_id"] = alert_id
        incident_res = db.table("incidents").insert(incident).execute()
        manifest["incidents"].append(str(incident_res.data[0]["id"]))
        save()
        print(f"  inserted plan {i}: alert {alert_id[:8]}... + linked incident")
    return manifest


# --------------------------------------------------------------------------- main
def main():
    args = parse_args()
    if args.no_llm:
        os.environ["LLM_PROVIDER"] = "none"

    from backend.agents import crew_setup
    from backend.modules import threat_detection

    feature_columns = threat_detection.FEATURE_COLUMNS
    df = load_flows(feature_columns)
    attacks = df[df["is_attack"] == 1][
        ["Source IP", "Destination IP", "Source Port", "Destination Port", "Timestamp", "Label"]
    ]

    pool, features = build_pool(df, feature_columns, args.pool, args.seed)
    print(f"Scoring a sample of {len(pool)} flows in batch to find demo flows ...")
    classified = classify_pool(threat_detection, pool, features)
    print_pool_summary(classified)

    known_rows, novel_rows = select_flows(classified, args.known, args.novel, args.seed)
    print(f"\nSelected {len(known_rows)} known-attack flow(s) and {len(novel_rows)} novel-anomaly flow(s).")
    if len(known_rows) < args.known:
        print("  note: fewer known attacks found than requested in this sample")
    if len(novel_rows) < args.novel:
        print("  note: fewer novel anomalies found than requested in this sample (try a larger --pool)")

    plans = []
    for layer, rows in (("known_attack", known_rows), ("novel_anomaly", novel_rows)):
        for _, row in rows.iterrows():
            plan, problem = build_plan(crew_setup, feature_columns, attacks, row, layer)
            if problem:
                print(f"  SKIPPED: {problem}")
                continue
            plans.append(plan)

    if not plans:
        sys.exit("Nothing to insert.")
    print_plans(plans)

    if not args.commit:
        print("\nDRY RUN ONLY. Nothing was written and Supabase was not contacted.")
        print("If the payloads look right, rerun with --commit.")
        return

    from backend.database import get_database

    db = get_database()
    before = {t: count_rows(db, t) for t in ("alerts", "incidents")}
    print(f"\nLIVE INSERT requested. Current rows: {before}")
    print(f"This will INSERT {len(plans)} alerts and {len(plans)} incidents. It never updates or deletes.")
    if input("Type INSERT to continue, anything else to cancel: ").strip() != "INSERT":
        print("Cancelled. Nothing was written.")
        return

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    manifest_path = RUNS_DIR / f"run_{stamp}.json"
    try:
        write_plans(db, plans, manifest_path)
    except Exception as exc:  # noqa: BLE001
        print(f"\nERROR during insert: {exc}")
        print(f"Stopped. IDs inserted so far are saved in {manifest_path}")
        sys.exit(1)

    after = {t: count_rows(db, t) for t in ("alerts", "incidents")}
    print(f"\nDone. Rows before: {before}  after: {after}")
    print(f"Inserted IDs saved to: {manifest_path}")


if __name__ == "__main__":
    main()
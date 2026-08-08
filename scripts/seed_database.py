"""
Script to seed initial database records (Users, Alerts, Incidents) into Supabase.
"""
import asyncio
from datetime import datetime, timedelta, timezone
from backend.database import get_database
from backend.auth.auth_utils import hash_password


async def seed():
    print("Connecting to Supabase...")
    db = get_database()

    now = datetime.now(timezone.utc)

    # 1. Seed Users
    print("Seeding users...")
    db.table("users").delete().neq("username", "").execute()
    users_data = [
        {
            "username": "admin",
            "hashed_password": hash_password("admin123"),
            "role": "admin",
            "created_at": now.isoformat(),
        },
        {
            "username": "analyst1",
            "hashed_password": hash_password("analyst123"),
            "role": "analyst",
            "created_at": now.isoformat(),
        },
    ]
    db.table("users").insert(users_data).execute()

    # 2. Seed Alerts
    print("Seeding alerts...")
    db.table("alerts").delete().neq("src_ip", "").execute()
    sample_alerts = [
        {
            "src_ip": "192.168.1.105",
            "dst_ip": "10.0.0.1",
            "attack_type": "DoS",
            "confidence_score": 0.94,
            "status": "INVESTIGATING",
            "timestamp": (now - timedelta(minutes=15)).isoformat(),
        },
        {
            "src_ip": "172.16.0.42",
            "dst_ip": "10.0.0.5",
            "attack_type": "PortScan",
            "confidence_score": 0.88,
            "status": "NEW",
            "timestamp": (now - timedelta(minutes=10)).isoformat(),
        },
        {
            "src_ip": "192.168.1.200",
            "dst_ip": "10.0.0.2",
            "attack_type": "Botnet",
            "confidence_score": 0.79,
            "status": "NEW",
            "timestamp": (now - timedelta(minutes=5)).isoformat(),
        },
    ]
    alerts_res = db.table("alerts").insert(sample_alerts).execute()
    inserted_alerts = alerts_res.data or []
    alert_id_1 = inserted_alerts[0]["id"] if len(inserted_alerts) > 0 else "mock-alert-1"
    alert_id_2 = inserted_alerts[1]["id"] if len(inserted_alerts) > 1 else "mock-alert-2"

    # 3. Seed Incidents
    print("Seeding incidents...")
    db.table("incidents").delete().neq("recommended_action", "").execute()
    sample_incidents = [
        {
            "alert_id": alert_id_1,
            "attack_path": ["192.168.1.105", "10.0.0.1", "10.0.0.5"],
            "recommended_action": "block_ip",
            "risk_score": 0.06,
            "decision": "AUTO_EXECUTED",
            "approved_by": "SYSTEM_AUTONOMOUS",
            "report_text": "Autonomous DoS Mitigation Report:\nAutomated response engine successfully mitigated DoS traffic from 192.168.1.105.",
            "status": "RESOLVED",
            "created_at": (now - timedelta(minutes=14)).isoformat(),
        },
        {
            "alert_id": alert_id_2,
            "attack_path": ["172.16.0.42", "10.0.0.5"],
            "recommended_action": "isolate_host",
            "risk_score": 0.12,
            "decision": "PENDING_APPROVAL",
            "approved_by": None,
            "report_text": "Port scan activity targeting database cluster requiring analyst review.",
            "status": "OPEN",
            "created_at": (now - timedelta(minutes=9)).isoformat(),
        },
    ]
    db.table("incidents").insert(sample_incidents).execute()

    print("Database seeding script configured for Supabase successfully!")


if __name__ == "__main__":
    asyncio.run(seed())

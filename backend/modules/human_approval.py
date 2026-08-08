"""
Module 8 — Human-in-the-Loop Approval

Queues high-risk decisions for analyst review. The dashboard reads
pending incidents from Supabase and lets an analyst approve/reject; this module
applies that decision directly back onto the incident record.
"""


async def approve(incident_id: str | int, analyst_username: str, db) -> dict:
    str_id = str(incident_id)
    response = db.table("incidents").select("*").eq("id", str_id).execute()
    incidents = response.data or []
    if not incidents:
        raise ValueError("Incident not found")

    update_data = {
        "decision": "APPROVED_AND_EXECUTED",
        "approved_by": analyst_username,
        "status": "RESOLVED",
    }

    updated_resp = db.table("incidents").update(update_data).eq("id", str_id).execute()
    if updated_resp.data:
        return updated_resp.data[0]
    
    incident = incidents[0]
    incident.update(update_data)
    return incident


async def reject(incident_id: str | int, analyst_username: str, db) -> dict:
    str_id = str(incident_id)
    response = db.table("incidents").select("*").eq("id", str_id).execute()
    incidents = response.data or []
    if not incidents:
        raise ValueError("Incident not found")

    update_data = {
        "decision": "REJECTED",
        "approved_by": analyst_username,
        "status": "RESOLVED",
    }

    updated_resp = db.table("incidents").update(update_data).eq("id", str_id).execute()
    if updated_resp.data:
        return updated_resp.data[0]

    incident = incidents[0]
    incident.update(update_data)
    return incident

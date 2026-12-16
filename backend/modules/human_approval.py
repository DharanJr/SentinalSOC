
"""
Module 8 — Human-in-the-Loop Approval

Processes analyst approval and rejection decisions.
Only incidents currently awaiting approval can be reviewed.
All response actions remain simulated.
"""


async def _get_pending_incident(incident_id: str | int, db) -> dict:
    str_id = str(incident_id)

    response = (
        db.table("incidents")
        .select("*")
        .eq("id", str_id)
        .execute()
    )

    incidents = response.data or []

    if not incidents:
        raise ValueError("Incident not found")

    incident = incidents[0]

    if incident.get("decision") != "PENDING_APPROVAL":
        raise ValueError(
            "Incident is not pending approval. No changes were made."
        )

    return incident


async def _update_decision(
    incident_id: str | int,
    analyst_username: str,
    decision: str,
    db,
) -> dict:
    str_id = str(incident_id)

    # Verify that the incident is eligible for review.
    await _get_pending_incident(str_id, db)

    update_data = {
        "decision": decision,
        "approved_by": analyst_username,
        "status": "RESOLVED",
    }

    # Include the pending condition in the update to prevent
    # changing an incident that has already received a decision.
    updated_resp = (
        db.table("incidents")
        .update(update_data)
        .eq("id", str_id)
        .eq("decision", "PENDING_APPROVAL")
        .select("*")
        .execute()
    )

    if updated_resp.data:
        return updated_resp.data[0]

    raise ValueError(
        "Incident could not be updated. It may already have been reviewed."
    )


async def approve(incident_id: str | int, analyst_username: str, db) -> dict:
    return await _update_decision(
        incident_id,
        analyst_username,
        "APPROVED_SIMULATED",
        db,
    )


async def reject(incident_id: str | int, analyst_username: str, db) -> dict:
    return await _update_decision(
        incident_id,
        analyst_username,
        "REJECTED",
        db,
    )

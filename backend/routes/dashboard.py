from fastapi import APIRouter, Depends
from backend.database import get_database
from backend.auth.deps import get_current_user

router = APIRouter()


@router.get("/summary")
async def summary(
    db=Depends(get_database),
    current_user: dict = Depends(get_current_user),
):
    try:
        alerts_res = db.table("alerts").select("*", count="exact").limit(1).execute()
        total_alerts = alerts_res.count if alerts_res.count is not None else len(alerts_res.data or [])
    except Exception:
        total_alerts = 0

    try:
        incidents_res = db.table("incidents").select("*", count="exact").limit(1).execute()
        total_incidents = incidents_res.count if incidents_res.count is not None else len(incidents_res.data or [])
    except Exception:
        total_incidents = 0

    try:
        pending_res = db.table("incidents").select("*", count="exact").eq("decision", "PENDING_APPROVAL").limit(1).execute()
        pending_approval = pending_res.count if pending_res.count is not None else len(pending_res.data or [])
    except Exception:
        pending_approval = 0

    try:
        approved_res = db.table("incidents").select("*", count="exact").eq("decision", "APPROVED_SIMULATED").limit(1).execute()
        approved_simulated = approved_res.count if approved_res.count is not None else len(approved_res.data or [])
    except Exception:
        approved_simulated = 0

    try:
        rejected_res = db.table("incidents").select("*", count="exact").eq("decision", "REJECTED").limit(1).execute()
        rejected = rejected_res.count if rejected_res.count is not None else len(rejected_res.data or [])
    except Exception:
        rejected = 0

    try:
        auto_res = db.table("incidents").select("*", count="exact").eq("decision", "AUTO_EXECUTED").limit(1).execute()
        auto_resolved = auto_res.count if auto_res.count is not None else len(auto_res.data or [])
    except Exception:
        auto_resolved = 0

    return {
        "total_alerts": total_alerts,
        "total_incidents": total_incidents,
        "pending_approval": pending_approval,
        "approved_simulated": approved_simulated,
        "rejected": rejected,
        "auto_resolved": auto_resolved,
    }

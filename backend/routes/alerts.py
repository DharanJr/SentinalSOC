from fastapi import APIRouter, Depends, HTTPException
from datetime import datetime, timezone
from backend.database import get_database
from backend.models.alert import AlertCreate
from backend.auth.deps import get_current_user

router = APIRouter()


@router.get("/")
async def list_alerts(
    limit: int = 50,
    db=Depends(get_database),
    current_user: dict = Depends(get_current_user),
):
    response = db.table("alerts").select("*").order("timestamp", desc=True).limit(limit).execute()
    return response.data or []


@router.post("/")
async def create_alert(
    alert_in: AlertCreate,
    db=Depends(get_database),
    current_user: dict = Depends(get_current_user),
):
    doc = alert_in.model_dump()
    if doc.get("timestamp") and isinstance(doc["timestamp"], datetime):
        doc["timestamp"] = doc["timestamp"].isoformat()
    elif not doc.get("timestamp"):
        doc["timestamp"] = datetime.now(timezone.utc).isoformat()

    result = db.table("alerts").insert(doc).execute()
    return result.data[0] if result.data else doc


@router.get("/{alert_id}")
async def get_alert(
    alert_id: str,
    db=Depends(get_database),
    current_user: dict = Depends(get_current_user),
):
    response = db.table("alerts").select("*").eq("id", alert_id).execute()
    if not response.data:
        raise HTTPException(status_code=404, detail="Alert not found")
    return response.data[0]

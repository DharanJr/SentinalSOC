
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from datetime import datetime, timezone

from backend.database import get_database
from backend.models.incident import IncidentCreate
from backend.modules import human_approval
from backend.auth.deps import get_current_user, require_role

router = APIRouter()


@router.get("/")
async def list_incidents(
    limit: int = 50,
    db=Depends(get_database),
    current_user: dict = Depends(get_current_user),
):
    response = (
        db.table("incidents")
        .select("*")
        .order("created_at", desc=True)
        .limit(limit)
        .execute()
    )
    return response.data or []


@router.get("/pending")
async def pending_incidents(
    db=Depends(get_database),
    current_user: dict = Depends(get_current_user),
):
    response = (
        db.table("incidents")
        .select("*")
        .eq("decision", "PENDING_APPROVAL")
        .order("created_at", desc=True)
        .execute()
    )
    return response.data or []


@router.post("/")
async def create_incident(
    incident_in: IncidentCreate,
    db=Depends(get_database),
    current_user: dict = Depends(get_current_user),
):
    doc = incident_in.model_dump()

    if doc.get("created_at") and isinstance(doc["created_at"], datetime):
        doc["created_at"] = doc["created_at"].isoformat()
    elif not doc.get("created_at"):
        doc["created_at"] = datetime.now(timezone.utc).isoformat()

    result = db.table("incidents").insert(doc).execute()
    return result.data[0] if result.data else doc


@router.get("/{incident_id}")
async def get_incident(
    incident_id: str,
    db=Depends(get_database),
    current_user: dict = Depends(get_current_user),
):
    response = (
        db.table("incidents")
        .select("*")
        .eq("id", incident_id)
        .execute()
    )

    incidents = response.data or []

    if not incidents:
        raise HTTPException(status_code=404, detail="Incident not found")

    return incidents[0]


@router.post("/{incident_id}/approve")
async def approve_incident(
    incident_id: str,
    db=Depends(get_database),
    current_user: dict = Depends(require_role(["analyst", "admin"])),
):
    analyst_name = current_user.get("username")
    if not isinstance(analyst_name, str) or not analyst_name.strip():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authenticated analyst identity is missing")

    try:
        return await human_approval.approve(
            incident_id,
            analyst_name,
            db,
        )
    except ValueError as exc:
        message = str(exc)
        status_code = 404 if message == "Incident not found" else 409
        raise HTTPException(status_code=status_code, detail=message)


@router.post("/{incident_id}/reject")
async def reject_incident(
    incident_id: str,
    db=Depends(get_database),
    current_user: dict = Depends(require_role(["analyst", "admin"])),
):
    analyst_name = current_user.get("username")
    if not isinstance(analyst_name, str) or not analyst_name.strip():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authenticated analyst identity is missing")

    try:
        return await human_approval.reject(
            incident_id,
            analyst_name,
            db,
        )
    except ValueError as exc:
        message = str(exc)
        status_code = 404 if message == "Incident not found" else 409
        raise HTTPException(status_code=status_code, detail=message)

from pydantic import BaseModel
from typing import Optional, List, Union, Any
from datetime import datetime


class IncidentBase(BaseModel):
    alert_id: str
    attack_path: Union[str, List[Any], Any]
    recommended_action: str
    risk_score: float
    decision: str
    approved_by: Optional[str] = None
    report_text: Optional[str] = None
    status: str = "OPEN"


class IncidentCreate(IncidentBase):
    created_at: Optional[datetime] = None


class IncidentInDB(IncidentBase):
    id: Optional[str] = None
    created_at: Optional[datetime] = None


class IncidentResponse(IncidentBase):
    id: Optional[str] = None
    created_at: Optional[datetime] = None

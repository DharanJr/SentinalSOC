from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class AlertBase(BaseModel):
    src_ip: str
    dst_ip: str
    attack_type: str
    confidence_score: float
    status: str = "NEW"


class AlertCreate(AlertBase):
    timestamp: Optional[datetime] = None


class AlertInDB(AlertBase):
    id: Optional[str] = None
    timestamp: Optional[datetime] = None


class AlertResponse(AlertBase):
    id: Optional[str] = None
    timestamp: Optional[datetime] = None

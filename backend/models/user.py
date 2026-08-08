from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class UserBase(BaseModel):
    username: str
    role: str = "analyst"


class UserCreate(UserBase):
    password: str


class UserInDB(UserBase):
    id: Optional[str] = None
    hashed_password: str
    created_at: Optional[datetime] = None


class UserResponse(UserBase):
    id: Optional[str] = None
    created_at: Optional[datetime] = None

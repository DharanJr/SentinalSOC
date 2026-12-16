from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from datetime import datetime, timezone
from backend.database import get_database
from backend.auth.auth_utils import hash_password, verify_password, create_access_token

router = APIRouter()


class RegisterRequest(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/register")
async def register(request: RegisterRequest, db=Depends(get_database)):
    existing = db.table("users").select("*").eq("username", request.username).execute()
    if existing.data:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already exists",
        )
    
    user_doc = {
        "username": request.username,
        "hashed_password": hash_password(request.password),
        # Public self-registration cannot grant privileged roles.
        "role": "analyst",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    result = db.table("users").insert(user_doc).execute()
    new_user = result.data[0] if result.data else {}
    return {
        "message": "User created",
        "username": request.username,
        "id": new_user.get("id"),
    }


@router.post("/login")
async def login(request: LoginRequest, db=Depends(get_database)):
    response = db.table("users").select("*").eq("username", request.username).execute()
    users = response.data or []
    if not users:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    
    user = users[0]
    if not verify_password(request.password, user.get("hashed_password", "")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    
    token = create_access_token({
        "sub": user["username"],
        "role": user.get("role", "analyst"),
    })
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user["username"],
        "role": user.get("role", "analyst"),
    }

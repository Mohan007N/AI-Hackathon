"""
Authentication API routes for JARVIS.

POST /api/auth/register — Register a new user account and start an authenticated session.
POST /api/auth/login    — Sign in and receive an HttpOnly session cookie + bearer token.
POST /api/auth/logout   — Revoke current session and clear cookie.
GET  /api/auth/me       — Inspect the currently authenticated user.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from config import settings
from services.auth_service import (
    SESSION_COOKIE_NAME,
    AuthError,
    extract_session_token,
    get_auth_service,
    require_auth,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    email: str = Field(..., min_length=3, max_length=200)
    password: str = Field(..., min_length=8, max_length=256)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=200)
    password: str = Field(..., min_length=1, max_length=256)


def _set_session_cookie(response: Response, token: str) -> None:
    max_age = max(1, int(getattr(settings, "SESSION_TTL_HOURS", 24))) * 3600
    samesite = str(getattr(settings, "COOKIE_SAMESITE", "lax")).lower()
    if samesite not in {"lax", "strict", "none"}:
        samesite = "lax"
    secure = bool(getattr(settings, "COOKIE_SECURE", False))
    if samesite == "none":
        secure = True
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite=samesite,
        path="/",
    )


@router.post("/register", status_code=status.HTTP_201_CREATED, summary="Create a JARVIS user account")
async def register(body: RegisterRequest, response: Response):
    auth = get_auth_service()
    try:
        user, token = auth.register_user(body.name, body.email, body.password)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    _set_session_cookie(response, token)
    return {"user": user, "token": token}


@router.post("/login", summary="Sign in to JARVIS")
async def login(body: LoginRequest, response: Response):
    auth = get_auth_service()
    try:
        user, token = auth.authenticate_user(body.email, body.password)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    _set_session_cookie(response, token)
    return {"user": user, "token": token}


@router.post("/logout", summary="Sign out and revoke session token")
async def logout(request: Request, response: Response):
    token: Optional[str] = extract_session_token(request)
    get_auth_service().revoke_token(token)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"success": True, "message": "Signed out."}


@router.get("/me", summary="Get currently authenticated user profile")
async def me(current_user: dict = Depends(require_auth)):
    return {"user": current_user}


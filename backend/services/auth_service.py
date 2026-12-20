"""
Authentication and session authorization service for JARVIS.

Uses SQLite (same database path as TaskPersistence) with:
- Salted scrypt password hashing (constant-time verification)
- Cryptographically random session tokens stored ONLY as SHA-256 hashes
- HttpOnly cookie ('jarvis_session') and Authorization: Bearer <token> support
- Strict task-level ownership enforcement (never trust task IDs as credentials)
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, HTTPException, Request, status

from config import settings

logger = logging.getLogger(__name__)

SESSION_COOKIE_NAME = "jarvis_session"
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_AUTH_DB_LOCK = threading.Lock()


class AuthError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _hash_password(password: str, salt_hex: Optional[str] = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return salt.hex(), derived.hex()


def _verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    try:
        _, derived_hex = _hash_password(password, salt_hex=salt_hex)
        return hmac.compare_digest(derived_hex, expected_hash_hex)
    except Exception:
        return False


class AuthService:
    """SQLite-backed user account and session manager."""

    def __init__(self, db_path: Optional[str] = None):
        self._explicit_db_path = db_path
        self._init_db()

    @property
    def db_path(self) -> Path:
        raw = self._explicit_db_path or getattr(settings, "DATABASE_PATH", None)
        if raw:
            return Path(raw).resolve()
        return (Path(__file__).parent.parent / "data" / "tasks.db").resolve()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 5000")
        except Exception:
            pass
        return conn

    def _init_db(self) -> None:
        with _AUTH_DB_LOCK:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS auth_users (
                        user_id TEXT PRIMARY KEY,
                        email TEXT UNIQUE NOT NULL,
                        name TEXT NOT NULL,
                        password_salt TEXT NOT NULL,
                        password_hash TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS auth_sessions (
                        token_hash TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES auth_users(user_id)
                    )
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id)")
                conn.commit()
            finally:
                conn.close()

    def register_user(self, name: str, email: str, password: str) -> tuple[dict[str, Any], str]:
        clean_name = (name or "").strip()[:100]
        clean_email = (email or "").strip().lower()[:200]
        if not clean_name:
            raise AuthError("Name is required.", status_code=400)
        if not _EMAIL_RE.match(clean_email):
            raise AuthError("Enter a valid email address.", status_code=400)
        if not password or len(password) < 8:
            raise AuthError("Password must be at least 8 characters.", status_code=400)
        if len(password) > 256:
            raise AuthError("Password exceeds maximum length.", status_code=400)

        salt_hex, hash_hex = _hash_password(password)
        user_id = f"usr_{uuid.uuid4().hex[:12]}"
        now = datetime.now(tz=timezone.utc).isoformat()

        with _AUTH_DB_LOCK:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute("SELECT user_id FROM auth_users WHERE email = ?", (clean_email,))
                if cur.fetchone():
                    raise AuthError("An account with this email already exists.", status_code=409)
                cur.execute(
                    """
                    INSERT INTO auth_users (user_id, email, name, password_salt, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, clean_email, clean_name, salt_hex, hash_hex, now),
                )
                conn.commit()
            finally:
                conn.close()

        token = self.create_session(user_id)
        return {"user_id": user_id, "name": clean_name, "email": clean_email, "created_at": now}, token

    def authenticate_user(self, email: str, password: str) -> tuple[dict[str, Any], str]:
        clean_email = (email or "").strip().lower()
        if not clean_email or not password:
            raise AuthError("Email and password are required.", status_code=400)

        with _AUTH_DB_LOCK:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT user_id, email, name, password_salt, password_hash, created_at FROM auth_users WHERE email = ?",
                    (clean_email,),
                )
                row = cur.fetchone()
            finally:
                conn.close()

        if not row or not _verify_password(password, row["password_salt"], row["password_hash"]):
            raise AuthError("Invalid email or password.", status_code=401)

        user = {
            "user_id": row["user_id"],
            "name": row["name"],
            "email": row["email"],
            "created_at": row["created_at"],
        }
        token = self.create_session(row["user_id"])
        return user, token

    def create_session(self, user_id: str) -> str:
        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(raw_token)
        now_dt = datetime.now(tz=timezone.utc)
        ttl_hours = max(1, int(getattr(settings, "SESSION_TTL_HOURS", 24)))
        expires_dt = now_dt + timedelta(hours=ttl_hours)

        with _AUTH_DB_LOCK:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "DELETE FROM auth_sessions WHERE expires_at < ?",
                    (now_dt.isoformat(),),
                )
                cur.execute(
                    """
                    INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (token_hash, user_id, now_dt.isoformat(), expires_dt.isoformat()),
                )
                conn.commit()
            finally:
                conn.close()
        return raw_token

    def get_user_by_token(self, raw_token: Optional[str]) -> Optional[dict[str, Any]]:
        if not raw_token or len(raw_token) < 16:
            return None
        token_hash = _hash_token(raw_token)
        now_iso = datetime.now(tz=timezone.utc).isoformat()
        with _AUTH_DB_LOCK:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT u.user_id, u.name, u.email, u.created_at, s.expires_at
                    FROM auth_sessions s
                    JOIN auth_users u ON s.user_id = u.user_id
                    WHERE s.token_hash = ?
                    """,
                    (token_hash,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                if str(row["expires_at"]) <= now_iso:
                    cur.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,))
                    conn.commit()
                    return None
                return {
                    "user_id": row["user_id"],
                    "name": row["name"],
                    "email": row["email"],
                    "created_at": row["created_at"],
                }
            finally:
                conn.close()

    def revoke_token(self, raw_token: Optional[str]) -> None:
        if not raw_token:
            return
        token_hash = _hash_token(raw_token)
        with _AUTH_DB_LOCK:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,))
                conn.commit()
            finally:
                conn.close()


_auth_service = AuthService()


def get_auth_service() -> AuthService:
    return _auth_service


def extract_session_token(request: Request) -> Optional[str]:
    """Extract session token from Authorization: Bearer header or HttpOnly session cookie."""
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip()
    return None


async def require_auth(request: Request) -> dict[str, Any]:
    """FastAPI dependency requiring an authenticated user session."""
    token = extract_session_token(request)
    user = _auth_service.get_user_by_token(token)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def assert_task_owner(run: Optional[dict[str, Any]], user: dict[str, Any], task_id: str = "") -> dict[str, Any]:
    """Verify run exists AND belongs strictly to the authenticated user (fail closed on unowned runs)."""
    if not run:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task '{task_id}' not found." if task_id else "Task not found.",
        )
    owner_id = run.get("owner_id")
    if not owner_id or str(owner_id) != str(user.get("user_id") or ""):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access this task.",
        )
    return run


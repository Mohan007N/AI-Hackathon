"""
Global pytest configuration and fixtures for JARVIS backend test suite.
Provides local mock portal lifecycle fixtures, test client, and environment configurations.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

# Ensure backend root is on sys.path
_BACKEND_DIR = Path(__file__).parent.parent.resolve()
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

# Default environment configuration for tests
os.environ.setdefault("PORTAL_URL", "http://127.0.0.1:8000/test-portal")
os.environ.setdefault("BROWSER_HEADLESS", "false")
os.environ.setdefault("DATABASE_PATH", str(_BACKEND_DIR / "data" / "test_tasks.db"))
os.environ.setdefault("ENABLE_TEST_PORTAL", "true")
os.environ.setdefault("APP_ENV", "test")

from main import app
from services.auth_service import get_auth_service

TEST_USER_EMAIL = "pytest_primary@jarvis.local"
TEST_USER_PASS = "PytestPass!2026"
OTHER_USER_EMAIL = "pytest_other@jarvis.local"
OTHER_USER_PASS = "OtherPass!2026"


def get_or_create_test_user(email: str = TEST_USER_EMAIL, password: str = TEST_USER_PASS, name: str = "Pytest User") -> tuple[dict, str]:
    """Create or authenticate a real SQLite test user session without weakening auth."""
    auth = get_auth_service()
    try:
        user, token = auth.register_user(name, email, password)
        return user, token
    except Exception:
        user, token = auth.authenticate_user(email, password)
        return user, token


def auth_headers(email: str = TEST_USER_EMAIL, password: str = TEST_USER_PASS, name: str = "Pytest User") -> dict[str, str]:
    _, token = get_or_create_test_user(email, password, name)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def test_user():
    user, _ = get_or_create_test_user()
    return user


@pytest.fixture(scope="session")
def other_test_user():
    user, _ = get_or_create_test_user(OTHER_USER_EMAIL, OTHER_USER_PASS, "Other User")
    return user


@pytest.fixture(scope="session")
def test_client(test_user):
    """Shared authenticated TestClient for FastAPI endpoints."""
    _, token = get_or_create_test_user()
    with TestClient(app, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client


@pytest.fixture(scope="session")
def other_user_client(other_test_user):
    """Second authenticated TestClient for cross-user authorization tests."""
    _, token = get_or_create_test_user(OTHER_USER_EMAIL, OTHER_USER_PASS, "Other User")
    with TestClient(app, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client


@pytest.fixture(scope="session")
def anon_client():
    """Unauthenticated TestClient verifying fail-closed 401 enforcement."""
    with TestClient(app) as client:
        yield client


@pytest.fixture(scope="session")
def mock_portal_base_url():
    """Returns the base URL for the local controlled mock portal."""
    return "http://127.0.0.1:8000/test-portal"


@pytest.fixture(autouse=True)
def ensure_test_dirs():
    """Ensure test log and data directories exist before each test."""
    (_BACKEND_DIR / "logs").mkdir(parents=True, exist_ok=True)
    (_BACKEND_DIR / "data").mkdir(parents=True, exist_ok=True)
    yield

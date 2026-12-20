"""
Configuration module for Safe Web Interactive Agent backend.
Reads all settings from environment variables via python-dotenv.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env file from backend directory or project root
_env_path = Path(__file__).parent.parent / ".env"
if _env_path.exists():
    load_dotenv(dotenv_path=_env_path)
else:
    load_dotenv()


class Settings:
    # ── Organizer Portal ──────────────────────────────────────────────────────
    PORTAL_URL: str = os.getenv("PORTAL_URL", "")
    TEAM_CODE: str = os.getenv("TEAM_CODE", "")

    # ── LLM Configuration (Groq Primary Provider) ─────────────────────────────
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "groq")
    GROQ_API_KEY: str = os.getenv("GROQ_API_KEY", "")
    GROQ_MODEL: str = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
    GROQ_FALLBACK_MODELS: list[str] = [
        "openai/gpt-oss-20b",
        "qwen/qwen3.8-27b",
    ]
    GROQ_BASE_URL: str = os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1")

    # Deprecated fallback provider
    OPENROUTER_API_KEY: str = os.getenv("OPENROUTER_API_KEY", "")
    OPENROUTER_MODEL: str = os.getenv(
        "OPENROUTER_MODEL", "openai/gpt-4o-mini"
    )
    OPENROUTER_BASE_URL: str = os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")

    # ── Frontend & CORS ────────────────────────────────────────────────────────
    FRONTEND_URL: str = os.getenv("FRONTEND_URL", "http://localhost:5173")
    CORS_ORIGINS: str = os.getenv("CORS_ORIGINS", "")

    # ── Logging ───────────────────────────────────────────────────────────────
    LOG_DIRECTORY: str = os.getenv(
        "LOG_DIRECTORY",
        str(Path(__file__).parent.parent / "logs"),
    )

    # ── Browser ───────────────────────────────────────────────────────────────
    # Local desktop execution defaults to visible Chromium (headless=False)
    # Cloud environments (Render, Linux container, etc.) default to headless=True
    _is_cloud: bool = bool(
        os.getenv("RENDER") or os.getenv("VERCEL") or os.getenv("RAILWAY_ENVIRONMENT") or os.getenv("CONTAINER")
    )
    _default_headless: str = "true" if _is_cloud else "false"
    BROWSER_HEADLESS: bool = os.getenv("BROWSER_HEADLESS", _default_headless).lower() in (
        "true", "1", "yes"
    )
    BROWSER_TIMEOUT_MS: int = int(os.getenv("BROWSER_TIMEOUT_MS", "30000"))

    # ── HTTP Client ───────────────────────────────────────────────────────────
    HTTP_TIMEOUT: int = int(os.getenv("HTTP_TIMEOUT", "30"))

    # ── Task Execution & Persistence ──────────────────────────────────────────
    MAX_STEPS: int = int(os.getenv("MAX_STEPS", "25"))
    MAX_CONCURRENT_TASKS_PER_USER: int = int(os.getenv("MAX_CONCURRENT_TASKS_PER_USER", "3"))
    TASK_DEADLINE_SECONDS: int = int(os.getenv("TASK_DEADLINE_SECONDS", "600"))
    MAX_EVENTS_PER_RUN: int = int(os.getenv("MAX_EVENTS_PER_RUN", "500"))
    MAX_SCREENSHOTS_PER_RUN: int = int(os.getenv("MAX_SCREENSHOTS_PER_RUN", "20"))
    APPROVAL_TIMEOUT_SECONDS: int = int(os.getenv("APPROVAL_TIMEOUT_SECONDS", "300"))
    APPROVAL_CONFIRM_TIMEOUT_SECONDS: int = int(os.getenv("APPROVAL_CONFIRM_TIMEOUT_SECONDS", "30"))
    MANUAL_AUTH_TIMEOUT_SECONDS: int = int(os.getenv("MANUAL_AUTH_TIMEOUT_SECONDS", "300"))
    DOWNLOADS_DIRECTORY: str = os.getenv(
        "DOWNLOADS_DIRECTORY",
        str(Path(__file__).parent.parent / "downloads"),
    )
    DATABASE_PATH: str = os.getenv(
        "DATABASE_PATH",
        str(Path(__file__).parent.parent / "data" / "tasks.db"),
    )

    # ── App, Auth & Server ────────────────────────────────────────────────────
    APP_ENV: str = os.getenv("APP_ENV", "development")
    HOST: str = os.getenv("HOST", "0.0.0.0" if _is_cloud else "127.0.0.1")
    PORT: int = int(os.getenv("PORT", "8000"))
    DEBUG: bool = os.getenv("DEBUG", "false").lower() in ("true", "1", "yes")
    SESSION_TTL_HOURS: int = int(os.getenv("SESSION_TTL_HOURS", "24"))
    COOKIE_SECURE: bool = os.getenv(
        "COOKIE_SECURE",
        "true" if (os.getenv("APP_ENV", "development").lower() == "production" or _is_cloud) else "false",
    ).lower() in ("true", "1", "yes")
    COOKIE_SAMESITE: str = os.getenv(
        "COOKIE_SAMESITE",
        "none" if (os.getenv("APP_ENV", "development").lower() == "production" or _is_cloud) else "lax",
    ).lower()
    CORS_ALLOW_VERCEL_PREVIEW: bool = os.getenv("CORS_ALLOW_VERCEL_PREVIEW", "false").lower() in (
        "true", "1", "yes"
    )
    ENABLE_TEST_PORTAL: bool = os.getenv(
        "ENABLE_TEST_PORTAL",
        "false" if os.getenv("APP_ENV", "development").lower() == "production" else "true",
    ).lower() in ("true", "1", "yes")

    def validate(self) -> list[str]:
        """Return list of validation warnings for missing critical config."""
        warnings: list[str] = []
        if not self.PORTAL_URL:
            warnings.append("PORTAL_URL is not set")
        if not self.TEAM_CODE:
            warnings.append("TEAM_CODE is not set")
        if self.LLM_PROVIDER == "groq":
            if not self.GROQ_API_KEY:
                warnings.append("GROQ_API_KEY is not set")
        elif not self.OPENROUTER_API_KEY and not self.GROQ_API_KEY:
            warnings.append("LLM API key is not set")
        return warnings


settings = Settings()


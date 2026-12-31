"""Runtime paths and environment settings for PhishLens."""

from __future__ import annotations

import os
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"


def load_dotenv() -> None:
    """Load simple KEY=value lines from .env without extra dependencies."""

    path = ROOT_DIR / ".env"
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


load_dotenv()

DATA_DIR = Path(os.environ.get("PHISHLENS_DATA_DIR", ROOT_DIR / "site_data"))
DB_PATH = Path(os.environ.get("PHISHLENS_DB", DATA_DIR / "phishlens.db"))
REPORT_PATH = Path(os.environ.get("PHISHLENS_REPORT", ROOT_DIR / "report.json"))


def gmail_client_id() -> str:
    return os.environ.get("GOOGLE_CLIENT_ID", "").strip()


def gmail_client_secret() -> str:
    return os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()


def gmail_configured() -> bool:
    return bool(gmail_client_id() and gmail_client_secret())


def gmail_redirect_uri(base_url: str) -> str:
    configured = os.environ.get("GOOGLE_REDIRECT_URI", "").strip()
    if configured:
        return configured
    return f"{base_url.rstrip('/')}/auth/google/callback"


def app_base_url(request_base: str = "") -> str:
    configured = os.environ.get("APP_BASE_URL", "").strip()
    if configured:
        return configured.rstrip("/")
    return request_base.rstrip("/")


def gmail_sync_limit() -> int:
    try:
        value = int(os.environ.get("GMAIL_SYNC_LIMIT", "50"))
    except ValueError:
        value = 50
    return max(5, min(value, 100))

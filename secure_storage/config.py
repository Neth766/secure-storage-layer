"""Runtime configuration for the Secure Storage Layer service."""

from __future__ import annotations

import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
BASE_DIR = PACKAGE_DIR.parent
STATIC_DIR = PACKAGE_DIR / "static"
DATA_DIR = PACKAGE_DIR / "data"

USERS_FILE = BASE_DIR / "users.json"
AUDIT_LOG_FILE = DATA_DIR / "audit.log"

APP_TITLE = "Secure Storage Layer"
APP_DESCRIPTION = (
    "A defense-in-depth FastAPI service for encrypted per-user storage, "
    "integrity verification, RBAC, and audit logging."
)

JWT_SECRET = os.getenv(
    "JWT_SECRET",
    "change-this-before-production-with-at-least-32-bytes",
)
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

LOCKOUT_THRESHOLD = int(os.getenv("LOCKOUT_THRESHOLD", "5"))
LOCKOUT_DURATION_SECONDS = int(os.getenv("LOCKOUT_DURATION_SECONDS", "300"))

HMAC_SECRET = os.getenv(
    "HMAC_SECRET",
    "change-this-before-production-hmac-secret-with-at-least-32-bytes",
).encode("utf-8")


def ensure_runtime_artifacts() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not USERS_FILE.exists():
        USERS_FILE.write_text("{}\n", encoding="utf-8")

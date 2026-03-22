"""Core application service for authentication, storage, and monitoring."""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status

from audit_logger import log_event, read_recent_events
from crypto_module import (
    IntegrityError,
    TokenValidationError,
    create_access_token,
    decode_access_token,
    decrypt_text,
    derive_encryption_key,
    encrypt_text,
    hash_password,
    protect_blob,
    unprotect_blob,
    verify_password,
)

from . import __version__
from .config import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    AUDIT_LOG_FILE,
    DATA_DIR,
    HMAC_SECRET,
    JWT_ALGORITHM,
    JWT_SECRET,
    LOCKOUT_DURATION_SECONDS,
    LOCKOUT_THRESHOLD,
    USERS_FILE,
    ensure_runtime_artifacts,
)


class SecureStorageService:
    """Business logic for the secure storage service."""

    USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

    def __init__(self) -> None:
        ensure_runtime_artifacts()

    def load_users(self) -> dict[str, dict[str, Any]]:
        ensure_runtime_artifacts()
        try:
            content = USERS_FILE.read_text(encoding="utf-8").strip()
            return json.loads(content or "{}")
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="users.json is malformed.",
            ) from exc

    def save_users(self, users: dict[str, dict[str, Any]]) -> None:
        USERS_FILE.write_text(json.dumps(users, indent=2) + "\n", encoding="utf-8")

    def validate_username(self, username: str) -> str:
        candidate = username.strip()
        if not self.USERNAME_PATTERN.fullmatch(candidate):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Username must be 3-32 characters and use letters, numbers, dots, dashes, or underscores.",
            )
        return candidate

    def validate_password(self, password: str) -> str:
        if len(password) < 8:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Password must be at least 8 characters long.",
            )
        return password

    def storage_path(self, username: str) -> Path:
        return DATA_DIR / f"{username}.bin"

    def _password_record(self, user: dict[str, Any]) -> dict[str, Any]:
        return {
            "salt": user["password_salt"],
            "iterations": int(user["password_iterations"]),
            "hash": user["password_hash"],
        }

    def _require_storage_password(self, user: dict[str, Any], password: str) -> None:
        if not verify_password(password, self._password_record(user)):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect storage password.",
            )

    def register_user(self, username: str, password: str, *, source_ip: str | None = None) -> dict[str, str]:
        username = self.validate_username(username)
        password = self.validate_password(password)
        users = self.load_users()

        if username in users:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="User already exists.",
            )

        password_record = hash_password(password)
        role = "admin" if not users else "user"
        users[username] = {
            "password_hash": password_record["hash"],
            "password_salt": password_record["salt"],
            "password_iterations": password_record["iterations"],
            "role": role,
            "failed_attempts": 0,
            "lockout_until": 0,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self.save_users(users)

        log_event(
            AUDIT_LOG_FILE,
            actor=username,
            action="REGISTER",
            outcome="SUCCESS",
            source_ip=source_ip,
            details={"role": role},
        )
        return {"message": f"Registered successfully as {role}."}

    def login_user(self, username: str, password: str, *, source_ip: str | None = None) -> dict[str, str]:
        username = self.validate_username(username)
        password = self.validate_password(password)
        users = self.load_users()
        user = users.get(username)

        if not user:
            log_event(
                AUDIT_LOG_FILE,
                actor=username,
                action="LOGIN",
                outcome="DENIED",
                source_ip=source_ip,
                details={"reason": "unknown_user"},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials.",
            )

        now = int(time.time())
        if int(user.get("lockout_until", 0)) > now:
            seconds_remaining = int(user["lockout_until"]) - now
            log_event(
                AUDIT_LOG_FILE,
                actor=username,
                action="LOGIN",
                outcome="LOCKED",
                source_ip=source_ip,
                details={"seconds_remaining": seconds_remaining},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account locked. Try again in {seconds_remaining} seconds.",
            )

        if not verify_password(password, self._password_record(user)):
            user["failed_attempts"] = int(user.get("failed_attempts", 0)) + 1

            if user["failed_attempts"] >= LOCKOUT_THRESHOLD:
                user["lockout_until"] = now + LOCKOUT_DURATION_SECONDS
                log_event(
                    AUDIT_LOG_FILE,
                    actor=username,
                    action="LOGIN",
                    outcome="LOCKED",
                    source_ip=source_ip,
                    details={"failed_attempts": user["failed_attempts"]},
                )
                self.save_users(users)
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Account locked for {LOCKOUT_DURATION_SECONDS} seconds after repeated failures.",
                )

            self.save_users(users)
            log_event(
                AUDIT_LOG_FILE,
                actor=username,
                action="LOGIN",
                outcome="DENIED",
                source_ip=source_ip,
                details={"failed_attempts": user["failed_attempts"]},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials.",
            )

        user["failed_attempts"] = 0
        user["lockout_until"] = 0
        self.save_users(users)

        token = create_access_token(
            subject=username,
            role=str(user["role"]),
            secret_key=JWT_SECRET,
            algorithm=JWT_ALGORITHM,
            expires_minutes=ACCESS_TOKEN_EXPIRE_MINUTES,
        )
        log_event(
            AUDIT_LOG_FILE,
            actor=username,
            action="LOGIN",
            outcome="SUCCESS",
            source_ip=source_ip,
            details={"role": user["role"]},
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "role": str(user["role"]),
        }

    def authenticate_token(self, token: str | None, *, source_ip: str | None = None) -> dict[str, str]:
        if not token:
            log_event(
                AUDIT_LOG_FILE,
                actor="anonymous",
                action="TOKEN_VALIDATION",
                outcome="DENIED",
                source_ip=source_ip,
                details={"reason": "missing_token"},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing bearer token.",
            )

        try:
            payload = decode_access_token(
                token,
                secret_key=JWT_SECRET,
                algorithms=[JWT_ALGORITHM],
            )
        except TokenValidationError:
            log_event(
                AUDIT_LOG_FILE,
                actor="anonymous",
                action="TOKEN_VALIDATION",
                outcome="DENIED",
                source_ip=source_ip,
                details={"reason": "invalid_or_expired_token"},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token.",
            )

        users = self.load_users()
        if payload["sub"] not in users:
            log_event(
                AUDIT_LOG_FILE,
                actor=payload["sub"],
                action="TOKEN_VALIDATION",
                outcome="DENIED",
                source_ip=source_ip,
                details={"reason": "user_missing"},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token subject no longer exists.",
            )

        return payload

    def require_admin(self, username: str, role: str, *, source_ip: str | None = None) -> None:
        if role != "admin":
            log_event(
                AUDIT_LOG_FILE,
                actor=username,
                action="DASHBOARD_ACCESS",
                outcome="DENIED",
                source_ip=source_ip,
                details={"reason": "rbac_denied"},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin access required.",
            )

    def store_secret(
        self,
        username: str,
        password: str,
        plaintext: str,
        *,
        source_ip: str | None = None,
    ) -> dict[str, Any]:
        users = self.load_users()
        user = users[username]
        self._require_storage_password(user, password)

        key = derive_encryption_key(
            password,
            salt=user["password_salt"],
            iterations=int(user["password_iterations"]),
        )
        ciphertext = encrypt_text(plaintext, key)
        blob = protect_blob(ciphertext, HMAC_SECRET)
        target = self.storage_path(username)
        target.write_bytes(blob)

        log_event(
            AUDIT_LOG_FILE,
            actor=username,
            action="STORE_SECRET",
            outcome="SUCCESS",
            source_ip=source_ip,
            details={"file_name": target.name, "size_bytes": len(blob)},
        )
        return {
            "message": "Data stored securely.",
            "file_name": target.name,
            "size_bytes": len(blob),
        }

    def retrieve_secret(self, username: str, password: str, *, source_ip: str | None = None) -> dict[str, str]:
        users = self.load_users()
        user = users[username]
        self._require_storage_password(user, password)
        target = self.storage_path(username)

        if not target.exists():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No stored data found for this user.",
            )

        blob = target.read_bytes()
        try:
            ciphertext = unprotect_blob(blob, HMAC_SECRET)
        except IntegrityError:
            log_event(
                AUDIT_LOG_FILE,
                actor=username,
                action="RETRIEVE_SECRET",
                outcome="DENIED",
                source_ip=source_ip,
                details={"reason": "integrity_check_failed"},
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Integrity check failed. Stored file appears to be tampered.",
            )

        key = derive_encryption_key(
            password,
            salt=user["password_salt"],
            iterations=int(user["password_iterations"]),
        )
        plaintext = decrypt_text(ciphertext, key)

        log_event(
            AUDIT_LOG_FILE,
            actor=username,
            action="RETRIEVE_SECRET",
            outcome="SUCCESS",
            source_ip=source_ip,
            details={"file_name": target.name},
        )
        return {"data": plaintext}

    def file_metadata(self, username: str) -> dict[str, Any]:
        target = self.storage_path(username)
        if not target.exists():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No stored data found for this user.",
            )

        blob = target.read_bytes()
        ciphertext = blob[32:] if len(blob) > 32 else b""
        return {
            "file_name": target.name,
            "size_bytes": len(blob),
            "ciphertext_preview": ciphertext[:24].hex(),
        }

    def dashboard(self) -> dict[str, Any]:
        users = self.load_users()
        now = int(time.time())
        active_lockouts = [
            username
            for username, record in users.items()
            if int(record.get("lockout_until", 0)) > now
        ]
        return {
            "total_users": len(users),
            "encrypted_objects": len(list(DATA_DIR.glob("*.bin"))),
            "active_lockouts": active_lockouts,
            "recent_logs": list(reversed(read_recent_events(AUDIT_LOG_FILE, limit=20))),
        }

    def health(self) -> dict[str, str]:
        ensure_runtime_artifacts()
        return {
            "status": "ok",
            "version": __version__,
            "users_file": str(USERS_FILE),
            "data_dir": str(DATA_DIR),
        }

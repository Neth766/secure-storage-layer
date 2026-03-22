"""Cryptographic helpers for password hashing, JWTs, encryption, and HMAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from cryptography.fernet import Fernet, InvalidToken

DEFAULT_PASSWORD_ITERATIONS = 310_000


class CredentialsError(Exception):
    """Raised when a caller provides the wrong storage password."""


class IntegrityError(Exception):
    """Raised when encrypted data fails HMAC verification."""


class TokenValidationError(Exception):
    """Raised when a JWT cannot be decoded safely."""


def hash_password(
    password: str,
    *,
    salt: str | None = None,
    iterations: int = DEFAULT_PASSWORD_ITERATIONS,
) -> dict[str, Any]:
    salt = salt or os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    )
    return {
        "salt": salt,
        "iterations": iterations,
        "hash": digest.hex(),
    }


def verify_password(password: str, password_record: dict[str, Any]) -> bool:
    candidate = hash_password(
        password,
        salt=password_record["salt"],
        iterations=password_record["iterations"],
    )
    return hmac.compare_digest(candidate["hash"], password_record["hash"])


def derive_encryption_key(
    password: str,
    *,
    salt: str,
    iterations: int = DEFAULT_PASSWORD_ITERATIONS,
) -> bytes:
    key_material = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    )
    return base64.urlsafe_b64encode(key_material)


def encrypt_text(plaintext: str, key: bytes) -> bytes:
    return Fernet(key).encrypt(plaintext.encode("utf-8"))


def decrypt_text(ciphertext: bytes, key: bytes) -> str:
    try:
        return Fernet(key).decrypt(ciphertext).decode("utf-8")
    except InvalidToken as exc:
        raise CredentialsError("Invalid storage password.") from exc


def generate_hmac(data: bytes, secret: bytes) -> bytes:
    return hmac.new(secret, data, hashlib.sha256).digest()


def protect_blob(ciphertext: bytes, hmac_secret: bytes) -> bytes:
    return generate_hmac(ciphertext, hmac_secret) + ciphertext


def unprotect_blob(blob: bytes, hmac_secret: bytes) -> bytes:
    if len(blob) < 32:
        raise IntegrityError("Stored file is not a valid secure blob.")

    received_hmac = blob[:32]
    ciphertext = blob[32:]
    expected_hmac = generate_hmac(ciphertext, hmac_secret)

    if not hmac.compare_digest(received_hmac, expected_hmac):
        raise IntegrityError("Stored file failed integrity validation.")

    return ciphertext


def create_access_token(
    *,
    subject: str,
    role: str,
    secret_key: str,
    algorithm: str,
    expires_minutes: int,
) -> str:
    issued_at = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "role": role,
        "iat": issued_at,
        "exp": issued_at + timedelta(minutes=expires_minutes),
    }
    return jwt.encode(payload, secret_key, algorithm=algorithm)


def decode_access_token(token: str, *, secret_key: str, algorithms: list[str]) -> dict[str, Any]:
    try:
        payload = jwt.decode(token, secret_key, algorithms=algorithms)
    except jwt.InvalidTokenError as exc:
        raise TokenValidationError("Invalid or expired token.") from exc
    return {
        "sub": str(payload["sub"]),
        "role": str(payload["role"]),
    }

"""Pydantic request and response models."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32, description="Unique username for the account.")
    password: str = Field(..., min_length=8, max_length=128, description="Password used for login and storage key derivation.")


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=8, max_length=128)


class StoreRequest(BaseModel):
    password: str = Field(..., min_length=8, max_length=128, description="User password used to derive the encryption key.")
    data: str = Field(..., min_length=1, max_length=4096, description="Plaintext secret to encrypt and store.")


class RetrieveRequest(BaseModel):
    password: str = Field(..., min_length=8, max_length=128, description="User password required to decrypt the stored secret.")


class MessageResponse(BaseModel):
    message: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


class StoreResponse(BaseModel):
    message: str
    file_name: str
    size_bytes: int


class RetrieveResponse(BaseModel):
    data: str


class StorageMetadataResponse(BaseModel):
    file_name: str
    size_bytes: int
    ciphertext_preview: str


class DashboardResponse(BaseModel):
    total_users: int
    encrypted_objects: int
    active_lockouts: list[str]
    recent_logs: list[dict[str, Any]]


class HealthResponse(BaseModel):
    status: str
    version: str
    users_file: str
    data_dir: str

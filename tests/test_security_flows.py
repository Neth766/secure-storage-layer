from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import secure_storage.api as api_module
import secure_storage.config as config_module
import secure_storage.service as service_module
from secure_storage.service import SecureStorageService


@pytest.fixture()
def client(tmp_path, monkeypatch):
    users_file = tmp_path / "users.json"
    data_dir = tmp_path / "data"
    audit_log_file = data_dir / "audit.log"

    monkeypatch.setattr(config_module, "USERS_FILE", users_file)
    monkeypatch.setattr(config_module, "DATA_DIR", data_dir)
    monkeypatch.setattr(config_module, "AUDIT_LOG_FILE", audit_log_file)

    monkeypatch.setattr(service_module, "USERS_FILE", users_file)
    monkeypatch.setattr(service_module, "DATA_DIR", data_dir)
    monkeypatch.setattr(service_module, "AUDIT_LOG_FILE", audit_log_file)

    api_module.service = SecureStorageService()
    return TestClient(api_module.app)


def auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def register_and_login(client: TestClient, username: str, password: str) -> tuple[str, str]:
    register_response = client.post("/auth/register", json={"username": username, "password": password})
    assert register_response.status_code == 201

    login_response = client.post("/auth/login", json={"username": username, "password": password})
    assert login_response.status_code == 200
    payload = login_response.json()
    return payload["access_token"], payload["role"]


def test_first_user_becomes_admin(client: TestClient):
    _, role = register_and_login(client, "alice", "Sup3rSafe!123")
    assert role == "admin"


def test_store_and_retrieve_round_trip(client: TestClient):
    token, _ = register_and_login(client, "alice", "Sup3rSafe!123")

    store_response = client.post(
        "/storage/store",
        headers=auth_header(token),
        json={"password": "Sup3rSafe!123", "data": "db_password=super-secret"},
    )
    assert store_response.status_code == 200

    retrieve_response = client.post(
        "/storage/retrieve",
        headers=auth_header(token),
        json={"password": "Sup3rSafe!123"},
    )
    assert retrieve_response.status_code == 200
    assert retrieve_response.json()["data"] == "db_password=super-secret"


def test_wrong_storage_password_is_denied(client: TestClient):
    token, _ = register_and_login(client, "alice", "Sup3rSafe!123")
    client.post(
        "/storage/store",
        headers=auth_header(token),
        json={"password": "Sup3rSafe!123", "data": "api_key=secret"},
    )

    response = client.post(
        "/storage/retrieve",
        headers=auth_header(token),
        json={"password": "WrongPass!999"},
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect storage password."


def test_file_tampering_is_detected(client: TestClient):
    token, _ = register_and_login(client, "alice", "Sup3rSafe!123")
    client.post(
        "/storage/store",
        headers=auth_header(token),
        json={"password": "Sup3rSafe!123", "data": "classified"},
    )

    blob_path = service_module.DATA_DIR / "alice.bin"
    blob = bytearray(blob_path.read_bytes())
    blob[-1] ^= 0xFF
    blob_path.write_bytes(bytes(blob))

    response = client.post(
        "/storage/retrieve",
        headers=auth_header(token),
        json={"password": "Sup3rSafe!123"},
    )
    assert response.status_code == 400
    assert "Integrity check failed" in response.json()["detail"]


def test_rbac_blocks_non_admin_dashboard_access(client: TestClient):
    register_and_login(client, "adminuser", "Sup3rSafe!123")
    user_token, _ = register_and_login(client, "bob", "Sup3rSafe!123")

    response = client.get("/admin/dashboard", headers=auth_header(user_token))
    assert response.status_code == 403
    assert response.json()["detail"] == "Admin access required."


def test_invalid_token_is_rejected(client: TestClient):
    response = client.get(
        "/storage/file-metadata",
        headers={"Authorization": "Bearer definitely-invalid"},
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid or expired token."


def test_bruteforce_attempts_trigger_lockout(client: TestClient):
    register_and_login(client, "alice", "Sup3rSafe!123")

    for _ in range(4):
        response = client.post("/auth/login", json={"username": "alice", "password": "WrongPass!999"})
        assert response.status_code == 401

    locked_response = client.post("/auth/login", json={"username": "alice", "password": "WrongPass!999"})
    assert locked_response.status_code == 403
    assert "Account locked" in locked_response.json()["detail"]


def test_dashboard_includes_recent_audit_events(client: TestClient):
    admin_token, _ = register_and_login(client, "alice", "Sup3rSafe!123")
    client.post(
        "/storage/store",
        headers=auth_header(admin_token),
        json={"password": "Sup3rSafe!123", "data": "dashboard-proof"},
    )

    response = client.get("/admin/dashboard", headers=auth_header(admin_token))
    assert response.status_code == 200
    payload = response.json()
    assert payload["total_users"] == 1
    assert payload["encrypted_objects"] == 1
    assert payload["recent_logs"]
    assert any(event["action"] == "STORE_SECRET" for event in payload["recent_logs"])

    log_lines = (service_module.DATA_DIR / "audit.log").read_text(encoding="utf-8").splitlines()
    assert log_lines
    json.loads(log_lines[-1])

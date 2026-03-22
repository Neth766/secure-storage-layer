"""FastAPI application wiring and route definitions."""

from __future__ import annotations

from fastapi import Body, Depends, FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles

from .config import APP_DESCRIPTION, APP_TITLE, STATIC_DIR
from .models import (
    DashboardResponse,
    HealthResponse,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    RetrieveRequest,
    RetrieveResponse,
    StorageMetadataResponse,
    StoreRequest,
    StoreResponse,
    TokenResponse,
)
from .service import SecureStorageService

service = SecureStorageService()
security = HTTPBearer(auto_error=False)

tags_metadata = [
    {
        "name": "Authentication",
        "description": "Register accounts and issue JWT bearer tokens.",
    },
    {
        "name": "Storage",
        "description": "Encrypt, store, inspect, and retrieve per-user secrets.",
    },
    {
        "name": "Administration",
        "description": "Monitor service activity and security events.",
    },
    {
        "name": "Operations",
        "description": "Operational endpoints for local runs and deployments.",
    },
]

app = FastAPI(
    title=APP_TITLE,
    summary="Encrypted storage with RBAC, integrity validation, and audit logging.",
    description=APP_DESCRIPTION,
    version="1.0.0",
    contact={"name": "Project Owner", "url": "https://github.com/"},
    license_info={"name": "MIT"},
    openapi_tags=tags_metadata,
    swagger_ui_parameters={"defaultModelsExpandDepth": 1, "docExpansion": "list"},
)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def get_current_session(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> dict[str, str]:
    token = credentials.credentials if credentials else None
    return service.authenticate_token(token, source_ip=get_client_ip(request))


def require_admin(
    request: Request,
    session: dict[str, str] = Depends(get_current_session),
) -> dict[str, str]:
    service.require_admin(session["sub"], session["role"], source_ip=get_client_ip(request))
    return session


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["Operations"],
    summary="Check service health",
)
def health() -> dict[str, str]:
    return service.health()


@app.post(
    "/auth/register",
    response_model=MessageResponse,
    status_code=201,
    tags=["Authentication"],
    summary="Register a new user",
)
def register(
    request: Request,
    payload: RegisterRequest = Body(
        ...,
        examples={
            "default": {
                "summary": "Admin registration",
                "value": {"username": "alice", "password": "Sup3rSafe!123"},
            }
        },
    ),
) -> dict[str, str]:
    return service.register_user(payload.username, payload.password, source_ip=get_client_ip(request))


@app.post(
    "/auth/login",
    response_model=TokenResponse,
    tags=["Authentication"],
    summary="Authenticate and receive a JWT",
)
def login(
    request: Request,
    payload: LoginRequest = Body(
        ...,
        examples={
            "default": {
                "summary": "Login request",
                "value": {"username": "alice", "password": "Sup3rSafe!123"},
            }
        },
    ),
) -> dict[str, str]:
    return service.login_user(payload.username, payload.password, source_ip=get_client_ip(request))


@app.post(
    "/storage/store",
    response_model=StoreResponse,
    tags=["Storage"],
    summary="Encrypt and store secret data",
)
def store_secret(
    request: Request,
    payload: StoreRequest = Body(
        ...,
        examples={
            "default": {
                "summary": "Store secret",
                "value": {"password": "Sup3rSafe!123", "data": "api-key=top-secret-value"},
            }
        },
    ),
    session: dict[str, str] = Depends(get_current_session),
) -> dict[str, object]:
    return service.store_secret(
        session["sub"],
        payload.password,
        payload.data,
        source_ip=get_client_ip(request),
    )


@app.post(
    "/storage/retrieve",
    response_model=RetrieveResponse,
    tags=["Storage"],
    summary="Retrieve and decrypt stored data",
)
def retrieve_secret(
    request: Request,
    payload: RetrieveRequest = Body(
        ...,
        examples={
            "default": {
                "summary": "Retrieve secret",
                "value": {"password": "Sup3rSafe!123"},
            }
        },
    ),
    session: dict[str, str] = Depends(get_current_session),
) -> dict[str, str]:
    return service.retrieve_secret(session["sub"], payload.password, source_ip=get_client_ip(request))


@app.get(
    "/storage/file-metadata",
    response_model=StorageMetadataResponse,
    tags=["Storage"],
    summary="Inspect encrypted file metadata",
)
def file_metadata(session: dict[str, str] = Depends(get_current_session)) -> dict[str, object]:
    return service.file_metadata(session["sub"])


@app.get(
    "/admin/dashboard",
    response_model=DashboardResponse,
    tags=["Administration"],
    summary="Review audit logs and security state",
)
def dashboard(_: dict[str, str] = Depends(require_admin)) -> dict[str, object]:
    return service.dashboard()

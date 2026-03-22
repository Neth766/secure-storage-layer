# Secure Storage Layer

A security-focused FastAPI backend for encrypted per-user storage with JWT authentication, RBAC, brute-force protection, integrity verification, audit logging, Docker packaging, a lightweight monitoring dashboard, and CI-backed security tests.

## Why this project stands out

This repository is built to show systems thinking rather than just API wiring. It combines authentication, authorization, encryption, integrity controls, operational logging, test automation, and containerization into one cohesive service that is easy to demo and easy to review.

## Architecture

![Architecture diagram](./screenshots/architecture-diagram.svg)

## Security controls

- JWT-based authentication with signed bearer tokens
- Role-based access control with an admin-only monitoring dashboard
- PBKDF2 password hashing with per-user salt and high iteration count
- Brute-force protection with automatic account lockout after repeated failures
- Fernet encryption for stored secrets
- HMAC integrity verification for tamper detection
- Structured audit logging with actor, action, outcome, source IP, and details
- CI-backed security regression tests
- Dockerized runtime with a non-root container user

## Threat model

| Asset | Threat | Mitigation |
| --- | --- | --- |
| User credentials | Password theft or replay | PBKDF2 hashing, JWT expiry, lockout thresholds |
| Stored secret files | Unauthorized disclosure | Per-user encryption derived from password material |
| Stored secret files | Silent tampering | HMAC verification before decryption |
| Admin observability | Privilege abuse | RBAC enforcement on dashboard endpoint |
| Authentication flow | Brute-force login attempts | Failed-attempt tracking and timed lockout |
| API trust boundary | Invalid or forged tokens | JWT signature validation and audit logging |

## Attack scenarios tested

- Brute force: repeated bad logins trigger a timed account lockout
- File tampering: HMAC validation fails before any plaintext is returned
- Unauthorized access: non-admin users are blocked from the dashboard
- Invalid token: malformed or expired JWTs are rejected with `401 Unauthorized`
- Wrong storage password: decryption fails without exposing stored data

## API surface

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/` | Web dashboard |
| `GET` | `/health` | Service health and runtime paths |
| `POST` | `/auth/register` | Register a new user |
| `POST` | `/auth/login` | Authenticate and receive JWT |
| `POST` | `/storage/store` | Encrypt and store data for the authenticated user |
| `POST` | `/storage/retrieve` | Retrieve and decrypt the authenticated user's data |
| `GET` | `/storage/file-metadata` | Show encrypted file metadata and ciphertext preview |
| `GET` | `/admin/dashboard` | View user counts, lockouts, and audit logs |

Interactive API documentation is available at [`/docs`](http://127.0.0.1:8000/docs) when the service is running locally.

## Local development

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Open:

- Dashboard: [http://127.0.0.1:8000/](http://127.0.0.1:8000/)
- Swagger UI: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

## Docker

Build and run:

```bash
docker build -t secure-storage .
docker run -p 8000:8000 secure-storage
```

Optional hardening variables:

```bash
JWT_SECRET=replace-me-with-a-long-random-secret
HMAC_SECRET=replace-me-with-another-long-random-secret
ACCESS_TOKEN_EXPIRE_MINUTES=30
LOCKOUT_THRESHOLD=5
LOCKOUT_DURATION_SECONDS=300
```

## Demo flow

Use this order for a concise 60-90 second walkthrough:

1. Register the first user and show they receive the `admin` role.
2. Log in and capture the JWT-backed session.
3. Store a secret and open `/storage/file-metadata` to show encrypted bytes only.
4. Tamper with the stored `.bin` file using [`demo/tamper_file.ps1`](./demo/tamper_file.ps1), then show retrieval failing on integrity verification.
5. Retry retrieval with a wrong storage password and show access is denied.
6. Trigger repeated failed logins to demonstrate lockout.
7. Open the admin dashboard and highlight the audit trail.

The recording checklist lives in [`demo/README.md`](./demo/README.md). Screenshot capture guidance lives in [`screenshots/README.md`](./screenshots/README.md).

## GitHub readiness

- GitHub Actions workflow at `.github/workflows/ci.yml` runs the security test suite on pushes and pull requests.
- `LICENSE` and `SECURITY.md` make the repository feel complete and intentional.
- `requirements-dev.txt` keeps test dependencies separate from runtime dependencies.
- `.env.example` documents the runtime configuration expected for deployment.

## Verification

Run the automated checks before pushing:

```bash
venv\Scripts\activate
python -m pytest tests -q
```

The test suite covers:

- Admin bootstrapping for the first account
- Encrypted store and retrieve round-trip
- Wrong password denial
- File tampering detection
- RBAC enforcement on the dashboard
- Invalid JWT rejection
- Brute-force lockout behavior
- Audit-log visibility in the admin dashboard

## Project structure

```text
secure-storage-layer/
├── app.py
├── main.py
├── crypto_module.py
├── audit_logger.py
├── requirements.txt
├── requirements-dev.txt
├── Dockerfile
├── README.md
├── LICENSE
├── SECURITY.md
├── .env.example
├── users.json
├── demo/
├── screenshots/
├── tests/
└── secure_storage/
    ├── api.py
    ├── config.py
    ├── models.py
    ├── service.py
    ├── static/
    └── data/
```

## Deployment ideas

This API is ready to be deployed on Render, Railway, or AWS once environment variables are configured and `users.json` is treated as runtime state rather than sample data. For a public portfolio, add a live API link and two or three polished screenshots after recording the demo.

## Resume-ready project line

Built a secure storage backend implementing encryption, RBAC, brute-force protection, integrity verification, audit logging, FastAPI documentation, CI-backed testing, and Dockerized deployment.

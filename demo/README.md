# Demo Recording Checklist

Record a short, focused walkthrough and save it here as something like `secure-storage-demo.mp4`.

Suggested sequence:

1. Open the dashboard and briefly introduce the security controls.
2. Register a new user and show the first user becomes `admin`.
3. Log in and mention the JWT-based session.
4. Store a secret and open file metadata to prove the stored content is encrypted.
5. Run `tamper_file.ps1` against the user's `.bin` file and show retrieval failing on integrity verification.
6. Retry retrieval with a wrong password and show decryption is denied.
7. Trigger repeated bad logins to lock the account.
8. Open the admin dashboard and point to the audit trail.

Keep the video under GitHub's file-size limits or link it from a release if it grows too large.

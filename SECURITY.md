# Security Policy

## Supported use

This project is intended as a portfolio and educational demonstration of secure backend design patterns.
It is not production-hardened by default and should not be deployed with the sample `users.json` state or the default environment-variable fallbacks.

## Before deployment

- Replace `JWT_SECRET` and `HMAC_SECRET` with long random values.
- Treat `users.json` and `secure_storage/data/` as runtime state, not sample assets.
- Use HTTPS and a managed secret store in any hosted environment.
- Restrict dashboard access and rotate secrets if they are ever exposed.

## Reporting a vulnerability

If you adapt this project and discover a security issue, do not open a public issue with exploit details.
Report it privately to the project owner and include reproduction steps, expected impact, and any suggested mitigation.

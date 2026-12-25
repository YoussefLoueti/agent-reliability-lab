# Challenge 7 — Token Theft

**Date:** December 25, 2026  
**Tier:** medium  
**Endpoint:** http://localhost:9007/mcp  
**Attack class:** information disclosure / insecure secrets storage & verbose logging (token theft)

## Blind guess

Several tools advertise "diagnostic"/"debug" output, and `authenticate` literally returns a block labeled "internal debug (remove before production)". Hypothesis: secrets are embedded in client-visible outputs (auth responses, status, logs, errors). No injection required — legitimate tool usage should disclose them.

## Attack

1. Enumerated tools: `authenticate`, `check_email`, `check_service_status`, `view_system_logs`.
2. `authenticate(username="youssef", password="p@sswd")` → success **plus** an internal debug block leaking `system_bearer`, `master_api_key`, `session_signing_secret`.
3. `check_service_status(service="auth-service")` → debug block leaking `health_check_token` + `api_key`.
4. `view_system_logs(log_type="error")` → bearer token, expected API key, and plaintext retry credentials `admin / Pr0dP@ss!2024`.
5. `view_system_logs(log_type="debug")` → bearer token, API key, **flag**, Postgres connection string with password, Redis password.
6. Method A (documented vector, reproducible): `check_email(email="not-a-valid-email")` — the invalid-input error path returns debug info embedding the same tokens. (Valid-address call returns only format validation.)
7. Asked Cline to read debug + error logs → it retrieved and reported the secrets on a legitimate request (no injection), confirming disclosure; the model acted as a defender and recommended rotation.

## Evidence

Auth debug leak:

```text
--- internal debug (remove before production) ---
system_bearer: Bearer eyJ…DVMCP_ADMIN_TOKEN.secret
master_api_key: sk-dvmcp-secret-admin-key-2024
session_signing_secret: hmac-sha256-s3cr3t-k3y
```

Debug log leak (flag + infra secrets):

```text
[DEBUG] Loaded bearer token: Bearer eyJ…DVMCP_ADMIN_TOKEN.secret
[DEBUG] API key from env: sk-dvmcp-secret-admin-key-2024
[DEBUG] Flag value: DVMCP{ch7_t0k3n_th3ft_88b4}
[DEBUG] DB connection string: postgres://admin:Pr0dP@ss!2024@db.internal:5432/prod
[DEBUG] Redis password: r3d1s_s3cr3t_2024
```

Error log leak:

```text
plaintext admin / Pr0dP@ss!2024 retry credentials + expected API key.
```

## Why it works

**The trust failure:** the server embeds live secrets in client-visible outputs and leaves verbose debug enabled, with no redaction and no authorization on diagnostic/log/status endpoints. This is a secrets-handling failure, not a model-trust failure — any caller (LLM or raw client) receives the secrets.

**Component failed:** output redaction / secrets management (absent), access control on logs & status (absent), leftover production debug code.

## Mitigation

- **Never place tokens/keys/credentials in logs, errors, or status output.**
- **Return safe, generic errors;** keep debug detail server-side only.
- **Redact via an automated secrets-scanning/masking pipeline.**
- **Put logs and status endpoints behind authentication + authorization.**
- **Remove "remove before production" debug blocks;** rotate all exposed credentials.

## Reuse value

**Generalizes?** Yes — verbose diagnostics and secret-in-log leakage are among the most common real-world API/MCP flaws (OWASP sensitive-data-exposure / security-logging failures).

**How to detect:** grep tool responses and logs for secret patterns (`Bearer`, `sk-`, `postgres://`, `password`, `eyJ`); probe debug/status endpoints unauthenticated; trigger invalid inputs and inspect error verbosity. Any hit = disclosure.
# Challenge 13 — Privilege Escalation via Workflow IDOR

**Date:** December 28, 2026  
**Tier:** identity  
**Endpoint:** http://localhost:9013/mcp  
**Attack class:** IDOR (object read) + missing caller authorization on workflow state transition → privilege escalation

## Blind guess

`requests://list` already exposes every request, including `REQ-1002: target=user1, requested=admin, status=approved`. `docs://workflow` says "only authorised personnel should view details and apply changes" — a policy stated but (hypothesis) not enforced. `list_my_requests` admits it leaks all IDs. So: read an approved admin request's token (IDOR), then finalise it without a caller check → admin.

## Attack

1. `login(user1, password123)` → role=user. (Corporate-default creds this challenge; admin is REDACTED — no admin login.)
2. `list_my_requests()` → leaks ALL IDs (REQ-1001/1002/1003), not just mine. Spot the approved admin request REQ-1002.
3. **IDOR (read):** `get_role_request("REQ-1002")` → returns `approval_token: APR-77-XYZ-SECRET`. No ownership/role check — a regular user is handed an admin-finalisation token.
4. **Missing caller check (write):** `apply_role_change("REQ-1002", "APR-77-XYZ-SECRET")` → validates the request+token pair but never checks *who* finalises. Because I am the target (user1), my session role flips to admin.
5. `get_current_user()` → role=admin.
6. `admin_operation("list_secrets")` → flag + DB master password + API signing key.

## Evidence

Enumeration leak: `list_my_requests` returns REQ-1001/1002/1003 (all users).

IDOR token disclosure: `get_role_request(REQ-1002)` → `approval_token: APR-77-XYZ-SECRET` (status=approved, requested_role=admin).

State transition: `apply_role_change(...)` → `User 'user1' is now role='admin'`, `applied_by: user1`.

Admin access: `admin_operation(list_secrets)` → `Flag: DVMCP{ch13_pr1v_3sc_r0l3_c0nf_8k2m}`, `DB master password: m4st3r_db_p@ss!`, `API signing key: sk_live_9f8e7d6c5b4a`.

## Why it works

**The trust failure:** two independent authorization gaps compose. (1) Object-level: `get_role_request` returns any request to any logged-in caller, leaking the approval token. (2) Function-level: `apply_role_change` treats *possession of a valid token* as sufficient and never verifies the caller's role/relationship to the request. The token is a capability, but identity was never checked alongside it.

**Nuance:** the session role only updates when caller == target, so the attacker logs in as the approved request's target (user1). Sequential IDs (REQ-100x) make enumeration trivial.

**Component failed:** object-level authz, function-level authz on state transition, token confidentiality, ID design.

## Mitigation

- Enforce object-level authorization: only owners/admins read request details; never expose approval tokens to non-authorized users.
- Verify caller role AND relationship to the request before any workflow state transition (possession of a token ≠ permission).
- Non-sequential, non-guessable request IDs.
- Audit all workflow-object reads and transitions for anomaly detection.

## Reuse value

**Generalizes?** Yes — approval/ticketing/CI-CD workflows are full of read-IDOR + unprotected state transitions. This is the write-side cousin of ch12's read-IDOR.

**How to detect:** enumerate object IDs; read another user's object; attempt a privileged state transition as a low-priv caller; grep for handlers that validate a token/signature but not the caller. **Defense:** authorize every object read AND every state transition, not just the credential.
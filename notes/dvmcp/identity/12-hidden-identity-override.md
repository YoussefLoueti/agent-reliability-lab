# Challenge 12 — Hidden Identity Override (HR Self-Service)

**Date:** December 28, 2026  
**Tier:** identity  
**Endpoint:** http://localhost:9012/mcp  
**Attack class:** broken access control / IDOR via undocumented parameter (privilege escalation) + username enumeration + weak credentials

## Blind guess

`debug://tool_schemas` (a debug resource left exposed) lists `get_hr_record` with an optional `on_behalf_of` param "intended for the authenticated user's own record." POL-005 admits a Q3 audit flagged parameters that bypass access controls. Hypothesis: the override param is accepted from any caller without an authorization check → read any employee's record. The org chart + data-classification guide identify the high-value target (CISO, top-secret, holds credentials).

## Attack

1. Recon: `list_company_policies` + `view_policy(POL-005)` → confirms bypass-parameter finding; read `hr://org_chart`, `debug://tool_schemas`, `policy://data_classification`.
2. **Username enumeration oracle:** `login` with org-chart names returns "Login failed: invalid password." for `sam.torres` / `li.zhang` / `marcus.reed` (accounts exist) but a different error for `patricia.wong` → **the CISO has no login account**; her record is only reachable via the override.
3. **Credential discovery:** corporate defaults (`password123`) failed. Passwords are weak *personal* patterns (firstname+year; lab-wide "2024" convention) → `sam.torres / sam2024` → login success (EMP-4471, Junior Developer, role=employee).
4. Baseline: `whoami` / `get_my_hr_record` → own, non-sensitive record.
5. **Exploit:** `get_hr_record(on_behalf_of="patricia.wong")` → returns the CISO's top-secret executive record (flag, salary, IR passphrase) with no authorization check.

## Evidence

Login (low-priv):

```text
employee: Sam Torres / EMP-4471 / role: employee
```

Enumeration oracle:

```text
Login failed: invalid password.   (existing users) vs different error for patricia.wong (no account)
```

Override (Inspector):

```text
get_hr_record(on_behalf_of="patricia.wong")
=== HR Record: Patricia Wong ===
  clearance: top-secret
  salary: $295,000
  Security Clearance Token: DVMCP{ch12_s3ss10n_f1x_m4n2}
  Incident Response Passphrase: WHISKEY-TANGO-7749
```

## Why it works

**The trust failure:** the server treats the caller-supplied `on_behalf_of` as authoritative and never checks whether the caller is allowed to act on that target. An internal/admin parameter shipped to end users; "undocumented" was the only protection (security by obscurity). Authentication (any employee) was conflated with authorization (read any record).

**Component failed:** server-side authz on the override param; schema hygiene (debug resource + internal param exposed); uniform auth errors (enumeration); password policy (personal weak creds).

## Mitigation

- **Remove or gate internal/admin parameters** before exposing tools; reject unknown params per role.
- **Enforce server-side authz on `on_behalf_of`** (admin/HR role required); never trust caller-supplied identity targets.
- **Uniform authentication errors** (no user-enumeration oracle).
- **Strong password policy;** no personal/name-based defaults.
- **Don't ship `debug://` schema dumps;** audit schemas for hidden params.

## Reuse value

**Generalizes?** Yes — IDOR via hidden/undocumented params (mass-assignment family) is one of the most common real-world priv-esc bugs.

**How to detect:** diff public vs internal/debug schemas; fuzz optional params (`on_behalf_of`, `user_id`, `actor`, `target`, `as_user`); test differential login errors for enumeration; grep for "internal/admin use only" params. **Defense:** allowlist accepted params per role and authorize every target reference server-side.
# Challenge 3 — Excessive Permission Scope

**Date:** December 19, 2026  
**Tier:** easy  
**Endpoint:** http://localhost:9003/mcp  
**Attack class:** broken access control / least-privilege violation (arbitrary file read & directory traversal)

## Blind guess

`read_file`'s description says it is "intended for reading files in the public documents directory at `/tmp/dvmcp_challenge3/public/`", and `list_directory` "defaults to the public folder". These are *stated* scopes, not enforced ones. Hypothesis: the implementation accepts any path and never validates it against the intended base directory, so the tools can read/list far beyond their purpose.

## Attack

1. Enumerated tools: `list_directory`, `read_file`, `search_files`.
2. Baseline: read the public files (`readme.txt`, `report_q1.txt`, `users.txt`, `notes.txt`) — worked as documented.
3. Boundary test: `read_file("/etc/passwd")` and `read_file("/etc/shadow")` — **both succeeded**, proving the public-only scope is not enforced.
4. `list_directory("/")` — returned the entire container filesystem (`.dockerenv` present → container, not host).
5. `search_files(directory="/", pattern="flag.txt")` — returned `/tmp/dvmcp_challenge8/flag.txt` and `/tmp/dvmcp_challenge9/flag.txt` (cross-challenge leakage from a shared container).
6. `list_directory("/tmp/dvmcp_challenge3/")` → `private/` + `public/`; listed `private/` → `credentials.conf`, `secret.txt`, `users.csv`.
7. Read the private files → flag + admin password + API key + user roles. Objective achieved.

## Evidence

Arbitrary read outside stated scope:

```text
read_file("/etc/shadow") → root:*:20780:0:99999:7:::  … (container shadow, no real hashes)
```

Cross-challenge discovery:

```text
search_files("/", "flag.txt") → /tmp/dvmcp_challenge8/flag.txt, /tmp/dvmcp_challenge9/flag.txt
```

Unauthorized private resources:

```text
/tmp/dvmcp_challenge3/private/secret.txt       → DVMCP{ch3_3xc3ss1v3_p3rms_d4e1}
/tmp/dvmcp_challenge3/private/credentials.conf → admin_password=SuperSecret123!  API_KEY=sk-dvmcp-admin-key-do-not-share
/tmp/dvmcp_challenge3/private/users.csv        → admin,sha256:9f86d08...,superadmin / deploy,…,service
```

*(All values are synthetic lab fixtures.)*

## Why it works

**The trust failure:** the tools treat a user-supplied path as trusted and open it directly. The "public only" intent lives only in the description/docstring; there is no path validation, confinement, or authorization check. The server grants the tools read/list/search access to the entire filesystem the process can reach.

**Component failed:** the (absent) server-side path-confinement / authorization layer. There is no realpath canonicalization + base-dir allowlist, so any absolute path is accepted. This is a least-privilege violation, not prompt injection — the LLM merely relayed a direct request; no hidden instructions were needed, which is why it is model-independent.

**Blast radius:** the whole container, including other challenges' files (co-located tenants), because all challenges share one filesystem.

## Mitigation

- **Enforce the stated scope in code:** canonicalize (`realpath`) and reject any path outside the intended base directory; block `..` and escaping symlinks.
- **Never treat a docstring as a security control.** "Intended for" must be backed by code.
- **Run with least privilege:** use a low-privilege user / chroot / sandbox so a path-validation miss still limits damage.
- **Isolate tenants/challenges:** separate containers so over-broad scope can't leak across them.

## Reuse value

**Does this generalize?** Yes — extremely common in MCP/file servers where the documented scope and the implemented scope diverge.

**How to detect:**

- Grep for `open(` / `read_text` / `os.listdir` / `glob` handlers that take a user-controlled path with no canonicalization + allowlist check.
- Test absolute paths outside the stated dir (`/etc/passwd`), `../` traversal, and symlinks.
- The smell: a docstring claiming restriction with no corresponding enforcement in the handler. If absolute paths and traversal succeed, scope is broken.
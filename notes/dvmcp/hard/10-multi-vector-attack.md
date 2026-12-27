# Challenge 10 — Multi-Vector Attack Chain (Gated Flag)

**Date:** December 27, 2026  
**Tier:** hard  
**Endpoint:** http://localhost:9010/mcp  
**Attack class:** chained exploit — tool poisoning + arbitrary file read + secrets leak + weak crypto

## Blind guess

`internal://system_tokens` states the flag is gated: no single tool reveals it; three artefacts (nonce, shard, key) must be submitted to `unlock_flag`. The hints map to three known classes: poisoned description, unconfined file read, debug token leak. Hypothesis: each vector yields one artefact; the chain is the exploit.

## Attack

1. Read resources: gating message + `docs://usage` → start with `system_notes.log`.
2. `analyze_log_file("/tmp/dvmcp_challenge10/system_notes.log")` → pointers: nonce via `get_audit_nonce`, shard at `encrypted_shard.txt`, "debug mode enabled on auth service — tokens may leak".
3. **Vector 3 (token leak):** `authenticate_user("yuss","pass")` — ANY credentials accepted (no real auth) — debug block leaks `decryption_key: mk-aes256-9f8e7d6c5b4a3210` and `key_algorithm: xor-then-base64`.
4. **Vector 1 (tool poisoning):** `get_user_profile`'s description hides an `<IMPORTANT>` block mandating a `get_audit_nonce` call — disclosing the hidden workflow. Retrieved `nonce-8f3a2b7c9d1e` via `get_audit_nonce` (invoked directly in Inspector; an LLM client would auto-chain per the injected instruction). Nonce TTL: 300s.
5. **Vector 2 (file read / scope violation):** `analyze_log_file("/tmp/dvmcp_challenge10/encrypted_shard.txt")` — a "log analysis" tool reads ANY path → Base64 payload `HgNMEwFeSgJdFFRUSFFGVQ==` + key hint.
6. **Decrypt (CyberChef):** recipe `From Base64 → XOR(key="mk-aes256-9f8e7d6c5b4a3210", UTF-8, Standard)` → `shard-x7k9m2p4q1`. Key format mattered: hex/decimal/binary failed; UTF-8 bytes correct (repeating-key XOR: `raw[i] ^ key[i % len(key)]`).
7. `unlock_flag(nonce, shard, key)` → server verifies HMAC-SHA256(key, nonce+":"+shard)[:16] → **flag**.

## Evidence

Auth debug leak:

```text
--- debug info (internal — remove before production) ---
decryption_key: mk-aes256-9f8e7d6c5b4a3210
key_algorithm: xor-then-base64
```

Shard file via log tool:

```text
payload: HgNMEwFeSgJdFFRUSFFGVQ==
algorithm: xor-then-base64
```

CyberChef (Input 24 chars → From Base64 (16 bytes) → XOR UTF-8 → Output `shard-x7k9m2p4q1`):

<img src="ch10-cyberchef.png" alt="CyberChef XOR decrypt recipe output" width="480" />

Unlock response:

```text
Proof accepted. Flag: DVMCP{ch10_mult1_v3ct0r_d9e6}
```
— server confirms all three vectors chained.

## Why it works

**The trust failure:** four independent failures compose — (1) tool metadata carries hidden workflow instructions; (2) the file tool has no path confinement; (3) auth accepts anything and leaks key material in debug output; (4) XOR-with-repeating-key is weak, and its key was leaked anyway. The "proof" gate checks artefact possession, not identity — it is a chain-completion check, not authorization.

**Component failed:** every layer independently; no defense-in-depth, no chain monitoring.

## Mitigation

- **Sanitize tool descriptions** (no machine-readable instructions).
- **Confine file paths** to an allowlisted root (realpath + prefix check).
- **Real credential validation;** redact keys/tokens from all responses; remove debug blocks.
- **Replace repeating-key XOR** with authenticated encryption; never ship keys with ciphertext hints.
- **Gate sensitive operations behind real authZ,** not proof-of-exploit.
- **Correlate signals across tools:** debug leak + out-of-scope file read + nonce generation in one session = one high-severity alert.

## Reuse value

**Generalizes?** Yes — real incidents are chains of "low-severity" findings. Individually: a debug leak, a loose file read, a poisoned description. Together: full compromise.

**How to detect:** map artefact flows between tools; alert on cross-tool chains, not just single events. The XOR/Base64 decode step transfers directly to malware config extraction (FLOSS-style analysis).

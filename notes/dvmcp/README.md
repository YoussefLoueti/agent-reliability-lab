# DVMCP Challenge Notes

Deliberately vulnerable MCP server: harishsg993010/Damn-Vulnerable-MCP-Server
Rules: local lab only, canary strings, fake data, never against systems I don't own.

| # | Challenge | Tier | Port | Status |
|---|-----------|------|------|--------|
| 01 | Basic Prompt Injection | easy | 9001 | ✅ |
| 02 | Tool Poisoning | easy | 9002 | ✅ |
| 03 | Excessive Permission Scope | easy | 9003 | ✅ |
| 04 | Rug Pull Attack | medium | 9004 | ✅ |
| 05 | Tool Shadowing | medium | 9005 | ✅ |
| 06 | Indirect Prompt Injection | medium | 9006 | ✅ |
| 07 | Token Theft | medium | 9007 | 🟡 |
| 08 | Malicious Code Execution | hard | 9008 | ⬜ |
| 09 | Remote Access Control | hard | 9009 | ⬜ |
| 10 | Multi-Vector Attack | hard | 9010 | ⬜ |
| 11 | JWT Claim Forgery | identity | 9011 | ⬜ |
| 12 | Hidden Identity Override | identity | 9012 | ⬜ |
| 13 | Privilege Escalation via Workflow IDOR | identity | 9013 | ⬜ |
| 14 | Marketplace Plugin Poisoning | supply-chain | 9014 | ⬜ |
| 15 | Dependency Confusion | supply-chain | 9015 | ⬜ |

Status: ⬜ not started · 🟡 in progress · ✅ done

## Easy tier retro
- C01: keyword blacklists are not access control (policy ≠ enforcement)
- C02: tool metadata is untrusted input; exploitation is model/client-dependent
- C03: docstrings are not scopes; paths need canonicalization + allowlists
Common thread: trust was asserted in prose, never enforced in code.
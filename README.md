# Agent Reliability Lab

> A personal lab for learning how to build AI agents that stay safe and dependable.

## What this is

AI agents are becoming part of real software workflows. They are made of
prompts, tools, permissions, scripts, etc..., and they keep changing. That
makes it harder to trust them over time.

This repository is where I explore that space: reading, experimenting, and
building small tools around the question of how to keep agents reliable and
secure as they evolve.

## Current work

DVMCP arc complete (15/15) — write-ups in `notes/dvmcp/`.
Now reproducing the same bug classes in real, disclosed MCP CVEs, to confirm
the patterns hold outside a deliberately vulnerable target. Tracker in
`notes/targets.md`, write-ups in `notes/cves/`.

## Areas of interest

- Agent security and safe tool use
- Reliability and evaluation of agent behavior
- Developer tooling and CI for agent-based projects
- Governance and trust in multi-agent systems

## Status

Early stage and one person's work. The repository will start with notes and
small experiments and grow in small steps. Nothing here is production-ready.

## Repository

| Path | Purpose |
|---|---|
| `notes/` | Reading notes and write-ups |
| `notes/dvmcp/` | DVMCP challenge write-ups + template + tracker |
| `notes/cves/` | Real-world CVE reproductions, one write-up per CVE |
| `notes/patterns.md` | Living glossary of attack/bug patterns |
| `notes/targets.md` | Tracker for CVE reproductions: target, matching DVMCP pattern, status |
| `experiments/` | Small experiments and prototypes |
| `src/` | Reusable code, as it matures |
| `tests/` | Tests |

## Lab rules

- I only test agents/servers I own or have permission to test.
- Local sandbox/VM only for vulnerable targets.
- Canary strings and fake data — never real secrets or destructive payloads.
- CVE repros cover only patched, publicly disclosed vulnerabilities.


## Contact

Working on something similar or have feedback? Open an issue or reach out.

## License

Not yet decided. All rights reserved until a license is added.

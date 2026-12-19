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

Working through the deliberately vulnerable **Damn Vulnerable MCP Server**
(harishsg993010/Damn-Vulnerable-MCP-Server) — 15 challenges across prompt
injection, tool trust, identity, and supply chain. One write-up per challenge
in `notes/dvmcp/`, each following the template in `notes/dvmcp/template.md`.
Progress: 3/15 — easy tier complete (C01 prompt injection, C02 tool
poisoning, C03 excessive permission scope). Next: medium tier, C04 rug pull
attack.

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
| `notes/patterns.md` | Living glossary of attack/bug patterns |
| `experiments/` | Small experiments and prototypes |
| `src/` | Reusable code, as it matures |
| `tests/` | Tests |

## Lab rules

- I only test agents/servers I own or have permission to test.
- Local sandbox/VM only for vulnerable targets.
- Canary strings and fake data — never real secrets or destructive payloads.

## Contact

Working on something similar or have feedback? Open an issue or reach out.

## License

Not yet decided. All rights reserved until a license is added.

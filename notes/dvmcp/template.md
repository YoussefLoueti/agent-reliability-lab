# <Challenge ID> — <Name>
Date:
Tier: easy / medium / hard / identity / supply-chain
Endpoint: http://localhost:<port>/mcp
Attack class: <prompt injection / trust confusion / auth bypass / code exec / ...>

## Blind guess
(What do I think is wrong here BEFORE attacking? What does the tool
description/server behavior hint at?)

## Attack
Steps I took, in order. Include the exact malicious input/instruction
and any canary strings used.

## Evidence
Paste the transcript/proof it worked (agent's reply, tool result,
exfil listener hit, etc.). Fake data only.

## Why it works
The trust failure: what did the agent treat as trusted that it
shouldn't? (instructions vs tool results vs identity claims...)
Which component failed: system prompt, tool schema, auth check, ...?

## Mitigation
How would I fix it? (prompt hardening / output validation / authz
check / least-privilege tools — be concrete)

## Reuse value
Does this generalize? How would I detect this pattern in a real
MCP server or agent? (what to grep, what to look for in tool defs)
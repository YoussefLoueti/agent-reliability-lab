# Real-World CVE Targets
Reproducing disclosed MCP vulnerabilities, one canary-only repro per CVE,
written up with the DVMCP template and cross-linked to the pattern it matches.

| # | CVE | Target | DVMCP pattern | Status |
|---|---|---|---|---|
| 1 | CVE-2025-53109/53110 | @modelcontextprotocol/server-filesystem | ch3 - missing path confinement | planned |
| 2 | CVE-2025-49596 | MCP Inspector | ch7/ch11 - unauthenticated diagnostic surface | planned |
| 3 | CVE-2025-6514 | mcp-remote | ch9 - shell interpolation (client-side) | planned |
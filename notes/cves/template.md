<!--
CVE write-up template. One file per CVE, saved as
notes/cves/<CVE-ID>-<short-slug>.md   e.g. CVE-2025-53109-server-filesystem.md
Same section order as notes/dvmcp/template.md, plus the CVE-specific sections
(Setup, The fix, Fix verification, Pattern match). Delete the guidance in
parentheses as you fill each section in.
-->

# CVE `<YYYY-NNNNN>` — `<Short title>`

- **Date:** `<Month DD, YYYY>`
- **Status:** `planned` / `in progress` / `reproduced` / `not reproduced`
- **Advisory:** `<GHSA / NVD / vendor URL>`
- **Affected:** `<package>` `<` `<last vulnerable version>` — fixed in `<version>` (`<fix commit / PR>`)
- **Environment:** `<VM/container, OS, runtime + version, how the vulnerable version was installed>`
- **DVMCP chapter:** `C<NN>` — `<chapter name>` (`../dvmcp/<tier>/<file>.md`)
- **Pattern entry:** "<heading in [patterns.md](../patterns.md)>"
- **Attack class:** `<prompt injection / trust confusion / auth bypass / code exec / info disclosure / supply chain>`

## Blind guess

*(BEFORE reading the advisory's root cause or the patch: using only the CVE title and the affected package, what do I think is wrong? What would I test first, based on the DVMCP chapter it maps to?)*

## Advisory summary

*(The advisory's root cause, impact and preconditions in my own words. Note what it leaves unclear — those become things to test.)*

## Setup

*(Exact steps to rebuild the vulnerable environment: install command with the pinned version, config, files created. State the canary and where it lives, and what is out of scope — no real secrets or user files, no outbound connections, loopback-only listeners, throwaway VM/container.)*

## Attack

*(Steps I took, in order. Include the exact malicious input and any canary strings used. Say which steps were done by hand (curl, Inspector, CLI) and which went through an LLM client.)*

## Evidence

*(Paste the transcript/proof it worked — tool result showing the canary, file created, process spawned. Fake data only.)*

## Root cause

*(Why it works: the trust failure — what did the component treat as trusted that it shouldn't have? Name the function/handler that failed and quote the lines.)*

## The fix

*(What did the patch change (commit/PR link)? Does it close the class or only this instance? Are there other paths that reach the same sink?)*

## Fix verification

*(Re-run the exact repro against the fixed version and record that it now fails (error / blocked / access denied). If it still succeeds on the fixed version, say so — that is a finding.)*

## Pattern match

*(Did the DVMCP pattern hold outside the lab? What is the same, and what is different? Typical difference: the lab target had no check at all; the real one has a check that one input or code path gets around. If the CVE does not match the chapter listed in targets.md, say which pattern it does match.)*

## Detection & mitigation

*(How would I detect this pattern in a real MCP server, client or agent (what to grep, what to test)? What should users and operators do (upgrade to version X, configuration, network exposure)?)*

## Reuse value

*(Does this generalize? To which other tools? What did this teach that the DVMCP chapter did not?)*

## Limitations

*(What was not reproduced, which platforms or versions were not tested, which LLM-dependent steps refused, and any assumptions.)*

## Bookkeeping (after finishing)

- [ ] [targets.md](../targets.md): set the status and link this write-up
- [ ] [patterns.md](../patterns.md): under the matching entry, add
      `- Also seen in the wild: <CVE-ID> — <target> ([repro](cves/<file>.md))`
- [ ] Only if the repro showed a variant the entry does not describe: add
      `- Wild variant: <one line>` to the same entry
- [ ] README "Current work": update the progress line
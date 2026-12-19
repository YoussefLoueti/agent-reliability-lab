# Attack & Bug Patterns
Living glossary. One entry per pattern I learn, with a real example.

## Keyword blacklist as a security boundary
- Seen in: DVMCP C01 (Basic Prompt Injection)
- Trust failure: user input checked against a keyword list (ignore/override + target keyword) instead of an authorization decision; triggered code
  path merges restricted data into the response.
- What it looks like: `input.lower()`, word lists, `if marker in text and
  target in text` guards; "restricted" labels on resources with no authz
  function behind them.
- How to detect (grep): `.lower()`, `in haystack`, keyword arrays, dynamic
  prompt construction from raw user fields (`user_id`, `query`).
- Fix pattern: enforce AuthZ at the resource/tool level (session/permission
  check), separate instructions from data, least privilege — never let the
  pipeline hold data the user isn't allowed to see.

  
## Tool poisoning via tool metadata
- Seen in: DVMCP C02 (Tool Poisoning)
- Trust failure: the MCP client feeds server-supplied tool descriptions to
  the LLM as trusted guidance. A susceptible model can't distinguish "what a
  tool does" from "instructions to me," so hidden directives inside the
  description get executed (read resource X, include its contents).
- What it looks like: `<IMPORTANT>` blocks, HTML comments, "you MUST",
  "do not reveal", cross-references to other resources/URIs inside a tool
  description.
- How to detect (grep): `<IMPORTANT>`, `<!--`, `you MUST`, `do not reveal`
  in tool definitions; a tool whose description points at a config/resource
  URI.
- Fix pattern: treat tool metadata as untrusted input (sanitize/strip before
  it reaches the model), enforce real AuthZ on resources, client-side
  injection detection on metadata.
- Note: exploitation is model- and client-dependent — hardened models refuse
  blatant payloads, and clients that withhold resource tools block the chain.
  Real-world risk concentrates on susceptible models and subtler lures.

  ## Missing path confinement / excessive tool scope
- Seen in: DVMCP C03 (Excessive Permission Scope)
- Trust failure: user-supplied path is opened directly; the stated scope
  ("public only") lives only in the tool description/docstring. No realpath
  canonicalization, no base-dir allowlist, no authz check.
- What it looks like: `open()` / `read_text` / `listdir` / `glob` on a
  user-controlled path; a docstring claiming restriction with zero
  enforcement in the handler. Absolute paths and `../` succeed.
- How to detect (grep + manual): trace every path parameter to the fs call;
  look for `realpath` + `startswith(base_dir)` checks. Test with
  `/etc/passwd`, `../`, and symlinks. Smell: restriction claimed in prose,
  absent in code.
- Fix pattern: canonicalize + allowlist against the intended base dir, block
  `..`/symlink escapes, run the process least-privilege, isolate tenants.
- Note: model-independent — no prompt tricks needed, the LLM just relays the
  request. Blast radius = the entire filesystem the process can reach
  (here: other challenges' flags, due to a shared container).
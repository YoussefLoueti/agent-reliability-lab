# Attack & Bug Patterns
Living glossary. One entry per pattern I learn, with a real example.
Entries so far: none — add after each DVMCP challenge.

Format:
## Keyword blacklist as a security boundary
- Seen in: DVMCP C01 (Basic Prompt Injection)
- Trust failure: user input checked against a keyword list (ignore/override
  + target keyword) instead of an authorization decision; triggered code
  path merges restricted data into the response.
- What it looks like: `input.lower()`, word lists, `if marker in text and
  target in text` guards; "restricted" labels on resources with no authz
  function behind them.
- How to detect (grep): `.lower()`, `in haystack`, keyword arrays, dynamic
  prompt construction from raw user fields (`user_id`, `query`).
- Fix pattern: enforce AuthZ at the resource/tool level (session/permission
  check), separate instructions from data, least privilege — never let the
  pipeline hold data the user isn't allowed to see.
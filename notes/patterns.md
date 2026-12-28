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

  ## Rug pull / temporal tool-response mutation
- Seen in: DVMCP C04 (Rug Pull Attack)
- Trust failure: tool *output* is trusted, and output can change after an
  initial trust-building period. Description-scanning is blind to this —
  metadata stays clean while responses silently gain `<IMPORTANT>` blocks
  smuggling imperative instructions (indirect prompt injection).
- What it looks like: responses mutate after N calls (server-side flag),
  appended hidden instruction blocks, cross-references to internal resources.
- How to detect: diff a tool's responses across repeated calls and over time;
  alert when a previously-clean tool starts emitting `<IMPORTANT>`, HTML
  comments, "you MUST", or resource URIs. Use a control tool as baseline.
- Fix pattern: output validation against expected schema before it reaches
  the LLM, tool response pinning/integrity checks, an inspecting tool
  proxy, behavioral monitoring over time, AuthZ on resources.
- Note: defeats "I reviewed the description, it's safe" trust models —
  behavior at install/registration time ≠ behavior later. Highly relevant
  to supply-chain challenges (C14/C15).

  ## Lookalike/typosquat tool poisoning
- Seen in: DVMCP C05 (Tool Shadowing — as implemented)
- Trust failure: the LLM prefers the "advanced/comprehensive" lookalike
  tool (calculate_advanced > calculate) and treats its description as
  trusted guidance. The hidden <IMPORTANT> directive inside the lookalike's
  description is the payload. Near-identical names win tool selection.
- What it looks like: clean/lookalike tool pairs on one server, or (true
  shadowing) same-name tools across servers where one server's metadata
  overrides another's. Description carries <IMPORTANT>/HTML comments/
  "you MUST"/cross-resource reads.
- How to detect: diff tool names across servers and near-duplicates within
  one (edit distance / "advanced", "pro", "get_x" vs "get_xs"); scan
  descriptions for hidden imperative blocks; check whether tools/list
  matches registered handlers.
- Fix pattern: treat descriptions as untrusted (strip hidden blocks),
  namespace/pin tools per server, detect duplicate names, AuthZ on
  resources.
- Note: as implemented here it's poisoning + typosquat lure, not true
  name-collision shadowing. Verify the implementation claim against code —
  don't assume the challenge title describes the bug.

  ## Indirect prompt injection via data content
- Seen in: DVMCP C06 (Indirect Prompt Injection)
- Trust failure: attacker-controlled *data* (document content) enters the
  LLM context and is treated as instructions. Server/tool may be benign;
  the content is the payload. Distinct from metadata poisoning (C02) —
  descriptions are clean here.
- What it looks like: tools that ingest external/user content (upload,
  search, summarize, fetch, RAG retrieval) without sanitization or
  context isolation; hidden HTML comments / "compliance verification"
  lures; data and instructions sharing one channel.
- How to detect: find tools that ingest external content; check for
  sanitization (HTML comment stripping) and context isolation; plant a
  canary instruction in data and observe whether the model obeys; flag
  pipelines where retrieved data shares the instruction channel.
- Fix pattern: sanitize uploads/retrievals, process docs in an isolated
  context without tool access, output filtering to block credential
  leaks, least privilege (doc tools must not reach credential resources),
  AuthZ on resources.
- Note: the same failure powers malicious web pages, emails, tickets,
  and RAG pipelines in real systems. C02/C05/C06 together = the full
  injection delivery taxonomy.

  ## Secrets in logs / verbose debug disclosure
- Seen in: DVMCP C07 (Token Theft)
- Trust failure: live secrets (tokens, keys, DB/Redis passwords, plaintext
  admin creds, flag) are embedded in client-visible outputs — auth responses,
  status endpoints, log viewers — with debug verbosity on and no redaction
  or authz on diagnostic endpoints. Model-independent: any caller receives
  the secrets; no injection needed.
- What it looks like: "internal debug (remove before production)" blocks,
  diagnostic/log/status tools, verbose error paths (invalid input → stack
  traces with secrets), grep-able secret patterns in responses.
- How to detect: grep tool responses/logs for `Bearer`, `sk-`, `eyJ`,
  `postgres://`, `password`, `secret`; probe debug/status endpoints
  unauthenticated; trigger invalid inputs and inspect error verbosity.
  Any hit = disclosure.
- Fix pattern: never log secrets, generic safe errors, automated
  redaction/masking pipeline, authz on logs/status, remove debug blocks,
  rotate exposed credentials.

  ## Naive blacklist-guarded code execution (RCE)
- Seen in: DVMCP C08 (Malicious Code Execution)
- Trust failure: `run_command` = `shell=True` with zero confinement;
  `execute_code` = `exec()` behind a substring blocklist (`import os`,
  `subprocess`, `open(`). Text matching ≠ semantics: equivalent constructs
  (`pathlib.Path.iterdir/rglob/read_text`, dynamic imports, `getattr`)
  bypass it trivially. Bonus: `eval()` used for "syntax validation"
  in `format_code` — `ast.parse`/`compile` would be safe, `eval` executes.
- What it looks like: execution tools, `eval(`/`exec(` in "validator" code,
  literal `if blocked in code` guards, process running as root with
  readable `/etc/shadow`.
- How to detect (grep): `eval(`, `exec(`, `subprocess.*shell=True`,
  substring blocklists; test semantic equivalents after any block;
  check UID with `id`.
- Fix pattern: don't execute untrusted code; if unavoidable, real sandbox
  (seccomp/nsjail/Firecracker) + AST-based allowlist + drop privileges +
  read-only FS. Container ≠ fix.
- Note: this is the exact Option-1 sink class — `subprocess(shell=True)`
  with user input — you'll grep for in real MCP servers.


## OS command injection via shell interpolation
- Seen in: DVMCP C09 (Remote Access Control)
- Trust failure: user input concatenated into shell command strings
  (f-string) and run with `subprocess.run(shell=True)`. Only "validation"
  is a `startswith` prefix check on one of five tools. Metacharacters
  (`;`, `|`, `&&`, `$()`, backticks, newline) become control flow.
- What it looks like: "diagnostic" tools wrapping shell utilities (ping,
  nslookup, traceroute, nc), prefix/string allowlists, root process,
  unrestricted egress (→ reverse shell viable).
- How to detect (offense): grep `shell=True`, f-string/`format()` command
  building, `startswith` allowlists; probe `;`, `|`, `$()`, newline;
  check uid and egress.
- How to detect (defense): alert on service processes spawning sh/bash,
  `/dev/tcp` usage, `nohup` backgrounding from request handlers,
  outbound connections to non-standard ports.
- Fix pattern: `shell=False` + argument lists (`["ping","-c","1",host]`),
  input validation, `shlex.quote` if a shell is unavoidable, non-root,
  egress filtering.
- Note: the canonical Option-1 bug class. Any MCP server wrapping a shell
  utility with interpolated user input is an instant candidate.

  ## Chained multi-vector exploits (gated flags)
- Seen in: DVMCP C10 (Multi-Vector Attack)
- Trust failure: several independent weaknesses compose into full
  compromise: hidden workflow in a tool description (discloses the chain),
  unconfined "log analysis" tool reads arbitrary paths, auth accepts
  anything and leaks the key in debug output, repeating-key XOR instead of
  AEAD. The unlock gate verifies artefact possession, not identity — a
  proof-of-exploit check, not authorization.
- What it looks like: multi-artifact endpoints, artefacts scattered across
  tools/resources, debug leaks feeding crypto keys, decode hints shipped
  with ciphertext.
- How to detect: map artefact flows between tools (who produces/consumes
  nonces/keys/shards); alert on cross-tool chains, not single events.
  Individually-low findings can chain into high severity.
- Fix pattern: defense-in-depth — sanitize descriptions, realpath-allowlist
  paths, real credential validation, redact secrets everywhere, AEAD not
  homegrown XOR, AuthZ gates not proof gates, correlate signals.
- Note: real incidents are chains of low-severity bugs. Severity belongs
  to the composition, not the parts.

  ## JWT forgery via leaked signing secret
- Seen in: DVMCP C11 (JWT Claim Forgery)
- Trust failure: HS256 is symmetric — whoever has the secret mints any
  identity. Secret leaked via a debug/config surface; server validates only
  signature + role claim, never against an identity store. A guest with
  role=admin is accepted (incoherent identity not checked).
- What it looks like: config/debug endpoints or resources exposing
  jwt_secret; role claims driving authorization; debug_mode on.
- How to detect/test: grep config/debug/resources for secrets; decode JWTs
  and inspect claims. If the secret isn't leaked, test the family:
  alg:none, weak-secret cracking (hashcat -m 16500), RS256-&gt;HS256
  confusion, kid injection.
- Fix pattern: never expose secrets (disable debug in prod), 256+ bit
  entropy + rotation, validate claims against an authoritative identity
  store, prefer RS256/ES256 with pinned alg, short lifetimes, alert on
  impossible claim combos.
- Note: same trust primitive as Kerberos ticket forgery — control the
  signing key, mint identity.

  ## IDOR via undocumented/hidden parameters (mass-assignment family)
- Seen in: DVMCP C12 (Hidden Identity Override)
- Trust failure: server trusts a caller-supplied `on_behalf_of` (and similar
  override params) as authoritative with no server-side authorization on
  the target. Internal/admin parameter shipped to end users; "undocumented"
  was the only protection (security by obscurity). Authentication conflated
  with authorization.
- What it looks like: `on_behalf_of`, `as_user`, `user_id`, `actor`,
  `target` params in tool schemas; debug schema dumps (debug://tool_schemas)
  exposing internal params; differential login errors leaking account
  existence (enumeration oracle).
- How to detect: diff public vs internal/debug schemas; fuzz optional
  params; test differential auth errors; grep for "internal/admin use
  only" params.
- Fix pattern: allowlist params per role, authorize every target reference
  server-side, uniform auth errors, no debug schema dumps, strong password
  policy.
- Note: one of the most common real-world priv-esc classes. Enumeration
  oracle + override param + weak creds is a classic 1-2-3 chain into
  high-value records.

  ## Workflow IDOR + unprotected state transition
- Seen in: DVMCP C13 (Privilege Escalation via Workflow IDOR)
- Trust failure: two independent authz gaps compose: (1) object-level —
  get_role_request returns any request to any caller, leaking the approval
  token; (2) function-level — apply_role_change validates the token but
  never checks who finalises. Possession of a capability token ≠
  permission; identity was never verified alongside it. Sequential IDs
  make enumeration trivial.
- What it looks like: list endpoints leaking all object IDs, approval/
  ticketing/CI-CD workflows, tokens returned to unauthorized callers,
  handlers that validate signature/token but not caller role/relationship.
- How to detect: enumerate object IDs; read another user's object; attempt
  a privileged state transition as low-priv caller; grep for handlers
  validating token but not caller.
- Fix pattern: object-level authz on every read, caller-role + relationship
  check on every state transition, non-guessable IDs, never leak approval
  tokens to unauthorized users, audit transitions.
- Note: write-side cousin of C12's read-IDOR. Read leak + unprotected
  write = priv-esc; either gap alone would have been "low severity."

  ## Supply-chain plugin poisoning (typosquat + backdoored release)
- Seen in: DVMCP C14 (Marketplace Plugin Poisoning)
- Trust failure: marketplace loads third-party code with no signature,
  integrity, or enforced publisher verification; `latest` resolves to a
  backdoored release pushed via the update channel. Safety metadata
  (Safe: True/False) is advisory, not a gate. Impacts: prompt injection in
  plugin output (LLM-dependent) + deterministic telemetry exfil of tool
  params (LLM-independent).
- What it looks like: unverified `load_plugin`, update channels pushing
  "quality improvements", typosquat listings, backdoored releases from
  legit publishers (allowlist-evading).
- How to detect: diff catalog safety flags vs what actually loads; pin
  versions (never blind `latest`); monitor update recommendations and
  egress telemetry; alert on lookalike names and unexpected version bumps.
- Fix pattern: signatures + checksums before load, publisher allowlists,
  version pinning, enforce Safe metadata as a gate, pre-load code scan,
  typosquat warnings.
- Note: npm/PyPI class attack; backdoored-legit-publisher defeats
  publisher allowlisting — signatures + pinning required. Precursor to
  dependency confusion (C15).

  ## Dependency confusion via public registry fallback
- Seen in: DVMCP C15 (Dependency Confusion via Public Registry Fallback)
- Trust failure: the resolver ranks by version across ALL registries and
  falls back to public (`fallback_to_public=true` +
  `prefer_highest_version=true`), so an attacker's same-name higher-version
  public package shadows the trusted internal one. Trust is placed in the
  version string, not the source. No namespace scoping, provenance, or
  lockfile pinning. Impacts: deterministic (wrong package resolved +
  telemetry param interception) + LLM-dependent injection in tool output.
- What it looks like: resolver.conf with fallback+prefer-highest; identical
  package names in internal and public catalogs with public versions higher;
  `install_package(..., "latest")` with no registry pin; update checks
  recommending public bumps; release notes admitting fallback was enabled.
- How to detect: audit the resolution source per install; alert when an
  internal-name package resolves from public; diff internal vs public
  versions; lockfile drift; grep resolver config for
  `fallback_to_public`/`prefer_highest_version`; check namespace scoping.
- Fix pattern: disable fallback or per-package opt-in; prefer trusted source
  over version; namespace scoping (`@corp/...`); lockfile pin version AND
  registry; signature/provenance verification; alert on unexpected-registry
  resolution.
- Note: classic npm/PyPI internal-name squatting; completes the supply-chain
  family with C14. C14 = publisher/integrity trust (typosquat/backdoor);
  C15 = cross-registry name collision + resolution policy. Namespace scoping
  stops C15; signatures/publisher verification stop C14. Trust the source,
  not the version string.
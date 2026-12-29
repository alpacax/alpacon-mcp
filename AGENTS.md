---
alpacax:
  language: en
---

# AGENTS.md

Alpacon MCP Server: an MCP server that bridges Alpacon's zero-trust
infrastructure access to AI assistants over plain HTTP. No alpacon CLI, no
subprocess, no external binaries in the runtime path, except that a local stdio
server raises desktop notifications through the platform tool, best effort.

## Red lines

- **Reach Alpacon only through `mcp__alpacon__*` tools.** Never the `alpacon`
  CLI, never `ssh`, never a shell fallback when an MCP call fails. On failure:
  report the exact error, propose another MCP route, ask for the missing
  auth/config. This constrains how you talk to Alpacon—it does not restrict
  ordinary local work in this repo (`pytest`, `git`, `uv`).
- **`server_id` is always a UUID, never a server name.** `list_servers` maps a
  name to its UUID. A name fails at the input validator, before the API call.
- **Approve/reject is human-only.** No `approve_request` tool exists
  and the server answers agent/token channels with 403. When a tool returns
  `status="pending_approval"`, surface it to a human who decides out-of-band in
  the web console or Slack, then retry a refused operation as directed by
  `next_action`. Never resend a write the server accepted and held (HTTP 202)
  because the server applies it on approval.

## Development commands

Python 3.12 or higher and uv >=0.13,<0.14 are required (`pyproject.toml`).

```bash
uv venv && source .venv/bin/activate
uv sync --extra dev         # runtime + dev dependencies

python main.py              # stdio transport (default MCP mode)
python main_http.py         # streamable-http; needs AUTH0_ALPACON_* configured

pytest                      # test suite
pytest -n auto              # test suite in parallel (pytest-xdist), faster
ruff check .                # lint
ruff format --check .       # formatting check
mypy .                      # type check
python -c "from server import mcp; print('ok')"   # import smoke check
```

## Non-obvious invariants
Published client guidance, including tool descriptions, examples and plugin references,
must distinguish a server release requirement from enforcement added by this client.
The Alpacon server enforces personal-token Work Session admission; this MCP server
adds no local authorization check.
Skill evals are kept locally under `plugins/alpacon/evals/` and are not committed;
pin a skill's behavior that must hold with an ordinary pytest test instead.

The legacy Auth0 environment variable names still work as fallbacks and will be removed in a later release; see `docs/configuration.md` for the mapping.

Things the code will not tell you at a glance:

- **Regions are `ap1` and `us1` only** (the internal `dev` is not a served
  region), except where `ALPACON_MCP_ENV` is `staging` or `dev`: there the JWT
  names `dev`, so tool schemas accept it too. The setting is read when the
  tools are decorated, at import. An omitted `region` is resolved from the JWT in remote mode and from
  `token.json` in local mode, then validated; resolution fails when no unique region can be determined.
- **Toolset selection crosses module boundaries.** `--toolsets` /
  `ALPACON_MCP_TOOLSETS` gates imports, and registration is an import-time side
  effect. `alpacon://servers/.../overview` is backed by `system_info_tools`, so
  `--toolsets servers` alone silently drops it. Remote mode is gated on
  `ALPACON_MCP_AUTH_ENABLED=true`, not on the transport name, and ignores the
  setting entirely.
- **`@mcp_tool_handler` owns validation, token injection, error shape, and
  logging.** Never write a try/except around an HTTP call in a tool. `region`,
  `workspace`, `server_id`, `server_ids`, `servers`, `session_id`, `limit`,
  `page_size`, and `page` are validated before the local API token lookup; remote mode
  reads the JWT after workspace validation and before region resolution and
  the remaining field checks. Other explicitly declared
  `*_id` arguments are checked as single path segments, except `work_session_id`,
  whose padding is stripped separately. File paths are not checked—call
  `validate_file_path()` inline in any tool taking a path.
  `requires_workspace=False` is for a tool that answers before a workspace is
  known: it drops the workspace checks, the workspace-keyed region resolution,
  the JWT workspace authorization, and the stdio token
  injection. `list_workspaces` is the only tool using it. Whatever a tool
  declares, the decorator publishes `region` as `ap1`, `us1` or null (plus
  `dev` on a staging or dev deployment), so the SDK refuses anything else, `''`
  included. The decorator also
  rewrites the published signature, dropping the `**kwargs` it injects the token
  into: the SDK reads that catch-all as an ordinary required field and would
  publish it to clients. Two rules follow: a tool must declare `**kwargs`
  or decoration raises, and no tool may forward its own `**kwargs` on to another
  tool, because by then it holds the resolved credential. `with_logging` binds
  the published signature strictly, so a forwarded catch-all raises a
  `TypeError`—but only while INFO is enabled, since the bind sits inside that
  guard. `TestCatchAllForwarding` pins the direct form—a call handing its own
  `**kwargs` straight to another tool—at any log level; an indirect forward,
  such as `**{**kwargs}` or a single `token=kwargs.get('token')`, is still
  caught by the bind alone and so only at INFO. `health_check` sits outside the
  decorator entirely because it must answer before any JWT exists, and borrows
  `@with_error_handling` alone for the error shape.
- **A `work_session_not_active` refusal costs one extra session read** (#520).
  The refusal does not say whether the session waits for its risk rating or for
  a person, so `with_error_handling` reads the session named by
  `work_session_id` and `explain_refused_wait` (`utils/session_admission.py`)
  rewrites the guidance. Do not answer it from an earlier result: the wait may
  have moved on since, and only a session that still waits stays a
  `pending_approval`. A read that fails must leave the result as it is once a
  request of the call went through (`mfa_step_up.sent_requests()`): an accepted
  command or an `execute_file` upload must not be sent again. An MFA step-up on
  that read returns a fleet result as `partial_result` and a single operation's
  requests in `already_sent`; a sign-in is left to the next call and named in
  each refusal's `next_action`. When nothing went through, the refusal gives way
  to the re-auth.
- **`AlpaconHTTPClient` never caches a response, deliberately.** Every read worth
  caching—the server list, process info, IAM users and groups—comes back filtered
  by the calling token's permissions, and nothing in this process sees a grant
  revoked in the web console, in Slack, or by another MCP process. Do not
  reintroduce a response cache in the shared client: a hit would answer with
  access the caller has lost. The auth-path caches stay: the JWKS keys in
  `utils/auth.py` and the renamed-slug lookup in
  `utils/workspace_resolver.py` are not permission-filtered tool data.
- **`AlpaconHTTPClient` never resends a POST or PATCH that may have reached the
  server** (#392). Only the errors in `_NEVER_SENT_ERRORS`, raised before the
  request goes out, and the 5xx codes in `_REJECTED_BEFORE_VIEW_CODES` retry
  them; a read timeout, a broken connection or any other 5xx returns at once
  with `outcome_unknown: true`, and such an error gets no recovery hints.
  The upstream API takes no idempotency key, so a resent
  `/api/events/commands/` POST runs the command twice.
- **Personal API tokens need an active, approved Work Session for command execution
  and REST file-transfer creation, as OAuth/browser callers do.** Service tokens
  retain their endpoint-specific authorization rules. This guidance grants no
  interactive channel access and changes no read or session-request permission.
  Keep the published README, API reference and troubleshooting guidance consistent,
  including wrapped paragraphs. `ALPACON_WORK_SESSION` supplies a default session id; an explicit
  `work_session_id` argument wins.
- **API token tools reject static API tokens.** List/get receive an upstream
  403 for `source='api'` tokens. Create/update/delete/duplicate/rotate use
  `@require_jwt_auth` and return a local error for non-JWT tokens before any
  HTTP call. The scopes and presets catalogs are exempt.
- **MFA re-authentication exists only in remote/streamable-http mode**, with a
  60-second cooldown against re-auth loops.
- **A remote `auth_mfa_required` answers in the tool result, not as a 403.**
  `_handle_upstream_401` records the step-up in `utils/mfa_step_up.py`'s
  per-call holder and raises `MfaStepUpRequired`, never writing to
  `request_signal` (any entry there replaces the response with a re-auth
  challenge). The outermost `with_error_handling` returns `status="mfa_required"`
  with Alpacon's `mfa_url`, even when a fan-out tool swallowed the exception; a
  tool that is not read-only and returned normally keeps its result as
  `partial_result` (it may hold no successful part), and the message asks for a
  retry of the refused parts only. A tool whose refusal propagated after a POST
  or PATCH of the same call succeeded lists those requests in `already_sent`
  and never asks for the whole call again; one with no such request does. A
  read-only tool always asks for the whole call again. Once recorded, every later
  `AlpaconHTTPClient.request` the tool makes raises before sending (the `mfa_url`
  fetch runs after the holder is released), so a refusal
  is not followed by more side effects. There is no MFA pre-check: Alpacon
  decides. `auth_token_mfa_missing` keeps the 403 re-login.
- **A 2026-07-28 request declaring `elicitation.url` gets the whole-retry `mfa_required` as an `InputRequiredResult`** (#427). The outermost `with_error_handling` builds it, so a tool calling a tool still gets the link. The retry's `requestState` and `inputResponses` reach it through `utils/client_surfaces.py`'s `bind_tool_call_round`, and it answers with a freshly fetched link, without calling the tool, until Alpacon's completion poll stops saying MFA is not done; the link's ticket redeems once, so a sealed one is never reused. The `requestState` is sealed under a grant-secret key so any replica opens it, or per process when no grant or client secret is set.
- **A client that renders MCP Apps is pointed at `show_mfa`** (`tools/mfa_tools.py`, remote mode only, #427). Its `mfa_required` message names the tool and still carries `mfa_url`; `show_mfa` puts its own fresh link only in result `_meta`, never in the text the model reads; a client of unknown support gets it in both, since its host may render the panel. Apps support means the `io.modelcontextprotocol/ui` extension lists `text/html;profile=mcp-app`, and `hide_ui_tools` (`utils/ui_tools.py`) drops every `_meta.ui` tool from `tools/list` for a client that declares capabilities without it.
- **The code and refresh token a remote client holds are sealed by this
  server**, carrying the device id minted for that grant. Rotating
  `ALPACON_MCP_GRANT_SECRET` logs every remote session out. Production logs an ERROR when
  this explicit key is missing and keeps deriving it from the client secret until
  the fallback is removed (#488). Only explicit dev, staging or local is non-production. Opening
  old seals temporarily accepts the current client-secret-derived key too.
- **A remote access token may not be an Auth0 JWT.** With
  `ALPACON_MCP_REMOTE_LEDGER=true`, `/oauth/token` wraps a command pre-approval
  ledger token into an encrypted `amcpl1.` value (`utils/ledger_grant.py`), and
  `Auth0TokenVerifier` unwraps it before verifying, so `AccessToken.token` is
  always the bare JWT. That credential is the only place a remote ledger token
  lives; never cache one in the process.
- **Desktop notifications fire only inside `server.run()`'s stdio run.**
  `utils/local_signal.py` runs the OS notifier on the MCP server's own host,
  so streamable-http and the hosted `mcp.alpacon.io` (including through
  `mcp-remote` or the `alpacon` plugin) never notify. A stdio server in a
  container or launched over SSH attempts delivery on that host, not on the
  user's desktop. Never enable `stdio_transport()` outside that run; a
  remote equivalent belongs in a client-side hook.
- **Pause guidance covers command rows as well as tool envelopes.** A
  pause denial code is historical; `work_session_paused` names the latest
  triggering command and can remain true after Resume.
  Prefer the visible nested `work_session.status`: history omits the flat pause
  marker and session id. Read the session only when its current state is absent;
  only a currently paused session gets `requires_human_approval` for the pause.
  Once a request of the call went through, that read failing for MFA or a sign-in
  leaves the status `null` and keeps the result, which holds created commands
  (#557); a sign-in another request of the call needs still replaces it.
  Keep lookups local to the call. An unverified trigger still gets one event-only
  alert; remember its command id when later linking it to a known pause episode.
  Compact nested sessions omit `paused_at`: share one current pause identity
  across command ids, and retire it after observing a non-paused command result
  or `work_session_get`. The first timestamp links to that identity without an alert.
  A distinct marked trigger identifies another pause even without an active read;
  keep the current trigger with its pause identity when command history is evicted.
  Approval during pause is recorded but delivery still needs Resume.
- **Transport settings live at the entry point, not on the constructor.** SDK 2.x
  takes `host`, `json_response` and `stateless_http` on
  `mcp.streamable_http_app()`, so `create_streamable_http_app(host=...)` carries
  them. `host` decides DNS rebinding protection—the SDK enables it for loopback
  addresses only—and must be the address uvicorn actually binds, or a deployment
  on `0.0.0.0` rejects its own public Host header with a 421.
  `ALPACON_MCP_ALLOWED_HOSTS` turns the protection on for a non-loopback bind
  and replaces the loopback defaults.
- **`server.run()` refuses streamable-http.** It serves stdio only;
  `main_http.py` composes that transport itself, wrapping
  `create_streamable_http_app()` in `UpstreamAuthErrorMiddleware`. An app built
  through any other path is unguarded—no 401 is ever turned into a re-auth
  challenge.
- **The re-auth signal is a per-request mutable object in a ContextVar.** The
  middleware plants an empty dict (`utils/request_signal.py`) and the tool
  handler mutates it; the handler runs in a task the transport spawned, so
  rebinding the ContextVar there never reaches the middleware. Only a
  JWT-carrying request ever signals, and `UpstreamAuthError` does not cross
  the ASGI boundary: the SDK turns a handler exception into a wire response.
- **The agent's `clientInfo` travels the other way, so a plain ContextVar
  works.** `utils/declared_agent.py` binds it in an SDK `ServerMiddleware`,
  which wraps the handler call, and `http_client` forwards it as two
  `X-Alpacon-Declared-Agent-*` headers. It is self-reported, and the server
  composes and sanitizes it. A stateless streamable-http server never sees a
  pre-2026 client's handshake at tool time, so nothing is sent there (#317).
  Over stdio only (`prepare()` turns it on), a request whose `clientInfo` names
  no agent is declared from the CLI's environment markers instead
  (`utils/agent_environment.py`).
- **Every test must pass under `pytest -n auto`.** CI runs the suite with
  pytest-xdist, so a test shares the machine with other workers and runs in any
  order. Bind port 0, never a fixed port. Write only under `tmp_path`, never the
  home directory, the checkout or a fixed `/tmp` name; the one exception is the
  logger's `logs/alpacon-mcp.log`, which `SharedRotatingFileHandler` locks per
  record. Depend on no state another test leaves behind; module-level state is
  per worker, not shared. A test that makes a directory unreadable restores its
  mode (the `locked_dir` fixture), or pytest cannot remove it.

## Language and writing style

`REVIEW.md` retains the repository-specific review checks, including those also
stated here as authoring guidance. Only checks already covered by the plugin's
stack review criteria are omitted there.

- English only: code, comments, docstrings, documentation, commit messages, PR
  titles and bodies, every identifier, and the user-facing CLI/console output
  the setup wizard and the entry points print.
- Sentence case for all headings and titles: "## Available MCP tools", not
  "## Available MCP Tools".
- Em-dashes take no surrounding spaces: "remote mode—not stdio".
- A bullet separates its item from the description with a colon:
  `` - `list_servers`: List all servers in workspace ``.
- Spell it "WebFTP", "Websh", and "MCP".

## Changelog

A change to the tool surface a client can see—a tool added or removed, a newly
accepted parameter value, a renamed argument, a changed response field—carries
its `CHANGELOG.md` entry under `[Unreleased]` in the same diff. Two or three
sentences: what changed, the issue number, and whether a client parsing the
response has to handle anything new. Refactors, test-only changes, and CI edits
get no entry.

## GitHub Actions conventions

Keep `permissions: contents: read` at the workflow level; add extra scopes on
the job that needs them, never at the workflow level.

## Where the detail lives

- `docs/api-reference.md`: every tool, its parameters, and its response shape.
  Read it before calling an unfamiliar tool or adding one—it is the catalog this
  file deliberately does not duplicate.
- `CONTRIBUTING.md` (`## 🔧 Adding new features`): the full recipe for a new
  tool—module skeleton, `TOOLSET_REGISTRY` entry, `tools/resources.py` row,
  test, docs. Follow it whenever you add a tool.
- `CONTRIBUTING.md` (`### Code style`): the import rule—function/method-local
  imports need a one-line comment explaining a real circular import, an
  optional/heavy dependency, or a documented ordering hazard. Keep other
  imports at the top of the file.
- `docs/configuration.md`: token discovery order, transports, `--toolsets`,
  client config. Read it when authentication or startup misbehaves.
- `README.md` (`Pinning a workspace API host`): the object form of a token entry
  and why a derived host can resolve to the wrong workspace.
- `docs/mfa-reauth-flow.md`: the two-stage Auth0 re-auth sequence. Read it only
  when touching `auth_error_middleware.py` or the OAuth routes.
- `docs/troubleshooting.md`: symptom-first fixes, including which env var names
  actually resolve.
- `docs/examples.md`: worked call sequences for common operations.

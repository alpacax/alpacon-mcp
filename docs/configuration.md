# Configuration guide

Comprehensive configuration guide for the Alpacon MCP Server.

## 🔐 Authentication configuration

### Method 1: Environment variables (recommended for uvx)

The Alpacon MCP Server supports environment variables for token management, perfect for uvx usage:

#### Environment variable format

```bash
# Format: ALPACON_MCP_<REGION>_<WORKSPACE>_TOKEN
export ALPACON_MCP_AP1_PRODUCTION_TOKEN="your-ap1-production-token"
export ALPACON_MCP_AP1_STAGING_TOKEN="your-ap1-staging-token"
export ALPACON_MCP_US1_BACKUP_TOKEN="your-us1-backup-token"
```

#### Using with uvx

Set the token environment variable before launching the MCP server with `uvx alpacon-mcp`.

```bash
# Set environment variables
export ALPACON_MCP_AP1_PRODUCTION_TOKEN="your-token-here"

# Run with uvx
uvx alpacon-mcp

# Or inline for one-time use
ALPACON_MCP_AP1_PRODUCTION_TOKEN="your-token" uvx alpacon-mcp
```

If you run the separate Alpacon CLI for your own automation, set `ALPACON_OUTPUT=json`
on the CLI process to request JSON output. MCP clients receive structured tool results
in both stdio and streamable HTTP.

### Method 2: Configuration file

#### Token file structure

```json
{
  "ap1": {
    "company-main": "ap1-company-main-token-here",
    "company-backup": "ap1-company-backup-token-here"
  },
  "us1": {
    "org-primary": "us1-org-primary-token-here",
    "org-secondary": "us1-org-secondary-token-here"
  }
}
```

#### Configuration priority

The server uses this priority system to find tokens:

1. **Environment variables**: `ALPACON_MCP_<REGION>_<WORKSPACE>_TOKEN`
2. **Config file**: Path from `ALPACON_MCP_CONFIG_FILE` environment variable, unless it is blank
3. **Global config**: `~/.alpacon-mcp/token.json` (if exists)
4. **Local config**: `config/token.json` (fallback)

#### Examples

```bash
# Use default location (config/token.json)
uvx alpacon-mcp

# Use custom config file with uvx
ALPACON_MCP_CONFIG_FILE="/path/to/tokens.json" uvx alpacon-mcp

# Use environment variable for config path
export ALPACON_MCP_CONFIG_FILE="$HOME/.alpacon-mcp/token.json"
uvx alpacon-mcp
```

---

## 🖥️ MCP client configuration

### Claude Desktop

**Configuration file locations:**
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%/Claude/claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`

**Using uvx (recommended):**
```json
{
  "mcpServers": {
    "alpacon": {
      "command": "uvx",
      "args": ["alpacon-mcp"],
      "env": {
        "ALPACON_MCP_CONFIG_FILE": "/Users/username/.config/alpacon/tokens.json"
      }
    }
  }
}
```

**Development setup:**
```json
{
  "mcpServers": {
    "alpacon-mcp-dev": {
      "command": "uv",
      "args": ["run", "python", "main.py"],
      "env": {
        "ALPACON_MCP_CONFIG_FILE": "./config/token.json"
      },
      "cwd": "/absolute/path/to/alpacon-mcp"
    }
  }
}
```

### Cursor IDE

**Configuration file**: `.cursor/mcp.json` in your project root

```json
{
  "mcpServers": {
    "alpacon-mcp": {
      "command": "uv",
      "args": ["run", "python", "main.py"],
      "cwd": "/absolute/path/to/alpacon-mcp",
      "env": {
        "ALPACON_MCP_CONFIG_FILE": "/absolute/path/to/config/token.json"
      }
    }
  }
}
```

### VS Code

**Requires**: MCP extension for VS Code

**Configuration**: Add to VS Code `settings.json`:
```json
{
  "mcp.servers": {
    "alpacon-mcp": {
      "command": "uv",
      "args": ["run", "python", "main.py"],
      "cwd": "/absolute/path/to/alpacon-mcp",
      "env": {
        "ALPACON_MCP_CONFIG_FILE": "/absolute/path/to/config/token.json"
      }
    }
  }
}
```

### Continue (VS Code extension)

**Configuration**: Add to Continue configuration:
```json
{
  "mcpServers": {
    "alpacon-mcp": {
      "command": "uv",
      "args": ["run", "python", "main.py"],
      "cwd": "/absolute/path/to/alpacon-mcp"
    }
  }
}
```

---

## ⚙️ Server configuration options

### Command line arguments

```bash
# Basic usage
python main.py

# Custom config file
python main.py --config-file /path/to/config.json

# Register only some toolsets (local mode)
python main.py --toolsets servers,commands,webftp

# Help
python main.py --help
```

The `alpacon-mcp` CLI takes the same flags plus the `setup`, `test`, `list`, and `add` subcommands. The `ALPACON_MCP_TOOLSETS` environment variable is the equivalent of `--toolsets`, and the flag wins when both are set. Available toolsets: `servers`, `commands`, `webftp`, `metrics`, `alerts`, `events`, `system-info`, `iam`, `security`, `audit`, `approvals`, `webhooks`, `certs`, `tokens`, `ledger` (stdio, or streamable-http with `ALPACON_MCP_REMOTE_LEDGER=true`). Workspace, health, Work Session tools, and prompts are always registered. Remote mode ignores the setting. A few resources cross module boundaries—`alpacon://servers/.../overview` is backed by `system_info_tools`, so `--toolsets servers` alone silently drops it; add `system-info` to keep it. `commands` alone still writes and reads files through WebFTP when `execute_file` is called with `write_file` or `read_from_server`, so leaving out `webftp` does not keep file transfers away from the agent.

### Transport modes

#### STDIO mode (default)
- Standard MCP protocol transport
- Bidirectional communication via stdin/stdout
- Recommended for most MCP clients
- Declares the calling agent to Alpacon from the client's `clientInfo`. When a client sends no `clientInfo` name, the server reads the same environment markers the Alpacon CLI reads, which the agent sets in the processes it launches: `AI_AGENT` (`name`, `name/version`, or Claude Code's `claude-code_2-1-120_agent`), `CLAUDE_CODE_CHILD_SESSION`, `CODEX_CI`, `CODEX_THREAD_ID`, `CODEX_SANDBOX`, `GEMINI_CLI`, `COPILOT_AGENT`, `COPILOT_CLI`, `CURSOR_AGENT`, `CLINE_ACTIVE`, `GOOSE_TERMINAL`, and `AGENT=goose`. The streamable-HTTP transport never reads the environment for this, because its server process is not a child of the agent; only STDIO uses the fallback.

```bash
python main.py
```

#### Streamable-HTTP mode (remote deployment)
- HTTP-based transport for hosting a remote MCP server
- Authenticates clients with Auth0 JWT (browser OAuth)—no `token.json` or API token on the client
- Hosted mode requires `AUTH0_ALPACON_DOMAIN`, `AUTH0_ALPACON_LOGIN_CLIENT_ID` and `AUTH0_ALPACON_USER_AUDIENCE` at startup. `main.py` also requires the audience when `ALPACON_MCP_AUTH_ENABLED=true`. Set the audience to the exact Auth0 identifier for the user API, including any trailing slash. If the audience is missing or blank, the server checks `AUTH0_AUDIENCE` and stops if that is also missing or blank. The OAuth proxy endpoints also require `AUTH0_ALPACON_LOGIN_CLIENT_SECRET`.
- `/oauth/token` and `/token` accept form or JSON requests and ignore unknown fields. Both grants use the configured client credentials and forward any remaining `scope` after removing `device:` and `ledger:` scopes and `mfa`. An authorization code exchange sends the code, the server's callback URL as `redirect_uri` and the client's `code_verifier` if it is a string. A refresh sends the refresh token and its device ID.
- The OAuth `state` parameter is signed and expires after 10 minutes. The signing key is derived from `AUTH0_ALPACON_LOGIN_CLIENT_SECRET` by default; set the optional `ALPACON_MCP_STATE_SECRET` to use an explicit key instead. It must be hex decoding to at least 32 bytes, matching what the derived key always is—generate it with `openssl rand -hex 32` rather than typing a passphrase, because the state travels in URLs and proxy logs and a guessable key is an offline brute-force target. A value that is not hex, or is shorter, fails the server at startup, when the OAuth routes are registered
- Each OAuth grant gets its own device id, minted at `/oauth/authorize` and sent to Auth0 as a `device:<id>` scope, so the Auth0 action keys MFA presence per MCP client installation rather than per user (ADR 0054); a client that sends a usable `device:` scope of its own keeps it. The id rides back to the client sealed inside the authorization code and the refresh token, both opaque values the client echoes unchanged; `/oauth/token` unseals them, exchanges the bare Auth0 value, and seals the rotated refresh token again. A refresh carries no scope, so there the id is also forwarded as `device_id`; a code exchange needs none, since the `device:` scope named it at login. The access token is Auth0's and is never touched, except to carry a command pre-approval ledger token (see below). The seal is an HMAC under `ALPACON_MCP_GRANT_SECRET`, recommended in production. Until the fallback is removed, a missing secret logs an ERROR at startup and keeps the client-secret-derived key. Only explicit `ALPACON_MCP_ENV=dev`, `staging` or `local` is non-production; unset or any other value is production. It must be hex encoding at least 32 random bytes. Local, dev and staging deployments may omit it and derive the key from `AUTH0_ALPACON_LOGIN_CLIENT_SECRET`. The grant key is separate from `ALPACON_MCP_STATE_SECRET`, which only has to outlive a ten-minute login
- `/oauth/authorize` and `/oauth/token` accept verified sealed installation client IDs. Authorize uses the registration's device id and ignores client-supplied `device:` scopes for that registration; a sealed client ID that fails verification is treated like an unregistered one, so authorize mints a fresh device id and the token step answers `invalid_client`, which makes the client register again. Clients without a sealed ID keep the device-scope behavior above. The reader shipped in v1.26.0; every OAuth replica must run v1.26.0 or later before issuing sealed client IDs. Rolling back below v1.26.0 makes clients holding sealed IDs register again. Reuse does not renew an MFA proof; expiry is enforced upstream.
- Each new OAuth registration receives a sealed client ID carrying its own device id from `/oauth/register`. Clients keep their cached client ID across re-login and reconnect until they register again; existing registrations do not migrate. Rotating the grant key invalidates sealed installation client IDs, so clients holding them must register again and log in. Reuse does not renew an MFA proof; expiry is enforced upstream.
- `/oauth/token` exchanges only values this server sealed: a code or refresh token without a valid seal, including a refresh token issued before sealing was deployed, is answered with `invalid_grant` and never reaches Auth0. Deploying this therefore logs every remote session in once more
- Sign-in uses the API in `AUTH0_ALPACON_USER_AUDIENCE`; `/oauth/token` checks the access token's `aud` against it before it returns one, as the token verifier does, and answers 400 `invalid_grant` when it doesn't match. Changing the setting makes clients sign in again
- The signed state is also bound to the browser that started the flow: `/oauth/authorize` sets a `__Host-alpacon_oauth_nonce_<suffix>` cookie and carries only its hash in the state, and `/oauth/callback` rejects a state whose hash does not match the cookie. The suffix is derived from that hash, so each flow has its own cookie: two MCP clients signing in through the same browser at the same time do not overwrite each other's cookie, and the callback finds its own from the state alone. A signature alone says the state came from this server, not that it came back to the browser that started the flow, so a callback now only completes where it began. Because the `__Host-` prefix requires the `Secure` attribute, the server's public URL (`ALPACON_MCP_RESOURCE_URL`) must be `https`, and any proxy in front of it must pass `Set-Cookie` and `Cookie` through; otherwise every callback fails with `invalid_request`
- A sign-in in flight while the per-flow cookie name rolls out fails: its browser holds the single `__Host-alpacon_oauth_nonce` cookie while the new server looks for the flow's `__Host-alpacon_oauth_nonce_<suffix>`, so its callback answers `invalid_request` with `Invalid or expired state parameter`. While replicas run both versions, and again on a rollback, a retry can fail the same way; once one version serves every request, starting the sign-in again completes through the Auth0 SSO session without a new login. The server log records the case as `Callback rejected a state not bound to this browser`. A flow's cookies are cleared when its callback relays a code or an Auth0 error; an abandoned flow's cookies expire with its ten-minute state. A browser holding 8 live flows, or a `Cookie` header with no room under 8000 bytes for the new flow's nonce cookie and the ledger cookies still to come, gets 429 `temporarily_unavailable` from `/oauth/authorize` until a flow finishes or expires; live flows keep their cookies. Authorize holds 3600 bytes for each ledger flow that has not yet staged its grant, so it admits at most two ledger flows at once in one browser. Authorize requests sent with the same `Cookie` header can each pass and admit more; their ledger stages then split the header room left among the ledger flows still to stage a grant, so ledger callbacks that start from one `Cookie` header stay within the limit together. The budget is checked per request against cookies the browser holds, so it is not a guarantee for every ordering: a ledger callback still waiting on Auth0 while overlapping authorize requests admit more ledger flows can take a share sized before those flows existed, and the cookies set together can pass 8000 bytes. A proxy with an 8 KB limit then rejects that browser's requests to this server until those flows' cookies expire, at most ten minutes later. A ledger stage whose token does not fit in 3600 bytes or in its share of that room stages a failure record instead, and with no room for that either it stages nothing, so the regular sign-in still finishes. A proxy with a lower header limit than nginx's default 8 KB needs raising to that size
- A client's `redirect_uri` must be a loopback URL or one of the callback endpoints the server knows: the built-in list covers Claude, ChatGPT, Cursor, VS Code, Antigravity, and Copilot Studio. `ALLOWED_REDIRECT_URIS` replaces that list, and `ALPACON_MCP_REDIRECT_URI_REPORT_ONLY=true` logs an unlisted endpoint instead of rejecting it
- Report-only accepts *any path* on the built-in hosts, which is wider than the enforcing list: turn it off once the missing endpoint is listed in `ALLOWED_REDIRECT_URIS`, rather than leaving it on
- `/oauth/authorize` requires S256 PKCE: a request with no `code_challenge`, or one that sends a `code_challenge` under any `code_challenge_method` other than `S256`, is rejected with `invalid_request`. The challenge must also have the shape RFC 7636 §4.1 fixes—43 to 128 characters from `[A-Za-z0-9-._~]`—so a malformed one is refused here rather than by Auth0 several redirects later. One callback is exempt—`https://global.consent.azure-apim.net/redirect`, the Power Platform gateway a Copilot Studio connector uses, which has no PKCE support to turn on. That destination may omit the challenge, but it may not downgrade to `plain`, and the exemption is the exact URI: another path on the same host is not exempt, and report-only mode does not widen it
- The requirement is on what the client sends, not on every request this server makes upstream: an MFA re-authentication starts with a leg to the MFA audience that carries no `code_challenge`. The client's challenge is held in the signed `state` and replayed on the second leg, which is the one whose code the client exchanges. The first leg's code never reaches the client—it is exchanged server-to-server with `AUTH0_ALPACON_LOGIN_CLIENT_SECRET` and discarded—so client authentication, not PKCE, is what protects it
- `/oauth/register` applies the same check to the `redirect_uris` a client registers, rejecting an unlisted one with `invalid_redirect_uri` rather than accepting it and failing later at `/oauth/authorize`. The registration response echoes the URIs only after they clear it
- A browser-based client reaches `/oauth/register` and `/oauth/token` with `fetch`, so both answer the CORS preflight and send `Access-Control-Allow-Origin: *`, as the discovery document already did. `Access-Control-Allow-Credentials` is deliberately absent: neither endpoint reads a cookie, and granting it alongside a wildcard origin would let any page spend the user's session. `/oauth/authorize` and `/oauth/callback` are top-level navigations, which CORS does not govern, and stay closed
- `ALLOWED_REDIRECT_DOMAINS` no longer admits a host by itself—it now only bounds which hosts report-only mode will let through. A deployment that relied on it alone must list the full callback URIs in `ALLOWED_REDIRECT_URIS`, or turn report-only on; route registration logs a warning when the domain list is set with neither
- The command pre-approval ledger tools are off in remote mode until `ALPACON_MCP_REMOTE_LEDGER=true`. Turn it on only after the Auth0 settings below are in place, or every ledger call sends its user through a sign-in that cannot succeed. The ledger accepts only a person's token for its own audience (`https://alpacon.ai/` by default) and allows no refresh token, so a remote session gets a second authorization, from the MCP's own Auth0 application:
  - A ledger tool with no usable ledger token answers the transport request with 403 `insufficient_scope` and `ledger:<workspace>` in the challenge's scope, the way an `auth_token_mfa_missing` refusal asks for `mfa`. A client that steps up on `insufficient_scope` opens `/oauth/authorize` with that scope; the proxy then runs an authorization-code sign-in for the ledger audience (scope `openid profile email org:<workspace> device:<id>`, with the same device id the grant's regular sign-in carries so the login action keys one MFA record per installation; no `offline_access`) before the regular one, exchanges that code itself with `AUTH0_ALPACON_LOGIN_CLIENT_SECRET`, and holds the token in an encrypted `__Host-alpacon_ledger_grant_<suffix>` cookie, named per flow like the nonce cookie, until the regular callback. With `mfa` in the same scope, the MFA leg runs first
  - The ledger token then rides inside the access token this server hands that one client: an `amcpl1.` value encrypting the Auth0 access token together with the ledger token, its workspace, subject and expiry (AES-GCM, under a key derived from the grant secret). The token verifier opens it on every request and verifies the Auth0 token inside as before. Nothing is stored server side, so any replica of a stateless deployment can serve the next call, no other connection or person holds the credential, and `/oauth/token` and the verifier both drop a ledger token whose subject is not the session's
  - Each challenge names `ledger:<workspace>:<ms>`, tagged with the time it was sent. A client's scope union keeps earlier challenges and skips a scope it already holds, so a bare `ledger:<workspace>` asked a second time (workspace A, then B, then A again) would stay behind B's; with the tag every challenge is new, and `/oauth/authorize` signs in for the workspace with the newest tag. A ledger leg that Auth0 refuses, or whose exchange yields no token, still completes the regular sign-in, and the credential records the failed attempt; for 10 minutes after it, or after a token the ledger refuses right away, the ledger tool reports a configuration error instead of asking again, because each re-auth mints a new bearer and the transport cooldown cannot break that loop. A refresh request never forwards the `mfa` or `ledger:` pseudo-scopes to Auth0
  - The ledger token covers one workspace at a time and is never refreshed. A refreshed access token carries it until its own expiry; after that, or for another workspace, the next ledger call asks for the sign-in again. Rotating `ALPACON_MCP_GRANT_SECRET` ends every ledger authorization with the sessions it already ends; client-secret rotation does not change an explicit grant key
  - Auth0 settings this needs: the MCP's application (`AUTH0_ALPACON_LOGIN_CLIENT_ID`) authorized for user access to the ledger API (audience `https://alpacon.ai/`, or `ALPACON_MCP_LEDGER_AUDIENCE`); the login action that turns an `org:<workspace>` scope into the ledger's organization claim applying to this application as it does to the Alpacon CLI's; and offline access left off on the ledger API. The callback is the existing `<ALPACON_MCP_RESOURCE_URL>/oauth/callback` and the grant type the existing authorization code, so neither changes
- DNS rebinding protection is off on a non-loopback bind unless `ALPACON_MCP_ALLOWED_HOSTS` is set to a non-empty comma-separated list. List the public hostname the proxy forwards (`mcp.alpacon.io` in production, `mcp.dev.alpacon.io` in dev), since the ALB does not rewrite Host; an unlisted Host gets 421. Host entries are `host`, `host:port` or `host:*`, compared exactly with the Host header the proxy sends (ASCII only, so use punycode for an internationalized name; `*` is a port wildcard only, so `*.example.com` is refused); once hosts are set, a request carrying an Origin not in `ALPACON_MCP_ALLOWED_ORIGINS` gets 403, so list each browser-based client's origin exactly as the browser sends it: `http://` or `https://`, a lowercase host, an IP address in its shortest form, no path, and no default port, with `:*` accepted in place of a port to match any port on that host. An entry in another form could never match a request, so it fails at startup. Unset origins allow requests without Origin only. The host list replaces the SDK's loopback defaults.
- Alpacon operates a managed instance at `https://mcp.alpacon.io/mcp`

```bash
python main_http.py
```

To connect a client to a remote streamable-http server, point it at the server URL instead of a local command. See the [hosted remote MCP guide in the README](../README.md#-remote-mcp-server-hosted-no-install) for per-client examples.

### Environment configuration

#### Environment variables

The legacy names `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET`, `AUTH0_AUDIENCE`, `AUTH0_MFA_AUDIENCE`, and `AUTH0_NAMESPACE` still work as fallbacks and will be removed in a later release.
A non-empty target name takes precedence; an empty or unset target falls back to the legacy name when that is set and non-empty. Defaults apply only when both names are absent. Using a legacy fallback logs one deprecation warning per process per variable, without its value.

```bash
# Token configuration
export ALPACON_MCP_CONFIG_FILE="/path/to/custom-tokens.json"  # Custom token file (optional)
export ALPACON_MCP_AP1_PRODUCTION_TOKEN="alpat-..."           # Per-workspace token
export ALPACON_MCP_AP1_PRODUCTION_URL="https://production.ap1.alpacon.io"  # Pin the API host

# Tool registration (local mode only)
export ALPACON_MCP_TOOLSETS="servers,commands,webftp"

# Deployment name; staging or dev also offers the internal dev region in tool schemas
export ALPACON_MCP_ENV=prod

# Default Work Session for tools called without work_session_id
export ALPACON_WORK_SESSION="<work-session-uuid>"

# Command pre-approval ledger host and audience (defaults shown)
export ALPACON_MCP_LEDGER_URL="https://alpacon.ai"  # https, or http to a loopback host only
export ALPACON_MCP_LEDGER_AUDIENCE="https://alpacon.ai/"  # Matched verbatim; keep the slash
# A stdio ledger sign-in also sends device:<id>, a random per-installation id kept in
# a device_id file beside token.json (created on first use; delete it to mint a new one)

# Transport binding (streamable-http)
export ALPACON_MCP_HOST=127.0.0.1
export ALPACON_MCP_PORT=8237
# Behind a proxy only: the host list replaces the loopback defaults, so with it set
# a local request to 127.0.0.1 gets 421 unless 127.0.0.1:* is listed too
# export ALPACON_MCP_ALLOWED_HOSTS="mcp.alpacon.io"  # Comma-separated Host values; accepts :* ports
# export ALPACON_MCP_ALLOWED_ORIGINS="https://inspector.example"  # Comma-separated origins; no paths

# Logging configuration
export ALPACON_MCP_LOG_LEVEL=DEBUG   # For development
export ALPACON_MCP_LOG_LEVEL=INFO    # For standard use (default)
export ALPACON_MCP_LOG_LEVEL=ERROR   # For production

# WebFTP configuration
export ALPACON_MCP_WEBFTP_DOWNLOAD_TIMEOUT=60   # Seconds webftp_download_file waits for the host to transfer the file, in both modes (default: 60); the transfer is checked once more at the deadline. Raise for large folder ZIPs.

# OAuth callback allowlist (remote mode only)
export ALLOWED_REDIRECT_URIS="https://app.example.com/oauth/callback"   # Comma-separated full URIs; replaces the built-in list
export ALPACON_MCP_REDIRECT_URI_REPORT_ONLY=true                       # Log an unlisted endpoint instead of rejecting it; accepts any path on the fallback hosts
export ALLOWED_REDIRECT_DOMAINS="app.example.com"                      # Hosts report-only mode may fall back to; admits nothing on its own

# Auth0 (remote mode only; main_http.py refuses to start without the first two)
export AUTH0_ALPACON_DOMAIN="your-tenant.auth0.com"
export AUTH0_ALPACON_LOGIN_CLIENT_ID="..."
export AUTH0_ALPACON_LOGIN_CLIENT_SECRET="..."                # Required by the OAuth proxy endpoints
export AUTH0_ALPACON_USER_AUDIENCE="https://alpacon.io/access/"   # Required in hosted mode
export AUTH0_ALPACON_MFA_AUDIENCE="https://your-tenant.auth0.com/mfa/"  # Optional; stage 1 of the MFA re-auth flow
export AUTH0_ALPACON_NAMESPACE="https://alpacon.io/"    # Optional; custom claim namespace (this is the default)
export ALPACON_MCP_RESOURCE_URL="https://mcp.example.com"  # Public https URL of this server
export ALPACON_MCP_STATE_SECRET="$(openssl rand -hex 32)"  # Optional; derived from the client secret otherwise
export ALPACON_MCP_GRANT_SECRET="$(openssl rand -hex 32)"  # Recommended in production; rotating it logs every remote session out
export ALPACON_MCP_REMOTE_LEDGER="true"  # Optional; serves the ledger tools remotely once Auth0 allows the ledger audience
export ALPACON_ACCOUNT_URL="https://account.example.com"   # Optional; unset skips renamed-slug resolution
```

#### Configuration examples

```bash
# Development setup
export ALPACON_MCP_CONFIG_FILE="./config/token.json"
export ALPACON_MCP_LOG_LEVEL=DEBUG

# Production setup
export ALPACON_MCP_CONFIG_FILE="/etc/alpacon-mcp/production-tokens.json"
export ALPACON_MCP_LOG_LEVEL=ERROR

# User-specific setup
export ALPACON_MCP_CONFIG_FILE="~/.alpacon/my-tokens.json"
export ALPACON_MCP_LOG_LEVEL=INFO
```

---

### Grant secret rollout and rotation

Deploy this release first with no grant secret set. Production startup logs an
ERROR naming `ALPACON_MCP_GRANT_SECRET` and continues using the derived key.
Then generate the secret once with `openssl rand -hex 32` and provision the same
value to every replica in one change, with `ALPACON_MCP_ENV` set to the production
value if the deployment sets it. Never let the secret reach a pod running a
version without the fallback. Once the secret is set, rolling back to a version
without the fallback rejects every grant still sealed with the derived key.
Keep the secret stable across restarts and Auth0 client-secret rotations. Never
log or commit its value.

When the secret is set, new codes and refresh tokens use only the explicit key.
Opening a seal tries that key first, then the key derived from the current Auth0
client secret. Each successful fallback logs an INFO record with a process-local
counter and no grant or secret material. Keep the current client secret unchanged
for the transition; rotating it invalidates remaining derived-key grants.
The fallback is removed and the secret becomes required at startup in a later
release about 30 days after the secret is provisioned (#488). Record the actual
provisioning date to start that window, not the release deployment date.

To rotate the grant secret itself, generate a new value and replace it on every
replica together. This intentionally invalidates existing explicit-key grants,
including ledger credentials, and remote users must sign in again. The temporary
fallback accepts only the current client-secret-derived key, not previous explicit
keys. Switching the key also invalidates in-flight MFA request states and ledger
authorizations; complete the initial rollout together across replicas.

## 🏗️ Advanced configuration

### Multiple workspace setup

**Token configuration:**
```json
{
  "ap1": {
    "company-main": "token-for-main-workspace",
    "company-backup": "token-for-backup-workspace"
  },
  "us1": {
    "backup-site": "token-for-us-backup",
    "disaster-recovery": "token-for-dr-site"
  }
}
```

**Usage in AI prompts:**
```
"List servers in the company-backup workspace in ap1 region"
"Get metrics for servers in the company-main workspace"
```

### Region-specific configuration

#### Asia Pacific (ap1)
```json
{
  "ap1": {
    "tokyo-main": "ap1-tokyo-token",
    "singapore-branch": "ap1-sg-token",
    "sydney-backup": "ap1-syd-token"
  }
}
```

#### United States (us1)
```json
{
  "us1": {
    "east-coast": "us1-east-token",
    "west-coast": "us1-west-token",
    "central": "us1-central-token"
  }
}
```

### Docker configuration

Building the image and the `docker-compose.yml` to run it live in the [installation guide](installation.md#-docker-installation). What follows is only what a container needs configured.

The shipped image runs `main_http.py`—the remote (streamable-http) transport with JWT auth—so it needs the `AUTH0_*` variables above and no token file. Override the command to `python main.py` to run the stdio server instead; that path authenticates from `token.json`, so mount the config directory and point `ALPACON_MCP_CONFIG_FILE` at the mounted file.

The image runs as the non-root user `alpacon` (uid and gid 200), so the home-directory default is `/home/alpacon/.alpacon-mcp/token.json`, and a mounted config directory must be readable by uid 200.

#### MCP client Docker configuration
```json
{
  "mcpServers": {
    "alpacon-mcp": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "-v", "/path/to/config:/app/config:ro",
        "alpacon-mcp:latest"
      ]
    }
  }
}
```

---

## 📊 Logging configuration

```bash
# Debug logging (local)
export ALPACON_MCP_LOG_LEVEL=DEBUG

# Info logging (standard, default)
export ALPACON_MCP_LOG_LEVEL=INFO

# Error logging only
export ALPACON_MCP_LOG_LEVEL=ERROR
```

`ALPACON_MCP_LOG_LEVEL` is the only logging knob stdio reads. The streamable-http entry point also reads `LOG_FORMAT`: `json` writes one JSON record per line to stdout for Datadog. See [LOGGING.md](../LOGGING.md) for where the log output goes and why stdio mode never writes to stdout.

---

## 🔒 Security configuration

### Token security

#### File permissions

`alpacon-mcp setup` and `add` create a new `token.json` readable by its owner only (mode 600) on macOS and Linux. They keep the mode of an existing file, so run these commands for a file you wrote by hand or created with an earlier version:

```bash
# Secure token files
chmod 600 config/token.json
chmod 700 config/
```

For a `config/` directory mounted into the Docker image, the container user is uid 200, so run `sudo chown -R 200:200 config/` after the `chmod` commands above (once the owner changes, a non-root host user can no longer `chmod`), or a `chmod 700` directory owned by another uid is unreadable inside the container.

#### Environment-based tokens
```bash
# Alternative to file-based tokens (uses ALPACON_MCP_<REGION>_<WORKSPACE>_TOKEN format)
export ALPACON_MCP_AP1_COMPANY_MAIN_TOKEN="your-token-here"
export ALPACON_MCP_US1_BACKUP_TOKEN="your-backup-token"
```

### Network security

All API calls go to `https://{workspace}.{region}.alpacon.io` (or the URL you pinned per workspace), and TLS verification is httpx's default. There is no setting that turns either off.

### Access control

Access is decided by the token, not by local configuration: a workspace is reachable exactly when the config holds a token for it, and what that token may do comes from its ACL and scopes in the Alpacon web console.

---

## 🚦 Health check

```bash
# Streamable-http exposes a health route
curl http://127.0.0.1:8237/health
```

The same information is available in any transport through the `health_check` MCP tool: version, uptime, authentication mode, and connection pool state.

---

## 🔄 Backup and recovery

### Configuration backup

```bash
# Backup token configuration
cp config/token.json config/token.json.backup

# Backup with timestamp
cp config/token.json "config/token.json.backup.$(date +%Y%m%d_%H%M%S)"
```

### Disaster recovery

```bash
# Recovery script
#!/bin/bash
# Restore from backup
cp config/token.json.backup config/token.json || exit 1

# Verify configuration
python - <<'EOF' || exit 1
import sys
from pathlib import Path
from utils.token_manager import read_token_file

regions = read_token_file(Path('config/token.json')).values()
entries = [e for r in regions if isinstance(r, dict) for e in r.values()]
tokens = [e.get('token') if isinstance(e, dict) else e for e in entries]
if not any(isinstance(token, str) and token for token in tokens):
    sys.exit('config/token.json holds no tokens')
print('Config OK')
EOF

# Restart service
python main.py
```

---

## 📋 Configuration validation

```bash
# List the workspaces the current configuration knows about
uvx alpacon-mcp list

# Ask for a region and workspace, then call the API with that token
uvx alpacon-mcp test
```

Both read the same configuration the server does, so together they answer "is this file in the right place and does the token work". `test` is interactive—it prompts for the region and workspace and checks that one. From a checkout, `python main.py list` and `python main.py test` do the same thing.

To check the API by hand, call the workspace host directly:

```bash
curl -H "Authorization: Bearer alpat-..." \
     "https://your-workspace.ap1.alpacon.io/api/servers/servers/"
```

---

For troubleshooting configuration issues, see the [Troubleshooting Guide](troubleshooting.md).

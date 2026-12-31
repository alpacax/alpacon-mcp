# Troubleshooting guide

Common issues and solutions for the Alpacon MCP Server.

## 🔍 Diagnostic tools

### Quick health check

```bash
# Check one workspace's token against the API (prompts for region and workspace)
python main.py test

# List the workspaces the configuration knows about
python main.py list

# Verify the server imports and tools register
python -c "from server import mcp; print('MCP Server initialized successfully')"
```

### Debug mode

```bash
# Enable debug logging (stderr + logs/alpacon-mcp.log)
export ALPACON_MCP_LOG_LEVEL=DEBUG
python main.py
```

### Connection test

```bash
# Test API connectivity by hand (host is per workspace)
curl -H "Authorization: Bearer alpat-..." \
     "https://company-main.ap1.alpacon.io/api/servers/servers/"
```

---

## 🚨 Common issues

### 1. Server won't start

#### Symptoms
```
ModuleNotFoundError: No module named 'mcp'
ImportError: No module named 'httpx'
```

#### Solutions
```bash
# Install dependencies from pyproject.toml
uv sync

# Or using pip, from a checkout
pip install -e .

# Verify virtual environment is activated
source .venv/bin/activate

# Check Python path
which python
python --version
```

#### Check installation
```bash
# List installed packages
uv pip list

# Verify MCP installation
python -c "import mcp; print(mcp.__version__)"
```

---

### 2. Authentication failures

#### Symptoms
```json
{
  "status": "error",
  "message": "No token found for workspace.region"
}
```

#### Solutions

**Check token file:**
```bash
# Verify a token file exists in one of the discovered locations
ls -la ~/.alpacon-mcp/token.json
ls -la config/token.json

# Restrict a file you wrote by hand (setup and add create new ones this way)
chmod 600 config/token.json

# Validate JSON format
python -c "import json; json.load(open('config/token.json'))"
```

For the Docker image, which reads the token as uid 200, hand the directory over after the checks above—once it belongs to uid 200, your host user can no longer read it:

```bash
sudo chown -R 200:200 config/
```

**Discovery order:** `ALPACON_MCP_<REGION>_<WORKSPACE>_TOKEN` env var → `ALPACON_MCP_CONFIG_FILE` → `~/.alpacon-mcp/token.json` → `./config/token.json`.

**Verify token format:**
```json
{
  "ap1": {
    "your-workspace": "your-actual-token-here"
  }
}
```

**Test token manually:**
```bash
curl -H "Authorization: Bearer your-token-here" \
     "https://your-workspace.ap1.alpacon.io/api/servers/servers/"
```

**Debug token loading:**
```python
from utils.token_manager import TokenManager

tm = TokenManager()
print('Config file:', tm.token_file)
print('Workspaces:', {r: list(ws) for r, ws in tm.get_all_tokens().items()})
print('Token found:', bool(tm.get_token('ap1', 'your-workspace')))
```

Print the workspace names and a boolean, never the token values—this output usually ends up pasted into an issue.

### 2a. The log repeats `No matching key found for kid`

The legacy Auth0 environment variable names still work as fallbacks and will be removed in a later release; see [environment configuration](configuration.md#environment-configuration).

Remote mode verifies a client JWT against Auth0's JWKS, and the fetched keys are cached in the process for one hour. When Auth0 rotates its signing key, every token issued afterwards carries a `kid` the cached keys do not have, and the server rejects it with 401.

The server now handles this on its own: an unknown `kid` triggers one forced JWKS refetch, bounded by a 60-second cooldown so a flood of bad tokens cannot hammer Auth0. The first miss, the one that triggers the refetch, logs at info as `No matching key for kid in cached JWKS: <kid>`—that line followed by successful verifications is the recovery working, and needs no action.

`No matching key found for kid` at error level means the refetch was tried and still did not find the key. Confirm which case you are in:

```bash
# Read the JWKS the server sees and list the kids it offers
curl -s "https://${AUTH0_ALPACON_DOMAIN:-$AUTH0_DOMAIN}/.well-known/jwks.json" | python -c "import json,sys; print([k['kid'] for k in json.load(sys.stdin)['keys']])"

# Read the kid the rejected token carries (header only, no verification).
# `read -rs` keeps the token out of both shell history and `ps`. A here-string
# would only cover `ps`: the shell still records the command line verbatim.
read -rs ALPACON_JWT
printf '%s' "$ALPACON_JWT" | python -c "import jwt,sys; print(jwt.get_unverified_header(sys.stdin.read().strip()))"
```

- The token's `kid` is absent from the live JWKS: the token was issued by a different tenant or a different Auth0 application. Check `AUTH0_ALPACON_DOMAIN` against the domain that issued the token
- The `kid` is present in the live JWKS but the server keeps rejecting it: look for `Skipping forced JWKS fetch: cooldown active` in the log. The refetch was suppressed, and the next attempt after the cooldown resolves it
- The `kid` is missing from the token header entirely: the log says `JWT header missing kid` instead, and no refetch is attempted. That token is malformed and re-issuing it is the fix

---

### 3. MCP client connection issues

#### Symptoms
- Client shows "MCP server not responding"
- Tools don't appear in client
- Connection timeouts

#### Solutions

**Check configuration paths:**
```json
{
  "mcpServers": {
    "alpacon-mcp": {
      "command": "uv",
      "args": ["run", "python", "main.py"],
      "cwd": "/ABSOLUTE/path/to/alpacon-mcp"  // Must be absolute
    }
  }
}
```

**Test manual execution:**
```bash
# Navigate to project directory
cd /path/to/alpacon-mcp

# Test command from MCP config
uv run python main.py

# Alternative test
/path/to/alpacon-mcp/.venv/bin/python main.py
```

**Common path issues:**
```bash
# ❌ Wrong - relative path
"cwd": "./alpacon-mcp"

# ✅ Correct - absolute path
"cwd": "/Users/username/projects/alpacon-mcp"

# ❌ Wrong - missing uv command
"command": "python"

# ✅ Correct - using uv
"command": "uv"
"args": ["run", "python", "main.py"]
```

**Client-specific solutions:**

**Claude Desktop:**
```bash
# Check logs (macOS)
tail -f ~/Library/Logs/Claude/claude_desktop.log

# Check logs (Windows)
tail -f %APPDATA%/Claude/logs/claude_desktop.log

# Restart Claude Desktop after config changes
```

**Cursor IDE:**
```bash
# Check .cursor/mcp.json exists
ls -la .cursor/mcp.json

# Check Cursor's MCP status in developer console
# Ctrl+Shift+I (Windows/Linux) or Cmd+Option+I (macOS)
```

**VS Code:**
```bash
# Verify MCP extension is installed
code --list-extensions | grep mcp

# Check VS Code settings.json
cat ~/.config/Code/User/settings.json | grep -A5 "mcp.servers"
```

---

### 4. API request failures

#### Symptoms
```json
{
  "status": "error",
  "message": "HTTP 401: Unauthorized"
}
```

```json
{
  "status": "error",
  "message": "HTTP 404: Not Found"
}
```

#### Solutions

**Check API endpoints:**
```bash
# Test server list endpoint
curl -H "Authorization: Bearer your-token" \
     "https://your-workspace.ap1.alpacon.io/api/servers/servers/"

# Test specific server
curl -H "Authorization: Bearer your-token" \
     "https://your-workspace.ap1.alpacon.io/api/servers/servers/<server-uuid>/"
```

**Verify server status:**
```python
# Check if server exists
from tools.server_tools import list_servers

result = await list_servers(region='ap1', workspace='your-workspace')
print(result)
```

**Common API issues:**
- **401 Unauthorized**: Invalid or expired token
- **403 Forbidden**: Token lacks required permissions
- **403 with `error_code` `agent_blocked` or `workspace_agents_blocked`**: A person blocked this AI agent, or every AI agent in the workspace. Stop and tell the person you are working for; retrying will not succeed
- **404 Not Found**: Server ID doesn't exist or incorrect endpoint
- **500 Internal Error**: Alpacon API server issue

---

### 5. Work Session gate blocks a command or transfer

#### Symptoms
```json
{
  "status": "pending_approval",
  "code": "work_session_not_active",
  "next_action": "..."
}
```

or a `status="error"` result carrying `work_session_required`, `work_session_not_usable`, `work_session_expired`, `work_session_scope_not_allowed`, `work_session_server_not_allowed`, or `work_session_assignee_mismatch`.

#### Why

Personal API tokens and OAuth/browser callers use an active, approved Work Session for command execution and REST file-transfer creation. This can apply in either hosted or stdio mode. Service tokens retain their endpoint-specific authorization rules; ordinary reads and Work Session requests keep their existing permissions. A selected session does not grant interactive channel access to a token, and the server decides admission.

#### Solutions

- `work_session_not_active`: the session exists but is not active yet. When `admission_state` is `risk_band_pending`, the server is rating its risk and has asked no approver: wait, then read `work_session_get`. When the result is still `status="pending_approval"` otherwise, someone approves it in the Alpacon web console or Slack. Retry once it is active. With `status="error"`, the session was decided in the meantime: follow `next_action`
- `work_session_required`: open one with `work_session_create`, requesting only the scopes you need (`command`, `webftp`, `tunnel`, `sudo`)
- `work_session_scope_not_allowed`: add the missing scope with `work_session_update`, listing every scope you want to keep. Wait for any required approval
- `work_session_server_not_allowed`: update the server list with `work_session_update` or open a session that covers the server
- `work_session_expired`: open a new one with `work_session_create`; an expired session cannot be extended
- Pass the session explicitly as `work_session_id`, or set `ALPACON_WORK_SESSION` so tools pick it up by default

### 5a. Sudo needs approval

A command that escalates privileges can finish with a `sudo_denial`. Its `category` is one of `SUDO_APPROVAL_REQUIRED`, `SUDO_INTENT_DEVIATION`, `SUDO_PRESENCE_REQUIRED`, `SUDO_NO_WORKSESSION_POLICY`, `SUDO_POLICY_MFA_REQUIRED` and `WORK_SESSION_SCOPE_NOT_ALLOWED`. For `WORK_SESSION_SCOPE_NOT_ALLOWED`, add `sudo` to the current session and wait for any required approval. For `SUDO_NO_WORKSESSION_POLICY`, request the command through `work_session_update` with `sudo_commands`. A person approves in the web console. An agent cannot approve its own request—that is deliberate. Surface it to a human, who acts out of band, then follow its `next_action`, which says when to rerun the command; when it carries `held`, follow `wait_hint`. If an earlier part of the command already ran and is unsafe to repeat, ask the user first.

### 5b. Local desktop notifications

The local stdio server raises an OS notification for a command or file-transfer refusal, a result awaiting human approval, or a paused Work Session (a `session_paused` refusal, or a command marked `work_session_paused: true` or denied with `session_paused` or `superseded_by_pause` whose current session is still paused; reading a paused session's status does not notify). Historical command markers remain after Resume, but a current session read controls pause guidance and notifications. Repeated reads of the same remembered pause episode do not notify again; follow the response's approval or recovery instructions. A denial notification does not mean the session paused, and an approval notification does not mean a command was denied. `explain_approval_decision` and history reads through `list_*` tools never notify. Refusal notifications cover only the [listed command and file-transfer tools](api-reference.md#local-desktop-signals) (`DENIAL_TOOLS`) and the gates `server_reach`, `command_preapproval`, `command_acl`, `file_acl`, `risk`, `approval`, `sudo`, `work_session`, and `block`; approval expiry or cancellation, authentication and MFA errors, and missing presence, role, token scope, or authentication are excluded.

An approval-pending item is announced once per command id, Work Session id for a Work Session wait (including waits returned by command or file-transfer tools), or sudo policy request id when available, scoped to workspace and region. A denial is likewise announced once per command id or file-transfer id when available. The remembered identity includes the event kind, so a pending item that is later denied announces both states. An announced item can notify again on its next read after 10 minutes; repeated reads within those 10 minutes neither notify nor count as folded events. An item with an id folded into a 60-second window counts once in that window and is announced on a later read after the window closes, without counting itself in `+N more`. The process remembers up to 256 announced identities, evicting the oldest first; restarting the server clears them. Normalized paused commands also remember the last 256 pause episodes, using session id, workspace, region and the current pause timestamp (sharing the current session pause across command ids when the timestamp is unavailable); reading the same remembered episode does not alert again after a rate-limit window. Results without a pause or item identity use the rate limit normally. The rate-limit key is `(session_id, kind, workspace, region)`; a missing session id falls back to `ALPACON_WORK_SESSION`, then to an empty id. Each key allows one notification per 60 seconds, and a later notification appends `+N more` for distinct events folded during the previous window. Folded events surface only when a later event arrives; no timer sends a summary.

The process also remembers the current pause identity for up to 256 sessions, scoped to workspace and region. A triggering command and another command superseded by that pause share this identity even when the compact nested session omits `paused_at`, without an extra request. Learning the timestamp later links the same pause without alerting again. A distinct command marked `work_session_paused: true` while the session is paused starts another identity even if MCP did not observe the intervening Resume. The current trigger is retained with that identity independently of the bounded command history. A non-paused state observed in a normalized command result or `work_session_get` retires the shared identity, so another pause can alert again. Without a timestamp, a distinct marked trigger or an observed transition out of paused, the client cannot distinguish a later pause of that same session and treats it as the remembered pause.

An unverified `work_session_paused: true` trigger is announced once by command id as a past pause event, with a request to check its current state. The process remembers up to 256 triggering commands as well as 256 pause episodes; learning a remembered trigger's pause timestamp later does not alert again. A historical pause denial code alone does not produce an alert while current state is unknown.

Notifications omit command arguments, Work Session titles, and server names the response does not already provide. A command whose first word cannot be safely shown still reads as a command, file transfers read as file transfers, and sudo policy requests read as sudo policy requests waiting for approval. Bodies can include a validated console link when it fits. Links must share the workspace API origin or, for a cloud workspace, use the built-in `alpacon.io` domain or its subdomains with the same scheme and default port; they must also be ASCII, at most 2048 characters, and free of whitespace, fragments, and userinfo. Links are validated and re-serialized on every platform; only the Windows toast renders a clickable launch target, while `osascript` and `notify-send` receive no separate link.

The streamable-http server never raises desktop notifications. The hosted server, including access through `mcp-remote` or the `alpacon` plugin, never raises a notification: the notifier runs on the host the MCP server runs on. A stdio server in a container or launched over SSH attempts delivery on that host, not on the user's desktop.

For every emitted local event under the rate limit, notification delivery is attempted even in CI, SSH shells, and sessions without a desktop. OS-reported Windows session 0, Linux without `notify-send` in `/usr/bin` or `/bin`, and unsupported platforms are skipped. On macOS, delivery uses `/usr/bin/osascript`; on Windows, PowerShell from the OS-reported system directory and the Windows toast API. OS notification permissions and Focus/Do Not Disturb settings also control what appears. Delivery runs in the background with a two-second timeout and fails silently when the desktop cannot show it, with a debug log only. It cannot delay or change the tool result or stdout/stderr. MCP writes no banner. There is no local-signal opt-out setting.

---

### 6. File upload/download issues

#### Symptoms
```json
{
  "status": "error",
  "message": "Failed to upload file"
}
```

#### Solutions

**Check the target directory:**
```
execute_command(
    server_id="7e3984de-49ab-4cc6-bcdf-21fbd35858b8",
    command="ls -la /target/directory/",
    workspace="production",
)
```
The upload fails if the directory does not exist or the transfer user cannot write to it.

**Check the paths:** both `local_file_path` and `remote_file_path` must be absolute. Relative paths, `../`, and null bytes are rejected before the request is sent.

**Hosted mode has no access to your disk.** `webftp_upload_file` reads a local file, which only works when the server runs on your machine. From the hosted server, use `webftp_upload_content` with base64-encoded bytes instead.

**An upload times out.** A single upload can still finish after the 60-second wait. Run the `webftp_check_status` call in the `upload_timeout` message before uploading again. A successful lookup reports `data.success` as null while pending, true when complete or false on failure.

**Large folder downloads time out.** A folder arrives as a ZIP. On `download_timeout`, use the call in the message with the returned `file_id`. If it names `webftp_check_status`, wait for `data.success` to become true before calling `webftp_download_link`. If it names only `webftp_download_link`, that call checks completion for you. For future transfers you can raise `ALPACON_MCP_WEBFTP_DOWNLOAD_TIMEOUT` (default 60 seconds).

**A link expires or the server refuses it.** Request a fresh link with `webftp_download_link` before `available_until`. Wait after HTTP 429. A link request that times out or returns HTTP 503 can be repeated. If a transfer creation reports `outcome_unknown`, check history first to avoid creating a duplicate.

---

### 7. Performance issues

#### Symptoms
- Slow response times
- Timeouts
- High memory usage

#### Solutions

**Monitor resource usage:**
```bash
# Check memory usage
ps aux | grep python | grep main.py

# Monitor network connections
netstat -an | grep :8237
```

**Check API latency:**
```bash
# Test API response time
time curl -H "Authorization: Bearer token" \
          "https://your-workspace.ap1.alpacon.io/api/servers/servers/"
```

---

### 8. Configuration issues

#### Development vs production mode

**Issue:** Wrong configuration directory being used

**Debug:**
```bash
# The startup log says which file was chosen
ALPACON_MCP_LOG_LEVEL=INFO python main.py list
# -> "Using global config file: /Users/you/.alpacon-mcp/token.json"
```

**Solutions:**
```bash
# Point at a specific config file
export ALPACON_MCP_CONFIG_FILE="/path/to/token.json"

# Back to the default discovery order
unset ALPACON_MCP_CONFIG_FILE

# Same thing as a flag
python main.py --config-file /path/to/custom/config.json
```

**Note:** the variable is `ALPACON_MCP_CONFIG_FILE`. A plain `ALPACON_CONFIG_FILE` has no effect.

---

## 🛠️ Advanced debugging

### Enable verbose logging

```bash
export ALPACON_MCP_LOG_LEVEL=DEBUG
python main.py
```

DEBUG records request and response bodies. Authorization headers are masked as `[REDACTED]`; everything else is written as-is to `logs/alpacon-mcp.log`, so treat that file as sensitive.

### MCP protocol debugging

```bash
# Test MCP protocol manually
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"test","version":"1.0"}}}' | python main.py
```

### Memory debugging

```python
import tracemalloc

tracemalloc.start()

# Your code here

current, peak = tracemalloc.get_traced_memory()
print(f'Current memory usage: {current / 1024 / 1024:.1f} MB')
print(f'Peak memory usage: {peak / 1024 / 1024:.1f} MB')
```

---

## 🔧 Environment-specific issues

### macOS issues

**Python path issues:**
```bash
# Use system Python
/usr/bin/python3 -m venv venv

# Use Homebrew Python
/opt/homebrew/bin/python3 -m venv venv

# Check which Python is being used
which python3
```

**Permission issues:**
```bash
# Fix permissions on the config directory and an existing token file
chmod 700 ~/.alpacon-mcp/
chmod 600 ~/.alpacon-mcp/token.json
```

### Windows issues

**Path separator issues:**
```json
{
  "cwd": "C:\\Users\\username\\alpacon-mcp"
}
```

**Virtual environment activation:**
```cmd
# Windows Command Prompt
.venv\Scripts\activate

# PowerShell
.venv\Scripts\Activate.ps1
```

### Linux issues

**Python version issues:**
```bash
# Install Python 3.12+
sudo apt update
sudo apt install python3.12 python3.12-venv python3.12-pip

# Create virtual environment with specific Python
python3.12 -m venv .venv
```

**Service configuration:**
```ini
# systemd service file
[Unit]
Description=Alpacon MCP Server
After=network.target

[Service]
Type=simple
User=alpacon
WorkingDirectory=/opt/alpacon-mcp
ExecStart=/opt/alpacon-mcp/.venv/bin/python main.py
Restart=always
Environment=ALPACON_MCP_CONFIG_FILE=/etc/alpacon-mcp/token.json

[Install]
WantedBy=multi-user.target
```

---

## 🆘 Getting help

### Collect debug information

Create a debug report:

```bash
#!/bin/bash
echo "=== Alpacon MCP Debug Report ===" > debug_report.txt
echo "Date: $(date)" >> debug_report.txt
echo "" >> debug_report.txt

echo "=== Environment ===" >> debug_report.txt
echo "OS: $(uname -a)" >> debug_report.txt
echo "Python: $(python --version)" >> debug_report.txt
echo "UV: $(uv --version 2>/dev/null || echo 'Not installed')" >> debug_report.txt
echo "" >> debug_report.txt

echo "=== Dependencies ===" >> debug_report.txt
pip list | grep -E "(mcp|httpx)" >> debug_report.txt
echo "" >> debug_report.txt

echo "=== Configuration ===" >> debug_report.txt
echo "Global config exists: $([ -f ~/.alpacon-mcp/token.json ] && echo 'Yes' || echo 'No')" >> debug_report.txt
echo "Local config exists: $([ -f config/token.json ] && echo 'Yes' || echo 'No')" >> debug_report.txt
echo "ALPACON_MCP_CONFIG_FILE: ${ALPACON_MCP_CONFIG_FILE:-'Not set'}" >> debug_report.txt
echo "" >> debug_report.txt

echo "=== Workspaces ===" >> debug_report.txt
python main.py list >> debug_report.txt 2>&1

echo "Debug report saved to debug_report.txt"
```

### Contact support

When reporting issues, include:

1. **Debug report** (from script above)
2. **Error messages** (complete stack traces)
3. **Configuration files** (with tokens redacted)
4. **Steps to reproduce** the issue
5. **Expected vs actual behavior**

### Community resources

- **Documentation**: Check the [API Reference](api-reference.md)
- **Examples**: See [Usage Examples](examples.md)
- **Configuration**: Review [Configuration Guide](configuration.md)

---

## ✅ Quick fix checklist

Before seeking help, verify:

- [ ] Virtual environment is activated
- [ ] Runtime dependencies in `pyproject.toml` are installed (`uv sync`; add `--extra dev` to run the tests)
- [ ] Token configuration file exists and is properly formatted
- [ ] Absolute paths are used in MCP client configuration
- [ ] Server can be started manually with `python main.py`
- [ ] API tokens are valid and have proper permissions
- [ ] Target servers exist and are accessible
- [ ] Network connectivity to Alpacon API endpoints

---

*Still having issues? Check the [Configuration Guide](configuration.md) or [API Reference](api-reference.md) for more details.*
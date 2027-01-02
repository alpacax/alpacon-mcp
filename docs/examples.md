# Usage examples

Task-shaped examples: what to ask for, which tools answer it, and what to do when the platform says no. Every tool named here exists—see the [API Reference](api-reference.md) for full parameters.

Two things shape almost every example:

- **Server IDs are UUIDs.** Start from `list_servers` and carry the UUID forward. A server name will be rejected.
- **`workspace` is required, `region` is not.** The region is resolved from the workspace unless one token spans several regions.

---

## 🔎 Read-only inspection

Nothing here changes state, and none of it needs a Work Session.

### Survey the fleet

> *"List the servers in the production workspace and tell me which ones are offline."*

1. `list_servers(workspace="production")`
2. Read `status` per server; page with `page`/`page_size` on a large fleet

### One server, everything at once

> *"Give me the full picture of server web-01."*

1. `list_servers` to resolve the name to a UUID
2. `get_server_overview(server_id, workspace)`—hardware, OS, uptime, network interfaces, disk layout in a single call
3. `get_server_metrics_summary(server_id, workspace, hours=24)` for CPU, memory, disk, and network together

Prefer `get_server_overview` over calling `get_system_info`, `get_os_version`, `get_network_interfaces`, and `get_disk_info` separately—it is one round trip instead of four.

### Narrow a performance question

> *"CPU on web-01 spiked last night—show me the window."*

```
get_cpu_usage(
    server_id="7e3984de-49ab-4cc6-bcdf-21fbd35858b8",
    workspace="production",
    start_date="2026-08-05T18:00:00Z",
    end_date="2026-08-06T06:00:00Z",
)
```

Related: `get_memory_usage`, `get_disk_usage` (by `device` or `partition`), `get_disk_io`, `get_network_traffic` (requires an `interface` ID from `get_network_interfaces`).

### Rank the fleet

> *"Which servers are working hardest right now?"*

`get_top_servers(workspace, metric_types="cpu,memory")` ranks the top five by usage over the last 24 hours and takes several metrics in one call.

### Who is on this host

> *"List the accounts on web-01 that can log in, and the groups they belong to."*

1. `list_system_users(server_id, workspace, login_enabled_only=True)`
2. `list_system_groups(server_id, workspace)`

These read the agent's collected inventory—no command execution, no ACL needed. If the data looks stale, `update_information(server_id, workspace)` asks the agent to re-collect it.

---

## 🗂️ Working inside a Work Session

Personal API tokens, MCP OAuth and browser callers use an active, approved Work Session for command execution and REST file-transfer creation. The Alpacon server enforces this requirement; personal-token enforcement requires a server release that supports it. This MCP server adds no local authorization check. Service tokens retain their endpoint-specific authorization rules.

### The shape of the flow

> *"I need sudo to restart nginx on web-01."*

```
work_session_create(
    workspace="production",
    scopes=["command","sudo"],
    sudo_commands=["systemctl restart nginx"],
    servers=["7e3984de-49ab-4cc6-bcdf-21fbd35858b8"],
    expires_at="2026-08-06T05:00:00Z",
    title="Restart nginx on web-01",
    description="Service unresponsive since 03:10 UTC",
    kind="emergency_change",
    reference="INC-482",
    recovery="Restore the last working configuration on web-01 and restart nginx.",
)
# Say nothing during risk rating. When approval is needed, tell the user once
# that an approver must review the commands in the web console and you will
# continue automatically. Follow next_tool_call and repeat quietly.
work_session_get(session_id=session_id, workspace="production", wait_since=wait_since)
# Wait for an active session and check data.sudo_policies for the command.
execute_command(
    server_id=server_id,
    command="sudo systemctl restart nginx",
    workspace="production",
    work_session_id=session_id,
)
work_session_close(session_id=session_id, workspace="production")
```

Use `sudo_commands` when you know the command and its arguments. Otherwise diagnose first. [Follow the approval](api-reference.md#following-an-approval) without resubmitting.

The create result's `next_action` names `work_session_update` and this session's ID: if more servers are needed mid-task, widen this session with the full server list instead of creating another one. Carry `session_id` forward from the create result and use the same `server_id` you scoped the session to. No command or file transfer runs while the session is pending: a person approves it, or a workspace rule opens it after its risk rating, and `admission_state` says which one it waits for.

Ask for the narrowest scope that does the job: `command`, `webftp`, `tunnel`, and `sudo` are the scopes an agent may request. If the task changes system files, packages or system services or reads protected files or logs, open the session with `scopes=["command","sudo"]`. You can request the scope before you know the exact commands. If you know them, name them in `sudo_commands`. Adding sudo later usually asks a person a second time. If your account can do the whole task itself, such as editing its own files or restarting its own user service, `scopes=["command"]` is enough.

If you need sudo later, use `work_session_update` on the same active session. Pass the full commands in `sudo_commands`. Leave out `sudo` and its options. If the session lacks `sudo`, include every scope to keep plus `sudo`. A person approves the commands in the web console.

Setting `ALPACON_WORK_SESSION` supplies a default session id, so tools called without `work_session_id` still land inside it. An explicit argument always wins.

### Reading a denial instead of guessing

The gate answers in a structured way. Each code has one right move:

| Result | Meaning | Next step |
|---|---|---|
| `work_session_not_active` (`status="pending_approval"`) | The session is not active yet; `admission_state` says what it waits for | On `risk_band_pending`, wait for the rating; otherwise surface it to a person. Retry once it is active |
| `work_session_not_active` (`status="error"`) | The session was decided right after the refusal | Follow `next_action`: retry once it is active, or stop if it ended |
| `work_session_required` | No session at all | `work_session_create` |
| `work_session_scope_not_allowed` | Session lacks the scope this call needs | `work_session_update` on this session with every scope to keep plus the missing one, then wait for any required approval |
| `work_session_server_not_allowed` | Server is outside the session | `work_session_update` the server list |
| `work_session_expired` | Window closed | Open a new session with `work_session_create`; an expired session cannot be extended |
| `work_session_assignee_mismatch` | Session belongs to someone else | Open your own |

A denied sudo escalation that a person can clear comes back on the finished command as `sudo_denial`. Its `category` names the denial (`SUDO_APPROVAL_REQUIRED`, `SUDO_INTENT_DEVIATION`, `SUDO_PRESENCE_REQUIRED`, `SUDO_NO_WORKSESSION_POLICY`, `SUDO_POLICY_MFA_REQUIRED` or `WORK_SESSION_SCOPE_NOT_ALLOWED`) and its `next_action` says what to do. For a missing `sudo` scope, update the current session and wait for any required approval. An agent cannot approve its own request—`explain_approval_decision` states this and points at the human channel.

### After the work: the audit trail

> *"What actually happened in that session?"*

1. `work_session_timeline(session_id, workspace)`—commands, transfers, and sudo grants in execution order, oldest first. The tool follows the server's cursor for up to 10 requests. When `pagination.stopped_because` is `page_bound`, pass `pagination.next_cursor` as `cursor` for the next available entries. If `pagination.history_start` is set, say that activity before that time was unavailable. Further pages cannot recover it. A resumed call can reach the end with `complete: false`, and a failed walk uses `next_cursor` as a retry point.
2. `work_session_records(session_id, websh_session_id, workspace)`—what a websh terminal in the session actually printed, one page of chunks per call. `websh_session_id` is the `id` of a `websh_session` item from step 1; follow `data.next` as `cursor` until it is null, and do not read a page shorter than `page_size` as the end, since a byte budget cuts pages too
3. `work_session_close` triggers AI security analysis; `work_session_analyze(session_id, workspace, force=True)` re-runs it
4. `list_session_analyses(workspace)` and `get_session_analysis_detail(analysis_id, workspace)` for the findings, mapped to MITRE ATT&CK

---

## 💻 Running commands

### One server

```
execute_command(
    server_id="7e3984de-49ab-4cc6-bcdf-21fbd35858b8",
    command="df -h",
    workspace="production",
    timeout=300,
)
```

The call waits for the result—up to `timeout` seconds (default 300). `list_commands(workspace, server_id=...)` shows recent history with status and output.

For a command that may outlast the wait, pass `wait=False`: the call returns a `command_id` at once, and `check_command_status(command_id, workspace)` reads the result later without waiting. The same call recovers a command whose wait timed out; never resubmit it, since that runs it again.

### A script, verified by digest

Anything longer than a one-off line goes as a file. `write_file=True` writes the script to the host and submits the same bytes in one call; the agent runs the on-disk file only if it hashes to what the reviewer saw.

```
execute_file(
    server_id="7e3984de-49ab-4cc6-bcdf-21fbd35858b8",
    path="/opt/deploy.sh",
    content="#!/bin/bash\nset -euo pipefail\nsystemctl restart app\n",
    write_file=True,
    username="deploy",
    args=["--fast"],
    workspace="production",
)
```

The write refuses a file already at `path` unless you pass `overwrite=True`; to run that file again, use `read_from_server=True` below. A new file is owned by `username`, the account the script runs as, and its own group; an existing file replaced with `overwrite=True` keeps its owner and mode and must be writable by `username`. Without `write_file`, the file must already be on the host with exactly these bytes.

When the script already exists on the host—the usual `bash /opt/deploy.sh`—you need not have its bytes. `read_from_server=True` reads the file as `username` and submits exactly what is on disk:

```
execute_file(
    server_id="7e3984de-49ab-4cc6-bcdf-21fbd35858b8",
    path="/opt/deploy.sh",
    read_from_server=True,
    username="deploy",
    args=["--fast"],
    workspace="production",
)
```

A held `execute_command` line that runs such a script carries `execute_file_suggestion` when the server names the script; its `arguments` are this call. The held command stays queued and runs if approved, so have a human cancel it in the Alpacon console (Commands) before switching, or the script waits on two approval requests.

An approver can mark the run standing; an unchanged re-run then needs no human. One changed byte re-queues review. Pipes, redirection and variables go inside the script, where they are reviewed with it.

### Many servers

```
execute_command_multi_server(
    server_ids=["<uuid-1>", "<uuid-2>", "<uuid-3>"],
    command="systemctl is-active nginx",
    workspace="production",
    parallel=True,
)
```

Set `parallel=False` to walk the list one host at a time—useful for a rolling change where you want to stop at the first failure.

### When a command is refused

If the server refuses the submission with HTTP 403, read the tool result's top-level `status_code` and `error_code`. If the server accepts the command and a gate rejects it before delivery, read `details.status: "rejected"` and the top-level `rejection_cause`, such as `command_acl_denied`. Use `check_command_status` if the command is still pending.

Where the workspace server manages command ACLs, add the command to the token's ACL with `create_command_acl` or ask an administrator to add it in the web console. Where the ledger manages command ACLs, `create_command_acl` returns `error_code: "command_acl_moved"`. For a service token, follow the [web console handoff](#pre-approve-a-command-on-the-ledger). For a personal API token, follow the workspace's command approval policy.

If `create_command_acl` returns `pending_approval`, give its `approval_request_id` and `review_url`, if present, to a person to decide in the Alpacon web console. Once approved, check `list_command_acls` for the rule before using it. Do not call `create_command_acl` again for that request.

### Pre-approve a command on the ledger

In a workspace that uses the ledger, a Command ACL admin can pre-approve a command for a service token. The agent can check existing entries over stdio or on a remote MCP server with the ledger tools enabled.

1. Call `get_ledger_capability(workspace)`. If `command_acl_surface` is `upstream`, use `create_command_acl` for that workspace. If the stdio result is `authorization_required`, give the user the `verification_uri_complete` link and retry after they sign in. In remote mode, ask them to complete the sign-in the MCP client opens, then retry. Check `administers_workspace` to see whether the signed-in person is a Command ACL admin for this workspace.
2. Call `list_ledger_entries(workspace, principal_type="service_token", principal_id="<service token UUID>")` to see what the token already has.
3. If the entry is missing, ask a Command ACL admin with a recent MFA sign-in to add it under Pre-approved commands on the service token's page in the web console. If the entry is disabled, ask them to re-enable it there. Give them the exact command pattern (for example, `systemctl is-active nginx`), the service token name and UUID, the target servers, and the system account the command runs as.

To pause an entry, use `disable_ledger_entry`. To withdraw it permanently, use `revoke_ledger_entry` or `revoke_ledger_entries`. Use `list_ledger_admins` to find a Command ACL admin.

To revoke an older personal API token entry, use an MCP server with the ledger tools enabled. List entries with `list_ledger_entries(workspace, principal_type="api_token", principal_id="<personal API token UUID>")`, then pass the entry's ID to `revoke_ledger_entry`.

---

## 📁 Moving files

### Upload from your machine

```
webftp_upload_file(
    server_id="<uuid>",
    local_file_path="/Users/you/nginx.conf",
    remote_file_path="/etc/nginx/nginx.conf",
    workspace="production",
)
```

Both paths must be absolute. The client sends the size and SHA-256 digest of the file it uploads.

### Upload without a local file

From the hosted server, there is no local filesystem to read. Send the bytes instead:

```
webftp_upload_content(
    server_id="<uuid>",
    file_content="<base64>",
    remote_file_path="/etc/nginx/conf.d/rate-limit.conf",
    workspace="production",
)
```

### Download a file or a folder

```
webftp_download_file(
    server_id="<uuid>",
    remote_file_path="/var/log/nginx",
    local_file_path="/Users/you/Downloads/nginx-logs.zip",
    resource_type="folder",
    workspace="production",
)
```

A folder arrives as a ZIP. Hosted callers omit `local_file_path` and receive a `file_id`. If either mode returns `download_timeout`, keep that ID and follow the call in the message. With status access, check for completion before requesting a link.

```
webftp_check_status(file_id="<id>", transfer_type="download", workspace="production")
webftp_download_link(file_id="<id>", workspace="production")
```

Call the second tool only once the transfer succeeds and you are ready to fetch. Use the link immediately without cookies or authentication headers. Keep it out of logs. If it expires before `available_until`, request another link with the same ID.

### Several files at once

`webftp_bulk_upload(server_id, local_file_paths=[...], remote_directory="/etc/app/", workspace=...)` and `webftp_bulk_download(server_id, remote_paths=[...], local_file_path="/Users/you/bundle.zip", workspace=...)` do the whole set in one operation.

History lives in `webftp_uploads_list` and `webftp_downloads_list`; the audit view is `list_webftp_logs`.

---

## 🚨 Incident triage

> *"web-01 is slow. Find out why."*

A workable order—read first, act second:

1. `get_server_metrics_summary(server_id, workspace, hours=6)`: is this CPU, memory, disk, or network? An empty family there is worth checking against `get_collection_profile(server_id, workspace)` before reading it as "nothing's wrong"—it may just not be collected on this plan.
2. `get_disk_io` / `get_network_traffic` on the suspect dimension for the exact window
3. `list_events(workspace, server_id=...)` and `search_events(search_query="oom", workspace=...)`: did the platform already record something?
4. `list_alerts(workspace, server_id=..., acknowledged=False)`: what is already firing
5. Only now, if a live look is needed: open a Work Session scoped to `command` on that one server and run `top -b -n 1`, `iostat -x 1 5`, or `free -h`

The `incident_response` MCP prompt encodes exactly this discipline—read-only triage first, bounded remediation inside a scoped session second.

---

## 🔔 Alerts

> *"Warn us before the disk fills up."*

```
create_alert_rule(
    workspace="production",
    name="disk above 85%",
    target="disk-usage",
    threshold=85,
)

attach_alert_rule(
    server_id="<uuid>",
    rule_id="<uuid>",
    workspace="production",
)
```

`get_alert_rules(workspace)` lists what exists; `update_alert_rule` and `delete_alert_rule` change it, and a rule with `is_default=true` cannot be deleted. Authoring a rule needs a paid plan, while attaching one works on any plan. On the firing side: `list_alerts` (filter by `alert_type`, `severity`, `server_name`, `acknowledged`, `dismissed`), `get_alert` for one, and `acknowledge_alert(alert_id, workspace, action_type="checked")` to mark it seen. An acknowledgement is one per user per alert and cannot be changed afterwards.

Restrict who hears about it: `update_alert_rule(rule_id="<uuid>", workspace="production", notify_email="admins", notify_slack_channel=False)` routes the mail to workspace admins alone and drops the channel post—only a human caller may set either field. Before or after tuning them, `get_alert_rule_recipients(rule_id="<uuid>", workspace="production")` (needs alpacon-server 2.36.0+) previews the effect as counts only, never names—useful for confirming a rule reaches the right group before it ever fires.

Tune a threshold before saving it: `preview_alert_rule(workspace="production", servers=["<uuid>"], target="cpu-usage", threshold=80, duration_s=300)` replays that rule over the last 24 hours and reports each episode it would have raised, `summary.would_interrupt` (how many would have reached someone by email or Slack), and the recipient counts. For a saved rule, `preview_alert_rule(workspace="production", rule_id="<uuid>", threshold=90, window_s=604800)` tries a new threshold over its own servers and overrides for the full seven days. Nothing is stored either way.

One host runs hotter than the fleet: `create_rule_override(server_id="<uuid>", rule_id="<uuid>", workspace="production", threshold=95)` replaces the threshold for that server alone, leaving `recovery_threshold` and `duration_s` at the rule's own value; `create_rule_override(server_id="<uuid>", rule_id="<uuid>", workspace="production", enabled=False)` exempts the server from the rule entirely. `list_rule_overrides(workspace, server_id="<uuid>")` shows what a host currently departs from.

---

## 🔐 Access management

### Onboard a person

1. `create_iam_user(username, email, workspace, first_name=..., last_name=...)`
2. `list_iam_groups(workspace)` to find the group
3. `add_iam_member(group_id, user_id, workspace, role="member")`

There is no writable `groups` field on a user—membership is its own record, which is why step 3 is separate. `invite_workspace_user(email, workspace)` sends an email invitation instead of creating the account directly.

### A service account for CI

1. `create_iam_application(workspace, name="ci-deploy", service_type=...)`
2. `assign_application_system_users(app_id, workspace, system_user_ids=[...])` to bind the OS-level accounts it runs as

### Scope a token to exactly what it needs

1. `list_api_token_scopes(workspace)` and `list_api_token_presets(workspace)` to see what is available
2. `create_api_token(workspace, name="deploy-bot", scopes=[...], expires_at="2026-12-31T00:00:00Z")`
3. `create_server_acl(workspace, server_id=..., api_token_id=...)` to bound server access further. Where the workspace server manages command ACLs, use `create_command_acl(workspace, command="systemctl restart nginx", api_token_id=...)` to bound command access. Where the ledger manages command ACLs, `create_command_acl` returns `command_acl_moved`. Follow the workspace's command approval policy for a personal API token or the [web console handoff](#pre-approve-a-command-on-the-ledger) for a service token.
4. `bulk_server_acl(workspace, action="add", server_ids=[...], api_token_id=...)` when the list is long

Pass `service_token_id` when creating a service token's ACL rule or making a bulk change. If a write returns `pending_approval`, give the approval request ID and any review link to a person to decide in the Alpacon web console. After approval, verify the result with the matching ACL list tool. Do not resubmit the write.

Token management needs JWT/OAuth, a browser session, or a login-source token. Called with an API token from `token.json`, these return 403—by the server's design, not a misconfiguration.

---

## 📝 Audit questions

| Question | Tool |
|---|---|
| Who changed what in this workspace? | `list_activity_logs`, then `get_activity_log` for one entry |
| What commands ran on this server? | `list_server_logs(workspace, server_id=...)` |
| What files moved? | `list_webftp_logs(workspace, server_id=...)` |
| What did the platform observe? | `list_events`, `search_events` |
| What did the AI analysis find? | `list_session_analyses`, `get_session_analysis_detail` |
| What happened inside one session? | `work_session_timeline` |
| What did a terminal in that session print? | `work_session_records`, one page per call |

The `security_audit` prompt helps pick between these lenses when the question is vague.

---

## 📦 Keeping hosts current

> *"Which servers have OpenSSL installed, and how do we upgrade their system packages?"*

1. `list_system_packages(server_id, workspace, package_name="openssl")` per server—inventory, no command execution
2. If an APT upgrade needs sudo, name the exact upgrade command in `sudo_commands`
   (see "The shape of the flow" above) and run `sudo apt-get upgrade -y` through `execute_command`.
   A sudo invocation not already covered by a Work Session sudo policy is denied at once, and the
   command finishes with the denial in its result. With `sudo_denial`, surface its `category` to a
   human and follow its `next_action`, which says when to rerun the command; a `sudo_hint` with no `sudo_denial` is a hard denial
   that no one can approve. If an earlier part of the command already ran and is unsafe to repeat, ask the user first.
   When the `sudo_denial` says another sudo call was denied outright, `sudo_hint` names that call, and a rerun hits it again
3. `sudo reboot` through `execute_command` in that same session if the upgrade needs a restart

### Setting the agent auto-upgrade policy

> *"Hold agents one release behind latest, and only upgrade them overnight."*

1. `get_workspace_preferences(workspace)`—check the current `agent_rollout_policy` (`mode` and `window`) before changing it
2. `update_workspace_preferences(workspace, agent_rollout_policy={"mode": "n_minus_1", "window": {"days": [0, 1, 2, 3, 4, 5, 6], "start_hour": 1, "length_hours": 4, "timezone": "UTC"}})`—a write may name only part of the object (just `mode`, or just one `window` key); whatever it leaves out keeps its current value
3. `n_minus_1` can come back refused with `error_code: preferences_agent_rollout_mode_unavailable` on a deployment that has no pinned agent-upgrade targets enabled yet—use `latest` (upgrade to the newest release) or `manual` (no automatic upgrade; upgrade a server explicitly with `upgrade_agent`) instead
4. A malformed `window` (an hour out of `0-23`, an unknown timezone, …) is rejected locally before any request is sent, naming the field that is wrong

---

## 🖥️ Bringing a new host in

1. `list_iam_groups(workspace)` to find the group the new servers should join—use the `id` of a row whose `permissions.update` is true, or pass `name="web-admins"` to look up one group by its exact name. Results are paginated, so read every page before deciding that none or only one qualifies. The group decides who can reach the servers, so when several qualify the assistant asks you which one. If none does, ask a workspace admin to make you an owner or manager of one. If the call is refused with `api_token_scope_missing`, your personal API token cannot list groups: give the assistant the group UUID yourself and go on to step 2
2. `create_registration_token(workspace, name="batch-2026-08", allowed_groups=["<group-uuid>"])`—save the `key` in the response; no later call returns it. Only an admin may leave `allowed_groups` out, and the servers are then reachable by admins only. For `pending_approval`, save `resource.key`, give the review link to a person and wait for approval before using the token. Do not create another token. On `registration_token_no_access_path`, first check whether the group assignment is still waiting for approval. If no request is pending, choose a group you may assign that also gives you access to its servers
3. `get_registration_guide(token_id, workspace, platform="debian", server_name="web-04")`—returns the commands to run on the host; `register_command` has `<REGISTRATION_TOKEN>` where the key goes, so replace it with the key from step 2. Valid platforms: `debian`, `rhel`, `suse`, `darwin`, `windows`
4. The host appears in `list_servers` once the agent registers
5. `update_server(server_id, workspace, name=..., description=...)` to label it, `star_server` to pin it for yourself
6. `delete_registration_token(token_id, workspace)` once the batch is done

`unregister_server(server_id, workspace)` reverses step 4: the workspace forgets the host, the agent stays installed, and coming back needs a fresh registration token.

---

## 🔗 Related documentation

- **[Getting Started](getting-started.md)**: Setup and first steps
- **[Installation Guide](installation.md)**: Platform-specific setup
- **[API Reference](api-reference.md)**: Every tool and its parameters
- **[Configuration Guide](configuration.md)**: Tokens, transports, environment variables
- **[Troubleshooting](troubleshooting.md)**: When something returns an error

---

## 📞 Support

- **GitHub Issues**: [Report bugs and request features](https://github.com/alpacax/alpacon-mcp/issues)
- **Discussions**: [Ask questions](https://github.com/alpacax/alpacon-mcp/discussions)

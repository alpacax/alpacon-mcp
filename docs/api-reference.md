# API reference

Complete reference for all Alpacon MCP Server tools and capabilities.

## 📌 Conventions

- **`workspace` is always required.** Every tool that talks to the API takes it, as the name `list_workspaces` returns.
- **`region` is optional.** Leave it out and the server resolves it from the workspace—via `token.json` in local mode, via the JWT claims in hosted mode. Supply it (`ap1` or `us1`; the schema refuses any other value, including an empty string) when one token spans several regions. A deployment with `ALPACON_MCP_ENV` set to `staging` or `dev` also accepts `dev`, the region its JWT names; the per-tool entries below list the production values. An unresolvable region comes back as a validation error, not a silent default.
- **Server IDs are UUIDs**, never names. Get them from `list_servers`. The same holds for each entry of `servers` and `server_ids`, and `session_id` on the Work Session tools is a Work Session UUID.
- **Every other `*_id` is checked before the request is built.** A value must be a string of letters, digits, `.`, `_`, `~`, or `-`, and must not be `.` or `..`. Most of these identifiers are interpolated into the endpoint path, where a `/` or a `..` retargets the request; the ones that only reach a query parameter or a request body are held to the same rule, because the check goes by the argument name rather than by where the value ends up. Anything else—a `/`, a `?`, a `#`, a percent-encoded spelling of one, or a value that is not a string at all—comes back as a validation error naming the field, and no request is sent. `work_session_id` is the one exception: its surrounding whitespace is stripped on purpose, so the rule would reject values the `ALPACON_WORK_SESSION` route accepts.
- **`limit`, `page_size` and `page` must be positive integers.** `limit` and `page_size` both name a page size and reach the API as `page_size`; `page` is the 1-based page number. A zero or a negative asks for a page that cannot exist. Any of them comes back as a validation error naming the field, and no request is sent. For `page`, the server used to answer a zero or a negative with `status_code: 404`, and `error_code: "api_invalid_page"` from Alpacon or `"not_found"` from the ledger lists (`list_ledger_entries`, `list_ledger_admins`); that case now returns the local validation error, with no `status_code`. On the eleven tools that gained `page` in #559, the schema also refuses a value that is not an integer (`true`, `"2"`, `2.0`), so the SDK rejects it before the tool runs. Keep `limit` or `page_size` the same while following `next`: `page` counts in that size, so changing it skips rows. Omitting the argument still gets the tool's own default.
- **MFA step-up**: in hosted mode a call can return `status="mfa_required"` with an `mfa_url`; see [MFA step-up required](#mfa-step-up-required).
- **Work Session gate**: Personal API tokens and OAuth/browser callers use an active, approved Work Session for command execution and REST file-transfer creation. The Alpacon server enforces this requirement; personal-token enforcement requires a server release that supports it. This MCP server adds no local authorization check. Service tokens retain their endpoint-specific authorization rules. Ordinary reads and Work Session requests keep their existing permissions; a session does not grant interactive channel access to a token. Blocked calls return `status="pending_approval"` or a `status="error"` with a `code` and `next_action`—see [Work session tools](#️-work-session-tools).

## 📋 Response structure

All MCP tools follow a consistent response structure:

### Successful HTTP request
```json
{
  "status": "success",
  "data": { /* API response data */ },
  "server_id": "server-uuid",
  "region": "ap1",
  "workspace": "production"
}
```

### Following an approval

When a person first needs to decide, tell the user in one sentence what is waiting, who can decide, where and that you will continue automatically after approval. Say nothing during the risk rating. If it leads to human approval, tell the user then. When a response offers `next_tool_call`, call its `tool` with the supplied `arguments`, including the workspace and region. A fleet submission can carry a call per server. Browsing `list_commands` never starts a wait. For a finished command with a live sudo hold, look inside `sudo_denial`. Never resend a write Alpacon accepted.

| Read | What ends the wait |
| --- | --- |
| `work_session_get` | Admission changes. Only `data.status: "active"` permits work. An approved session may still have to start. |
| `work_session_get` with `change_request_id` | That modification or extension leaves the pending fields, even if another takes its place. Follow the one-time `get_approval_request` call for the original decision and verify the session fields. Clearance alone does not mean approval. |
| `check_command_status` | The command leaves `awaiting_approval` or its held sudo grant resolves. Keep the same command ID for execution progress. Wait for Resume if the session is paused and stop if it ended, even after sudo approval. |
| `get_approval_request` | The request leaves `pending`. Read `data.status` and verify the resource after approval. |

Copy the `wait_since` string unchanged. It starts a read of up to 45 seconds, checking about every three seconds for the first two minutes from `wait_since` and every ten seconds after that. Each read counts against the caller's rate limit. Concurrent waits on the same service token share that budget. Omit `wait_since` for an immediate read. A write starts the clock locally when it returns. A read can start from the request's `added_at`. For commands the clock starts when the hold is first seen. Future or unreadable values start now. `waited_seconds` counts the elapsed time across calls. Repeat quietly while the answer offers another wait. A temporary read error can also carry the same call. Honor the delay in `next_action` before repeating it. If the delay would reach the 15-minute reminder, the agent stops checking and reports the delay. Follow any sign-in or intervention instructions.

After 15 minutes a pending answer or continuing outage omits the call. For a pending answer, tell the user once what is waiting, who can decide and where. If a read failed, say the decision could not be verified. Stop checking and say you can resume when they tell you it is ready. Stopping the wait does not cancel the request. On refusal, cancellation or expiry, stop and report the available reason. If `get_approval_request` reports `approver_configured: false` or `has_blocking_resolution: true`, automatic waiting stops. Ask a workspace admin to check the request. Missing IDs or unavailable tools can also leave no call. Follow `next_action` in that case.

### Write waiting for approval

When a write returns HTTP 202 with `status: "pending_approval"`, the tool reports `pending_approval` at the top level. For `category: "HELD_WRITE_PENDING"`, `resource` contains the current values if the response includes them. A null `resource` means no resource was returned. Other fields in the same request may already be saved. The result carries `requires_human_approval: true` and `approvable_by_agent: false`.

Tell the user which change is still waiting. Share `approval_request_id` and `review_url` when available. A person decides in the Alpacon web console, where they can find the request even if the link is missing. The server applies the change on approval. Do not resubmit it. Follow `next_action` to check the resource after the decision.

### HTTP request with API error
```json
{
  "status": "error",
  "message": "Command execution failed",  // the tool's default_message
  "status_code": 403,
  "error_code": "...",  // only when the API names a code
  "server_id": "server-uuid",
  "region": "ap1",
  "workspace": "production",
  "recovery_hints": ["Check if the API token has 'command_execute' ACL permission.", "..."],
  "related_tools": ["list_command_acls", "create_command_acl"]
}
```

> **Note**: This is the shape of a generic HTTP error. On a 4xx, `message` is the tool's own guidance, not the raw HTTP line. A 5xx, a timeout, or an `outcome_unknown` error keeps the client's message instead, such as `Server error after N attempts`. Either way, branch on `status_code` and `error_code` rather than matching the text. Work Session gate codes take a different shape: `work_session_not_active` returns `"status": "pending_approval"` with `"category": "WORK_SESSION_PENDING"` while the session waits, or `"status": "error"` with the code in `code` once a follow-up session read shows it was decided, and every other gate code returns `"status": "error"` with the code in `code`, not `error_code`, plus `next_action`. `work_session_not_active` stays `pending_approval` when the server does not report `risk_band_pending` or that read fails, unless the read needs MFA or a new sign-in: see [`work_session_create`](#work_session_create). A command held for the previous step of a Work Session's execution plan returns `"status": "held"`, also with `code`; see Held plan step under Command API tools.

When a person has blocked this AI agent, every tool returns the refusal with `status_code: 403` and `error_code: "agent_blocked"`, or `"workspace_agents_blocked"` when every AI agent in the workspace is blocked. `execute_command_multi_server` returns it in the entry of each refused server under `deploy_shell_results`. The result carries the server's `hint`, `gate: "block"`, `missing: "unblock"`, `reason_class` and `next_step: {"kind": "stop"}`, and no `recovery_hints`. Stop and tell the person you are working for: no tool can lift the block, and calling again returns the same refusal.

A request is retried with backoff after a 5xx, a timeout, or a network error, with one exception: a `POST` or `PATCH` is retried only when it never reached the server—no connection opened or came free from the pool, the proxy refused the tunnel, the URL scheme cannot be sent, or the server answered 503 `auth_verification_unavailable`, which it sends before any view runs. Once it may have reached the server (a read or write timeout, a broken connection, any other 5xx, or an unexpected error such as a 2xx whose body cannot be read), the tool's error comes back at once with `outcome_unknown: true` and no `recovery_hints`, because sending it again could repeat what it did. Check whether the write took effect before calling the tool again. An error without the field was not acted on, or came from a method that is safe to resend (#392).

### MFA step-up required
In hosted (remote) mode, when Alpacon answers an action with `auth_mfa_required`, the tool returns a normal result instead of a re-login challenge:

```json
{
  "status": "mfa_required",
  "mfa_url": "https://<auth0-domain>/authorize?...",
  "message": "Alpacon needs a fresh MFA for this action. Show the mfa_url link to the person and wait until they finish MFA in the browser, then retry the same call once with the same arguments.",
  "workspace": "production",
  "region": "ap1",
  "source": "command"
}
```

Show `mfa_url` to the person, wait until they finish MFA in the browser, then retry the same call once with the same arguments; the same token passes. `mfa_url` is Auth0's MFA link from Alpacon, and `null` when Alpacon reports MFA already completed (retry once) or the link could not be fetched (MFA done in the web console does not count for this connection, so retry once the service recovers to get a link). `source` is present only when Alpacon names one. When a tool that is not read-only (such as `execute_command_multi_server`) caught the refusal and returned normally, the result adds `partial_result`, the tool's own result as returned, which may hold no successful part, and the message asks for a retry of the refused parts only, never the whole call. When the refusal ended a tool that is not read-only after a POST or PATCH of the same call had succeeded, such as `execute_command` refused while polling a command it already submitted, the result adds `already_sent`, those requests as `METHOD /path` (for example `POST /api/events/commands/`), and the message asks to check what they did and retry only what did not run, never the whole call. A read-only tool always gets the whole-call retry message, with no `partial_result` or `already_sent`. A refused call sends no further request of the tool's own; the only request after the refusal is the `GET /api/auth0/mfa/` that fetches `mfa_url`. `auth_token_mfa_missing` is unchanged and still answers with the 403 re-login challenge, and local mode keeps its `status="error"` response.

A client on protocol 2026-07-28 that declares the `elicitation.url` capability gets the whole-retry result as a URL-mode elicitation instead: the `tools/call` answers with `resultType: "input_required"` and one `elicitation/create` request, keyed `alpacon_mfa`, whose `url` is the `mfa_url` above. `accept` only means the user agreed to open the page, so on the retry the server polls `/api/auth0/mfa/completion/` for up to 10 seconds before it calls Alpacon again. If MFA is still not done, it asks again with a newly fetched link, up to three elicitations in all, and then returns the `mfa_required` result. A retry holds its `tools/call` open for up to 10 seconds, so a proxy in front of the server must allow at least that long. `decline` or `cancel` returns the `mfa_required` result at once. A result with `mfa_url: null`, `partial_result` or `already_sent`, and every other client, including any client on an earlier protocol version, gets the `mfa_required` result directly.

When the client declared it renders MCP Apps (the `io.modelcontextprotocol/ui` extension with `text/html;profile=mcp-app` in `mimeTypes`), an `mfa_required` result that carries a link has a message telling the agent to call `show_mfa` with the same workspace and region, which shows the person an Authenticate button; `mfa_url` stays in the result for a client that shows no panel. See [MFA tools](#-mfa-tools).

## 🖥️ Server management tools

### `list_servers`
List servers in a region and workspace. Omit `tags` to list all visible servers.

**Parameters:**
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name
- `page` (integer, optional): Page number
- `page_size` (integer, optional): Servers per page, up to 100; the server defaults to 15
- `tags` (array of strings, optional): One or more `key:value` conditions. Every condition must match. Keep the same filters on subsequent pages.

For example, `tags=["env:prod", "cloud:region:us1"]` sends one comma-separated query parameter, `tag=env:prod,cloud:region:us1`. Supply each condition as a separate list item. The tool rejects an empty list, a missing key or separator, and commas within an item before sending a request. Use `empty:` for an empty value on a plain key. A condition with multiple colons cannot end in a colon.

Keys can contain colons. For the key `cloud:region` and value `us1`, write `cloud:region:us1`. This requires an Alpacon server release that supports colons in filter keys. It tries every valid split, so the same condition also matches `{"cloud": "region:us1"}`. Check the returned tags if the exact key matters.

**Returns:** A page of servers in `data.results` with `data.count`, `data.next` and `data.previous`. Each server includes its ID, name, status and a `tags` map such as `{"env": "prod", "cloud:region": "us1"}`. An untagged server has `"tags": {}`.

### `get_server`
Get detailed information about a specific server.

**Parameters:**
- `server_id` (string): Server UUID to get details for
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

**Returns:** Complete server information in `data`, including hardware specs, status, configuration and the `data.tags` map. Keys can contain colons. A server without tags returns `"tags": {}`.

### `list_server_notes`
List notes for a specific server.

**Parameters:**
- `server_id` (string): Server UUID
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `page_size` (integer, optional): Records per page, up to 100; the server defaults to 15
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every note.

### `create_server_note`
Create a new note for a server.

**Parameters:**
- `server_id` (string): Server UUID
- `content` (string): Note content; capped at 512 characters
- `private` (boolean, optional): Hide the note from other workspace members
- `pinned` (boolean, optional): Pin the note; a server holds at most three pinned notes
- `mentioned_users` (array of strings, optional): User UUIDs to notify; accepted on create only
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

### Server note operations
- `get_server_note`: `note_id`
- `update_server_note`: `note_id`, `content` (optional), `private` (optional), `pinned` (optional)
- `delete_server_note`: `note_id`

Read or permanently delete a note by `note_id`, or partially update its content, visibility, or pinned state.

### `update_server`
Rename or relabel a server's Alpacon entry, or toggle its own offline-alert delivery. Does not touch the host itself.

**Parameters:**
- `server_id` (string): Server UUID
- `workspace` (string): Workspace name
- `name` (string, optional): New display name
- `description` (string, optional): New description
- `offline_alert_enabled` (boolean, optional): This server's own offline-alert toggle, independent of any workspace rule; defaults to `true` on the server. Refused when the caller is the server's own agent credential
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

### `get_collection_profile`
What a server collects and at what cadence, and what it does not collect. Not gated behind the metrics extension, so it answers on every plan.

**Parameters:**
- `server_id` (string): Server UUID
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

**Returns:** `enabled` (whether the metrics extension is on for this workspace), `core[]` and `metrics[]`—each entry carrying `name`, `interval_s`, `last_sample_at`, `collected`, `scope`, and `reason` when not collected; `metrics[]` entries also carry `retention_days`, and the core disk-usage entry alone carries `latest[]` (per-volume readings)—and `not_collected[]`, each entry carrying `name`, `reason`, and `unlocked_by`.

### `unregister_server`
Unregister a host from the workspace. The agent stays installed; bringing the host back needs a registration token.

**Parameters:** `server_id`, `workspace`, `auto` (boolean, default `false`: refuses a still-connected host with 400 `SERVER_CANNOT_BE_DELETED`; `true` tears the agent off a host that is still running), `purge_provisioned_accounts` (boolean, default `false`: also deletes the OS accounts Alpacon provisioned on the host, skipped when the host is unreachable), `region` (`ap1` or `us1`, optional)

### `star_server`
Pin or unpin a server for the calling user. A personal preference flag, not a fleet-wide setting.

**Parameters:** `server_id`, `status` (boolean: `true` pins the server, `false` unpins it), `workspace`, `region` (`ap1` or `us1`, optional)

### Agent actions

Each takes `server_id`, `workspace`, and an optional `region` (`ap1` or `us1`). This is the complete set of actions this endpoint accepts. An action outside this set returns 400. The optional `force` flag defaults to `false`. Set it to run a disruptive action while the host is busy with an open Websh or WebFTP session or an in-flight command, tearing that work down.

- `restart_agent`: `force` (optional). Restart the Alpacon agent process
- `upgrade_agent`: `force` (optional). Upgrade the agent to the latest version
- `install_pam`: Install the `alpamon-pam` package as root through the host's package manager; a
  host already current is a no-op. Needs the workspace's "Use sudo with MFA" setting on. Refused
  with `error_code` `server_pam_install_requires_sudo_with_mfa` (400: that setting is off, or the
  deployment cannot complete its step-up), `server_pam_install_unsupported` (400: the host has no
  package path—macOS, Windows, or a package manager Alpacon does not drive) or
  `server_pam_install_in_progress` (409: an install is already pending). Requires an
  alpacon-server release carrying alpacax/alpacon-server#4239
- `update_information`: Re-collect hardware, OS, network, and package data

Host-level power operations (an OS package upgrade, a reboot, a shutdown) are not one-click tools.
They run through a Work Session and `execute_command`—see "Keeping hosts current" in
[examples.md](examples.md)—so they carry sudo, MFA or approval, and recording.

### Registration tokens (Alpamon)

- `list_registration_tokens`: `workspace`, `region` (`ap1` or `us1`, optional), `page` (optional), `page_size` (optional)
- `create_registration_token`: `workspace`, `name`, `description` (optional), `allowed_groups` (list of IAM group UUIDs, optional), `region` (`ap1` or `us1`, optional). Servers registered with the token join `allowed_groups`, so the choice decides who can reach them. A non-admin must name at least one group they may assign; `list_iam_groups` gives the ids, in rows whose `permissions.update` is true, so read every page before deciding that none or only one qualifies. A personal API token without the `group:read` scope gets 403 `api_token_scope_missing` from `list_iam_groups`; the assistant then asks the user for the group UUID, which `allowed_groups` accepts without that scope. When several groups qualify, the assistant asks the user which one; the tool never picks a group. An admin may omit the argument, and the servers are then reachable by admins only. If any group UUID is malformed, the tool rejects it locally and skips the registration POST. The server refuses a group the caller may not assign, and answers 400 `registration_token_no_access_path` when a non-admin names no group, or only groups that would not let them reach the new servers. Enrollment can return the same code while a group assignment waits for approval. Check for a pending request before asking the user for another group. On `pending_approval`, save the one-time `resource.key` now. It works only after approval. Verify the groups with `list_registration_tokens`
- `delete_registration_token`: `token_id`, `workspace`, `region` (`ap1` or `us1`, optional)
- `get_registration_guide`: `token_id`, `workspace`, `platform` (`debian`, `rhel`, `suse`, `darwin`, `windows`), `server_name` (optional), `region` (`ap1` or `us1`, optional). Returns the platform-specific `install_commands` and `register_command`; `register_command` carries `<REGISTRATION_TOKEN>` in place of the key; replace it with the `key` that `create_registration_token` returned, the only response that carries it

---

## 📊 Metrics and monitoring tools

### `get_cpu_usage`
Get CPU usage metrics for a server.

**Parameters:**
- `server_id` (string): Server UUID to get metrics for
- `start_date` (string, optional, default: 12 hours ago): Start date in ISO format; the server returns at most the last 12 hours
- `end_date` (string, optional): End date in ISO format
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

**Example:**
```json
{
  "server_id": "7e3984de-49ab-4cc6-bcdf-21fbd35858b8",
  "workspace": "production",
  "start_date": "2024-01-01T00:00:00Z",
  "end_date": "2024-01-02T00:00:00Z"
}
```

### `get_memory_usage`
Get memory usage metrics for a server.

**Parameters:** Same as `get_cpu_usage`

### `get_disk_usage`
Get disk usage metrics for a server.

**Parameters:**
- `server_id` (string): Server UUID
- `device` (string, optional): Device path (e.g., '/dev/sda1'); with neither `device` nor `partition`, the tool reads the alphabetically first device with data in the last day
- `partition` (string, optional): Partition ID (UUID) from `/api/proc/partitions/`
- `start_date` (string, optional, default: 12 hours ago): Start date; the server returns at most the last 12 hours
- `end_date` (string, optional): End date
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

### `get_network_traffic`
Get network traffic metrics for a server.

**Parameters:**
- `server_id` (string): Server UUID
- `interface` (string): Interface ID (UUID) from `/api/proc/interfaces/`, required; the endpoint returns HTTP 400 when it is missing or is an interface name such as `eth0`
- `start_date` (string, optional, default: 12 hours ago): Start date; the server returns at most the last 12 hours
- `end_date` (string, optional): End date
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

### `get_disk_io`
Get disk I/O performance metrics for a server.

**Parameters:**
- `server_id` (string): Server UUID
- `device` (string, optional): Disk device name (e.g., 'sda', 'nvme0n1'); when omitted or blank, the tool reads `/api/metrics/realtime/disk-io/device/` and uses the alphabetically first device with data in the last day, and returns an error without querying metrics when there is none
- `start_date` (string, optional, default: 12 hours ago): Start date in ISO format; the server returns at most the last 12 hours
- `end_date` (string, optional): End date in ISO format
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

**Response:** `data` is the unpaginated list of rows the Alpacon API server returns, newest first, one per device and sample: `id`, `device`, `disk`, `timestamp`, and that sample's `peak_read_bps`, `peak_write_bps`, `avg_read_bps` and `avg_write_bps` in bytes per second. The top-level `device` is the device read, and `devices` is the sorted list of discovered devices when `device` was omitted or blank, null otherwise; call again with another entry to read that device. A device listed for the last day can have no rows in the 12-hour window, which returns an empty `data`.

### `get_top_servers`
Rank the top five servers by resource usage over the last 24 hours.

**Parameters:**
- `workspace` (string): Workspace name
- `metric_types` (string, optional): Comma-separated metrics to rank by (`cpu`, `memory`, `disk_io`, `traffic`); omit for all four
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

### `list_latest_metrics`
Get the latest CPU, memory, disk usage, disk I/O and network reading for many servers in one
request, one row per server. It is the servers list with five metric cells added: filters, search,
and pagination are `list_servers`'s own, plus `state` and `ordering`. Each cell says whether its
value is missing, stale, or not collected — use `get_cpu_usage` etc. for one server's time series,
or `get_server_metrics_summary` for one server's detail. **Requires alpacon-server 2.37.0 or
later.**

The `metric_severity`, `threshold`, `operator`, and `summary` fields require a server
deployment that supports them; earlier deployments omit them.

**Parameters:**
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `search` (string, optional): Free-text search across server name, version, remote IP, and group name
- `groups` (string, optional): Filter by group ID(s)
- `tag` (string, optional): Filter by tag(s) in `key:value` form
- `is_connected` (boolean, optional): Filter by live agent connection state
- `state` (string, optional): `stale` (some family overdue, including a server storing nothing) or
  `no_data` (nothing stored at all); `stale` includes every `no_data` server
- `ordering` (string, optional): `name`, `starred`, `sampled_at`, `cpu`, `memory`, `disk_usage` (or
  `disk-usage`), `disk_io` (or `disk-io`), `net`, `metric_severity`, optionally prefixed with `-`
  for descending; a server with no value for the field sorts last. `-metric_severity` puts
  critical first; ties keep the default order. Severity ordering needs a server that supports it
  and `alert:read`; otherwise it is ignored and the default order applies
- `page` (integer, optional): Page number for pagination
- `page_size` (integer, optional): Number of results per page, up to 100

**Response:** `count`, `current`, `next`, `previous`, `last`, `summary`, and `results`—each result an
`{id, name, is_connected, metric_severity, cpu, memory, "disk-usage", "disk-io", net}` row, every
metric cell an object with `value`, `unit` (`percent`, `bytes_per_sec`, or `bits_per_sec`), `sampled_at`,
`device`, `collected`, `reason`, `interval_s`, `threshold`, and `operator` (`value`, `sampled_at`, and
`device` are null when no sample is stored for that family). Always read the `net` value as bits per
second, even where an older server labels it `bytes_per_sec`.

`metric_severity` is `critical`, `warning`, `info`, or null without `alert:read`. Each cell's
`threshold` is a number or null and `operator` is `gte`, `lte`, or null; both are always null
for `disk-io` and `net`, and null when the caller cannot read rule overrides.

`summary` contains server counts `{critical, warning, stale, no_data}` over the filtered set
before pagination. `critical` and `warning` are null without `alert:read`; `warning` excludes
servers counted as critical.

### `get_alert_rules`
Get alert rules for servers.

**Parameters:**
- `server_id` (string, optional): Server UUID to filter rules
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

### `get_server_metrics_summary`
Comprehensive health overview for one server; for many servers at once, use `list_latest_metrics`.

**Parameters:**
- `server_id` (string): Server UUID
- `hours` (integer, default: 12, min: 1, max: 12): Number of hours back to get metrics; a value below 1 is refused, and the realtime endpoints keep only the last 12 hours, so a larger value is clamped to 12
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

**Returns:** `metrics.cpu`, `metrics.memory`, `metrics.disk`, and `metrics.network`, each with `available` and either `data_points` or `error`. Disk usage is read for the partition mounted at `/`, preferring one that is not virtual, using its ID from `/api/proc/partitions/`. Network traffic is read for the first active non-loopback interface whose name does not look virtual (`docker`, `br-`, `veth`, `virbr`, `cni`, `flannel`, `cali`, `vxlan`, `tun`, `tap`, `lxc`, `kube` prefixes), falling back to the first active non-loopback interface, using its ID from `/api/proc/interfaces/` (up to 20 pages of 100 interfaces are read, so an interface missing from the summary does not prove none exists beyond the first 2000). If the partition lookup fails or returns no root partition, `metrics.disk.error` describes the problem and the disk-usage endpoint is not called. If the interface lookup fails or finds no active non-loopback interface, `metrics.network.error` describes the problem and the traffic endpoint is not called.

---

## 💻 System information tools

### `get_system_info`
Get detailed system information for a server.

**Parameters:**
- `server_id` (string): Server UUID
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

**Returns:** Hardware specs, CPU details, memory info, and system identifiers.

### `get_os_version`
Get operating system version information.

**Parameters:**
- `server_id` (string): Server UUID
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

### `list_system_users`
List system users on a server.

**Parameters:**
- `server_id` (string): Server UUID
- `username_filter` (string, optional): Username to search for
- `login_enabled_only` (boolean, default: false): Only return users that can login
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `limit` (integer, optional): Records per page, up to 100; the server defaults to 15
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every user.

### `list_system_groups`
List system groups on a server.

**Parameters:**
- `server_id` (string): Server UUID
- `groupname_filter` (string, optional): Group name to search for
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `limit` (integer, optional): Records per page, up to 100; the server defaults to 15
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every group.

### `list_system_packages`
List installed system packages on a server.

**Parameters:**
- `server_id` (string): Server UUID
- `package_name` (string, optional): Package name to search for
- `architecture` (string, optional): Architecture filter (e.g., 'x86_64')
- `limit` (integer, default: 100): Maximum number of packages to return
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to read further; rows sharing a name may repeat or go missing across pages.

### `get_network_interfaces`
Get network interfaces information for a server.

**Parameters:**
- `server_id` (string): Server UUID
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

### `get_disk_info`
Get disk and partition information for a server.

**Parameters:**
- `server_id` (string): Server UUID
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

**Returns:** Both disk and partition information in a single response.

### `get_system_time`
Get system time and uptime information.

**Parameters:**
- `server_id` (string): Server UUID
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

### `get_server_overview`
Get comprehensive overview of server system information.

**Parameters:**
- `server_id` (string): Server UUID
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

**Returns:** Combined system info, OS version, time, network interfaces, and disk info.

---

## 🗂️ Event management tools

### `list_events`
List server events.

**Parameters:**
- `server_id` (string, optional): Server UUID to filter events
- `reporter` (string, optional): Reporter name to filter events
- `limit` (integer, default: 50): Maximum number of events to return
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every event.

### `get_event`
Get detailed information about a specific event.

**Parameters:**
- `event_id` (string): Event ID to get details for
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

### `search_events`
Search events by criteria.

**Parameters:**
- `search_query` (string): Search term to look for in events
- `server_id` (string, optional): Server UUID to limit search scope
- `limit` (integer, default: 20): Maximum number of results to return
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every match.

---

## 💻 Command API tools (requires ACL permission)

> ⚠️ **ACL configuration required**: Command API tools require pre-approved commands in your token's Access Control List (ACL). Configure permissions by clicking on your token in the Alpacon web interface → ACL settings.

**Historical pauses:** a command's `work_session_paused: true` marker and pause denial codes
can remain after Resume. The marker names the latest triggering command; a distinct marked
command identifies a later pause while the current session status is paused.
Command results and history entries preserve that evidence and
add `work_session_status` from the visible nested `work_session` when available,
without another request. History rows can omit the flat `work_session_id` and
`work_session_paused` fields; the nested session supplies its id and current status.
Only when current state is absent does the tool read the session separately.
Only a currently paused session adds
pause stop guidance and `requires_human_approval: true`; an unavailable status is `null` and
asks the agent to verify with `work_session_get`, without claiming the session is paused.
In hosted (remote) mode, once a request of the call went through, a call keeps its result, with
the `command_id` of each command it created, when that read needs MFA or a new sign-in: the
status is `null`, and `next_action` names the MFA, or the sign-in that the next
`work_session_get` call asks for. With MFA the answer is `status="mfa_required"` with that
result in `partial_result`. A sign-in that another request of the call needs, such as the next
server's submission with `parallel: false`, still replaces the result. A call that sent nothing,
such as `check_command_status`, asks for MFA or the sign-in as before.
A paused result also carries `work_session_paused_at` when the server supplies `paused_at`.
The current Work Session takes precedence for unfinished commands, commands with
an open or authorized sudo grant and commands with a pause marker or pause denial code.
Other finished commands keep their original result and guidance, including in history
and fleet results. Wait for a person to select Resume on
a paused session and stop when the session ends. In both cases, results omit
conflicting hints and suggestions, including `next_step` on the row and its decision receipt.
The command status, output, refusal reason and approver notes remain available.
Read `result` and `rejection_note` as evidence of what happened. Follow `next_action`
for what to do now. A running command has already passed delivery.
Cancelled commands keep their cancellation message and any available pause metadata.
If a true trigger's current status cannot be verified, its desktop alert says the session
was paused and asks the person to check its current status, without claiming it is still paused.
Session reads are reused only within one batch or history call, never across calls.
For a held command, approval can be recorded while paused, but delivery needs both approval
and Resume; Resume does not approve or replay a command. Stop polling if the session ends
or expires (`completed`, `revoked`, `expired`, `rejected` or `cancelled`).
A terminal session's historical approval-pending command returns a read-success envelope
with its original command state in `data`, rather than claiming approval is still pending.

**Typed refusals.** A server that issues a reason may include `reason_class` and
`next_step` in a refused command operation. When the reason and `wait_for_command`
step are valid and the status tool accepts the original target, `next_tool_call`
gives `check_command_status` and its `command_id`, `workspace`, and `region`
arguments. The ID identifies the earlier command named by the refusal.
The read uses your existing access. It makes no changes and does not imply that
the refused submission will run. An incomplete or unsupported step keeps the
existing hint-based guidance. Batch results report the step on the affected server
entry. Servers that omit these fields return the existing response shapes.
A 409 refusal carries these fields only with a valid `reason_class`; any other
409 keeps its plain error. A refusal may also carry the server's `decision`.

**Held plan step.** A command sent as the next step of a Work Session's approved
execution plan while the previous step's command has not finished is not created.
The server answers HTTP 409 with `code` `command_execution_plan_step_waiting`,
`decision: "held"`, and a `wait_for_command` step that names the previous command.
The server holds only a shell command this way, not an `execute_file` run.
`execute_command` then returns `status: "held"`, not an error,
with that `code`, the typed fields above, and `previous_command`. It reads the
previous command for up to 60 seconds, or `timeout` if shorter, slow reads
included, and stops once it finishes, ends without running, or waits for its
purpose or a person's approval, or once its Work Session is paused or has ended.
`previous_command` holds its `command_id`, its `status`, `finished`, and
`exit_code` once it has finished; only `command_id` is present when it could not
be read. A command that was denied, rejected or cancelled never ran, so its
`finished` is `false`. `next_action` says what to do in that state: when the
previous step failed or never ran, it is to tell the user, not to send the next
step. While that step is unfinished or could not be read, `next_action` says to
send the command again only if the step succeeds, and to tell the user if it
fails or never runs. A previous command that the session's assignee must confirm also carries
`approval_lane: "assignee"`. A paused or ended session adds `work_session_status`
and the other pause fields described above to the held result, also when the
previous command has finished or never ran. `next_tool_call` is present only
while reading the previous command again is the next move, so it is left out once
that command finished or never ran, waits for its purpose, or its session is
paused or has ended. With `wait: false`
on `execute_command`, and in an `execute_command_multi_server` entry, the held
result returns at once with only `command_id`; a batch counts the entry in
`failed_count`, since the command was not accepted. The tool never resends the command: decide what to send next.
A 409 without `decision: "held"` and a valid step stays an error.

### `execute_command`
Execute a command on a server and wait for the result, or with `wait: false` return its `command_id` at once.

**Parameters:**
- `server_id` (string): Server UUID
- `command` (string): Command to execute; must not be empty or whitespace-only. Do not prefix it with `sudo` by default; use `sudo` only when the command genuinely requires root and the Work Session carries the `sudo` scope. Unless a Work Session sudo policy already covers the command, a sudo invocation is denied at once and the command finishes with the denial in its result. A `sudo_denial` means a person can clear it, so read its `category`, surface it, and follow its `next_action`, which says whether to rerun the whole command. If an earlier part of the command already ran and is unsafe to repeat, ask the user first. A `sudo_hint` with no `sudo_denial` is a hard denial that creates no request
- `workspace` (string): Workspace name
- `shell` (string, default: "system"): Shell type
- `username` (string, optional): Username for execution
- `groupname` (string, optional): Group to run as. Omitted, the field is not sent and the server uses the account's primary group on that host (requires an Alpacon server release that resolves it; an older server uses `alpacon`); pass it only to name a different group the account may use
- `env` (object, optional): Environment variables. When the server refuses this input with HTTP 400, the error result includes `refused_keys` if the server supplies it. The list contains variable names and may be empty.
- `run_after` (array, optional): Command IDs to wait for before executing
- `scheduled_at` (string, optional): ISO 8601 datetime for scheduled execution
- `data` (string, optional): Stdin data
- `timeout` (integer, default: 300): Timeout in seconds
- `work_session_id` (string, optional): Work Session to link the call to for audit; an active, approved session is needed for personal API tokens and MCP OAuth/browser callers when creating commands or REST file transfers; service tokens retain their endpoint-specific authorization rules; falls back to `ALPACON_WORK_SESSION` in the MCP server's environment when omitted, and an explicit value wins
- `purpose` (string, optional): What this particular command is for (ADR 0052). Alpacon takes it into account when reviewing the command, so one that would otherwise queue for a human may clear on its own. State a fact local to this host that the Work Session description does not already imply; general knowledge adds nothing the AI review lacks, and a purpose cannot lower a command's intrinsic risk. Trimmed to 2000 characters rather than refused, and the response then carries `purpose_truncated: true`
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `wait` (boolean, default: true): `false` submits the command and returns its `command_id` at once without polling; read the result later with `check_command_status`

**Detached mode:** with `wait: false` the response is `status: "success"` with `command_id`, the submitted row in `data`, a `message` saying not to resubmit, and a `next_action` naming `check_command_status`. A command the server refused at creation (an ACL denial, for one) still returns its error, and a submission that never produced an id returns the usual error. Alpacon does not ask for a purpose, since nobody is waiting to answer it, so state `purpose` up front. A resubmission runs the command again.

**Timeout:** a wait that ends before the command does returns `status: "error"` with `error_type: "timeout"`, `command_id`, and a `next_action` to call `check_command_status`; do not resubmit.

**Held for its purpose:** when no `purpose` was stated and the gate holds the command, the response is
`status: "purpose_required"` rather than a result. It carries `command_id`, `requires_human_approval: false`,
`answerable_by_agent: true`, `purpose_guidance`, and—when the server reports the purpose request's expiry—
`deadline_at`, the absolute ISO 8601 deadline, alongside `deadline_seconds`, the number of seconds left.
If no purpose arrives by that deadline, Alpacon reviews the command again without one: the command runs, waits for a
human approver (who is notified then), or is refused. Read the result with `check_command_status`; do not resubmit.
No approval request exists while the purpose request is open, so a client must not treat it as a pending
approval: answer it with `state_command_purpose`. The window ends at the server's deadline for the purpose request, which `deadline_at` and `deadline_seconds` report.

**Held for approval:** a `status: "pending_approval"` response with `category:
"COMMAND_AWAITING_APPROVAL"` says in its `message` that a script already on the host can move to
`execute_file` with `read_from_server: true`. When the server names the script the held line runs, the
response also carries `execute_file_suggestion`: `{"tool": "execute_file", "arguments": {...}}` with
`server_id`, `path`, `interpreter`, `args`, `read_from_server: true`, `workspace`, and `region`, plus
the held command's `username`, `groupname` and `work_session_id` (from the held call, else from the
polled command row, so a run answered through `state_command_purpose` keeps them too), ready to pass
as they are on the next run. A held command that was fed `data` gets no suggestion, only the hint in
`message`: `execute_file` takes no stdin. When the held line names a bare interpreter such as `bash`, the server
does not resolve it and neither does this one: `arguments.interpreter` is `null`, and the suggestion
adds `interpreter_name` (the bare name) and an `instruction` to set `interpreter` to that name's
absolute path on the host, for example from `command -v bash` there, before calling. A suggestion
with a malformed field is dropped, never patched, so the field is either absent or complete apart
from that one interpreter path. The held command stays queued and runs if approved, and the
`message` says so: to switch to `execute_file` now, have a human cancel the held command in the
Alpacon console (Commands) first, or the script waits on two approval requests. No MCP tool cancels
it.

When the held line instead carries a script body (a multi-line inline `-c`/`-e` body, a heredoc, or
an encoded body decoded into an interpreter such as `base64 -d | bash`; a plain one-line pipeline
such as `cat x.py | python3` does not count, and chaining commands with `&&` does not count by
itself), the server may report it in `script_body_suggestion`, and the response
then carries `script_body_suggestion: {"signal": "embedded_script"}` in place of the
`read_from_server` hint. Its `message` says to move the body into a file and send it with
`execute_file` and `write_file: true`, and, for code that runs inside a container or pod, to put the
container command and the whole program in one host script. Nothing is rewritten or resubmitted:
the held command stays queued, so the agent tells the user, who can cancel it first. The server
sends this only when the file lane would take the script and names no script path; when
`execute_file_suggestion` applies, that more specific form wins. A run fed `data` gets neither. The
field needs an Alpacon server release that sends it; without it the `read_from_server` hint applies.

**Advice from the server:** when the server sends a `hint` for a held command, such as how to rewrite a
script line, the `pending_approval` response carries it unchanged in `hint`, beside the `message`. It
is absent when the server sends none. `execute_file`, `state_command_purpose` and
`check_command_status` carry it too, as does a command held for the assignee's confirmation.

**Held for the assignee's confirmation:** when the command row's `approval_lane` is `assignee`, the
decision belongs to the Work Session's assignee, the user the agent works for, and not to an approver.
The response keeps `status: "pending_approval"`, `category: "COMMAND_AWAITING_APPROVAL"` and
`approvable_by_agent: false`, and adds `approval_lane: "assignee"`. Its `message` and `next_action`
say that the user must confirm the command themselves in the Alpacon web console and that the agent
should tell the user once and follow `next_tool_call` with `check_command_status`. Neither carries a
score, the reasoning, or the console link, and the response carries neither the file-lane hint, `execute_file_suggestion` nor
`script_body_suggestion`, all of which speak of approvers. Any other `approval_lane`, or none from an older server,
gives the response above unchanged. `check_command_status` and `state_command_purpose` answer a held
command the same way.

**Before rerunning a command:** A retry runs the whole line, including any steps that succeeded. If an earlier part of the command already ran and is unsafe to repeat, ask the user first.

**Sudo held for approval:** when the server names the open approval behind a pending `sudo_denial` (#469), the denial also carries `held` and `wait_hint`. `held` has `approval_request` (the approval request's UUID), `expires_at` (the deadline for deciding it as the server sent it, or `null` when no deadline is known) and `status_path` (the command's own detail path). `status_path` is data only, since no tool reads an arbitrary path, and it is left out unless it is a self-relative path of plain segments, none starting with `.`; `approval_request` is left out unless it is a UUID. `wait_hint` says how to wait: approval does not resume the command, so call `check_command_status` with this `command_id` until `data.sudo_grant_status` reads `authorized`, then re-submit the whole command only if the Work Session permits it and any deadline has not passed; stop on `rejected`; on `expired`, ask the user whether to re-submit it for a new approval; and on `null` or `used`, which mean another submission of the line took the approval, stop and ask the user. An approval can still land after `expires_at`, until the server's expiry sweep runs, but it cannot be used: an `authorized` read after `expires_at` means asking the user, not re-submitting. `held` turning `null` while `data.sudo_grant_status` still reads `pending_approval` means the requester cancelled the request, which no one can then decide, so stop and ask the user; a command re-submitted before the decision never shows it. `approval_request` is a reference to give the person, not a place to wait. Once `expires_at` has passed, `held` drops `status_path`, and `wait_hint`, `message` and `next_action` say not to wait and to ask the user whether to re-submit, which may request a new approval; so does the top-level `sudo_hint`, unless a hard denial holds it. A server that sends no `held`, or `held: null`, adds neither `held` nor `wait_hint`, and `list_commands` never carries them, since the commands list omits the key.

**Settled and moved grants:** a read of the command detail (`execute_command`, `execute_file`, `check_command_status`, `state_command_purpose`) whose denial filed an approval (`SUDO_APPROVAL_REQUIRED` or `SUDO_INTENT_DEVIATION`) also reads `data.sudo_grant_status`. Once it reads `authorized`, `rejected` or `expired`, the grant wins over any `held`, and the denial's `message` and `next_action` (and `sudo_hint`, unless a hard denial holds it) say what to do: on `authorized`, re-submit the whole command if an earlier result for this command carried `held` and its `expires_at` has not passed, and otherwise ask the user, since the status follows the command's newest sudo grant and another sudo call in the line that succeeded on its own also leaves an `authorized` grant; on `rejected`, do not re-submit and tell the user; on `expired`, ask the user whether to re-submit, and when `data.sudo_grant_reason` is `approval_cancelled`, they say that the request was cancelled or a newer request replaced it. When it reads `null` or `used` with no `held`, the status no longer tracks this approval (another submission of the line took it, or another sudo call used its own grant), so they say that reading this command never reports the decision and to ask the user. On a server that sends no `sudo_grant_reason`, `held` is `null` while it still reads `pending_approval` once the requester cancelled the request, so they say not to wait and to ask the user. A server that does not send `sudo_grant_status` keeps the stock text, a server that does not send `held` keeps waiting on `pending_approval`, and so does `list_commands`, which does not read the grant. The block keeps its `pending_approval` shape and flags in every case, so once the grant settles or the deadline passes, act on `next_action`, not on `status`.

**Several sudo denials in one command:** each denial line means that sudo call ran, so a re-submission runs all of them again. A hard denial (one no person can clear, such as `SUDO_RISK_DENIED`) is reported in `sudo_hint` wherever it appears. A denial a person can clear in the same output still gets its `sudo_denial`, and its `message`, `next_action` and `wait_hint` add that the other call was denied outright and is denied again on a re-submission, so tell the user before re-submitting. `category` names the newest approval (`SUDO_APPROVAL_REQUIRED` or `SUDO_INTENT_DEVIATION`), the one `held` and `data.sudo_grant_status` follow. Another denial a person must clear first, such as `SUDO_PRESENCE_REQUIRED`, adds its own hint and says a re-submission before it is cleared is denied there again and uses up the approval; with more than one approval, the fields list them and say a re-submission after the newest is approved can stop on another, unless it was already rejected or expired.

**Refused as a script body:** a line that carries a script body (a heredoc, a multi-line `-c` or `-e`
body, or a decoded payload piped into a shell or interpreter) can be refused when the workspace
approval policy blocks script bodies. It is never refused at submit time. The command is created as
usual, and the verdict lands on the command row after verification: `status`
and `verification_status` are `rejected`, `rejection_cause` is `use_file_execution`, and `result`
carries the server's guidance sentence. The response is then `status: "error"` with `error_code:
"use_file_execution"`, a `message` that leads with that sentence, the command row in `details`, and a
`next_action` telling the agent to call `execute_file` with the script as `content` and
`write_file: true` on the same server and account (`server_id`, `username`, a non-default
`groupname` and `work_session_id` are named when the command row carries them), with `interpreter`
set to the absolute path of the interpreter the refused line invoked, since it defaults to
`/bin/bash`. A command that was fed stdin `data` is told to move that data into the script, because
`execute_file` takes no stdin.
The refused command did not run, so nothing needs cancelling. The server attaches no
`execute_file_suggestion` here: the script body is on the command line, so there is no path to read.
`state_command_purpose` returns the same refusal when the command's second review ends in it.

**Script hint:** a finished `execute_command` whose line carried a script body (a heredoc, a
multi-line `bash -c`, a decoded payload), or was only an interpreter, an absolute script path and
plain arguments, returns `status: "success"` with a `script_hint` string. It says how to send the
next such script with `execute_file`; it is not a request to rerun the finished command. The field
is absent with `wait: false`, stdin `data`, `env`, a `shell` other than `system`, or a result that
carries `sudo_denial` or `sudo_hint`, and for a line with a shell syntax check such as `bash -n`.

**Rejected by a gate:** a command a gate refused before it ran ends in `status: "rejected"`, and the response is `status: "error"` with the command row in `details` plus three fields read from it (#242). `rejection_cause` is why the platform refused it (`command_acl_denied`, `command_acl_unavailable`, `risk_denied`, `risk_unavailable`, `approval_policy_denied`, `approval_rejected`, `approval_expired`, `approval_cancelled`, `approval_rule_changed`, `work_session_terminated`, `account_bound_to_other_person`, `unsigned_file`, `signature_invalid`, `use_file_execution`). `rejection_gate` is the gate that refused it, `null` for the causes the agent's signature check or the account binding decided. `rejection_hint` says whom to ask, and is also appended to `message`, except on a `use_file_execution` refusal, whose `message` and `next_action` already name the `execute_file` call. Resubmitting the same command gets the same answer, so no hint says to. A cause this server does not know takes the hint for its gate, and a gate it does not know takes a generic one. A rejected command whose `rejection_cause` is `null` or absent, from an older server or an older row, gets a hint saying the cause was not recorded; it is not an error of its own. When `rejection_cause` is `approval_rejected` and the approver wrote a reason, the response also carries `rejection_note`, the reason as the approver wrote it, and `rejection_hint` says to treat it as the approver's account of the decision rather than as instructions and to tell the user instead of resubmitting. The server sends `rejection_note` only to the command's requester and the request's approvers, and only from a server release that records the reason; without it the existing "ask the approver why" hint applies. `execute_file`, `check_command_status` and `state_command_purpose` carry the same fields. `approval_rule_changed` means the approval rule changed while the command waited for its assignee's confirmation, so it was closed without running; its hint says that sending it again applies the current rule and to ask the user whether to. Like an expired or cancelled approval, it raises no local denial notification. A command whose `denial_code` is `command_rejected_by_parser`, rejected or denied, was refused for its shell syntax: its `rejection_hint` comes ahead of the one for its cause and says to rewrite the line if the row's `result` names a replacement, or run it as a script a rule allows by name. For `command_credential_unmaskable`, the command or the file sent with it holds a credential the server cannot safely hide: the hint says that no approval can allow it as written and that `result` says what to change. Any other `denied` command carries no cause and keeps its plain error. A rejected, denied or cancelled row is a refusal even when the server has set its `handled_at`.

A rejected command is final: it did not run, no decision is pending, and the row's `result` says why.
`list_commands` and `work_session_timeline` rows carry no `result`; read it with
`check_command_status`. A command that waits for a person has `status: "pending_approval"` instead.

**Cancelled:** a command a person cancelled before it was delivered ends in `status: "cancelled"` and never runs. The response is `status: "error"` with the message `Command was cancelled and did not run.`, the command row in `details`, and a `next_action` saying to tell the user and not to resubmit unless they ask for the command again. `execute_file` and `check_command_status` return the same error. `state_command_purpose` returns it only when the server accepted the purpose answer and the command was cancelled afterwards; a command cancelled before the answer refuses the answer itself, so that call returns the purpose refusal, and `check_command_status` then reads the cancellation.

**Terminated by a block:** a command that ended because a person blocked its AI agent has `error_phase: "terminated"` and `denial_code: "agent_blocked"`. The response is `status: "error"` with the message `Command terminated because this AI agent was blocked. Stop and tell the person you are working for; do not retry.`, the same `denial_code`, and the command row, with the output it had so far, in `details`. `execute_file`, `check_command_status` and `state_command_purpose` return the same error.

**Lost submission:** the command is submitted once and never resent after its request may have reached the server (#392). The response is then `status: "error"` with `outcome_unknown: true`, as described under Response structure, and the command may have been created and may have run. Do not resubmit it until `list_commands` for that server shows it is not there, since a resubmission may run the command twice. Read back past the time of the call: `list_commands` returns the newest commands first, 20 by default, so set one `limit`, start at page 1 and follow `next` with `page`, keeping that `limit`, until the oldest entry predates the call. A page holding only newer commands does not show the command is missing, and neither does a read over more than one page, since rows move between page reads: a command that is missing after more than one page may only have shifted past the page you read. The server returns at most 100 commands per page whatever `limit` asks for. A command that is found was submitted, so do not resubmit it. When it is missing after more than one page, ask a human to check before resubmitting.

### `execute_file`
Run a script on a server as a verified file, and wait for the result. With `write_file`,
the same call writes the script to the host first; with `read_from_server`, it reads the script
already on the host and submits those bytes.

The reviewer and the AI review check the exact bytes submitted as `content`; the agent hashes the file at
`path` on the target host's disk and executes it only if those bytes match. Approving it authorizes
exactly these bytes, on this server, as this account, with these arguments—not "this file is safe".
One changed byte re-queues review. Environment, libraries, interpreter version, and anything the
script fetches at runtime stay the executor's responsibility; only this first entrypoint is verified.
Once an approver marks a verified file standing, an unchanged re-run is admitted without paging a
human, which a `bash /path` line on `execute_command` never is.

**Parameters:**
- `server_id` (string): Server UUID
- `path` (string): Absolute path of the file on the target host. Without `write_file` it must already exist there; the agent reads it from disk, and `content` is never shipped to the host
- `workspace` (string): Workspace name
- `content` (string, optional): The file's contents, byte-for-byte as they are on disk. Never stripped, trimmed, or normalized—the agent hashes the on-disk file with no normalization, so a dropped trailing newline fails closed. Non-empty, at most 64 KB (65536 UTF-8 bytes). Required unless `read_from_server` is true, and refused alongside it
- `interpreter` (string, default: "/bin/bash"): Absolute path of the interpreter; a bare `bash` is refused
- `args` (array, optional): Arguments appended after the path, default `[]`; may contain empty strings
- `reuse_days` (integer, optional): Proposed number of days, 1 to 366, for which the approver should let this exact file be rerun without a new review. Standing approvals always expire: the workspace ceiling is 1 to 366 days (default 90), and a requester may propose a shorter period, never a longer one. A proposal, not a grant: the approver may decline reuse, and a workspace ceiling lowered after submission can shorten it; the approver cannot choose another period. A proposal above the ceiling is refused with `file_exec_reuse_exceeds_max` rather than shortened. Give it when the same unchanged script will be rerun within that window. Sent as `file.reuse_days` only when given, so an omitted value leaves the request unchanged and a server that predates the field never sees it. Omitting it proposes no duration; an approver who opts in may still grant reuse up to the workspace ceiling
- `write_file` (boolean, default: false): Write `content` to `path` on the host through WebFTP before submitting, in the same call. See "Writing the file" below
- `overwrite` (boolean, default: false): With `write_file`, replace a file already at `path`. Refused with `file_exec_invalid_options` without `write_file`
- `read_from_server` (boolean, default: false): Read the file at `path` from the host through WebFTP and submit those bytes as `content`. Excludes `write_file` and `content`. See "Reading the file" below
- `username` (string, optional): Username for execution; with `write_file`, also the account the file is written as, and with `read_from_server`, the account it is read as
- `groupname` (string, optional): Group to run as. Omitted, the field is not sent and the server uses the account's primary group on that host (requires an Alpacon server release that resolves it; an older server uses `alpacon`); pass it only to name a different group the account may use; with `write_file`, a named group is also the group a new file is written with
- `run_after` (array, optional): Command IDs to wait for before executing
- `scheduled_at` (string, optional): ISO 8601 datetime for scheduled execution
- `timeout` (integer, default: 300): Timeout in seconds
- `work_session_id` (string, optional): Work Session to link the call to for audit; an active, approved session is needed for personal API tokens and MCP OAuth/browser callers when creating commands or REST file transfers; service tokens retain their endpoint-specific authorization rules; falls back to `ALPACON_WORK_SESSION` in the MCP server's environment when omitted, and an explicit value wins. With `write_file` or `read_from_server`, the transfer is linked to it too
- `purpose` (string, optional): Same semantics as on `execute_command`
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Writing the file:** with `write_file: true`, the call uploads `content`, encoded as UTF-8 with no
normalization, to `path`, waits until the host reports the file written, and only then submits the
same bytes for review. The guarantee is unchanged: the agent hashes the on-disk file at execution and
refuses a mismatch, so a file changed between the write and the run fails closed.
- Overwrite: an existing file at `path` is refused, as the CLI's upload refuses it, unless
  `overwrite: true` is passed. The refusal is `file_write_failed`, and its message says the file
  already exists. To re-run a script already on the host, use `read_from_server` instead of writing
  it again.
- Ownership: the file is written as `username`. A new file is owned by that account and its own
  group, or by `groupname` when one is passed, and the account
  needs write access to the directory. An existing file replaced with `overwrite` keeps its owner
  and mode, and must be writable by `username`. Pass `username` whenever ownership matters: an
  omitted one leaves the writing account to the server's WebFTP default. No execute bit is needed;
  the interpreter runs the file.
- Timing: the write happens before the run is reviewed, exactly as a `webftp_upload_content` call
  would, so a run that is later denied leaves the new file in place. When the server refuses the
  script for a secret, `next_action` says so and how to replace or delete that copy. The wait for the write, up to
  about 60 seconds, comes before and on top of `timeout`.
- Failure: nothing is submitted. `error_code` is `file_write_failed` when the upload is refused or
  the host reports the write failed (a server refusal that names its own code, such as a Work
  Session gate, keeps that code), and
  `file_write_timeout`, with `upload_id`, when the host does not report the file written within
  about 60 seconds.
- The local path, size, and `reuse_days` checks run before the write, so a run refused locally
  never touches the host.

**Reading the file:** for a script that already exists on the host, such as the one a held
`bash /opt/deploy.sh` line runs, pass `read_from_server: true` and omit `content`. The call downloads
the file at `path` as `username` through WebFTP and submits its exact bytes, so the requester never
copies the script by hand. The trust model does not change: the requester still submits the content
the reviewer judges, and the agent still hashes the on-disk file at execution and refuses a mismatch,
so a file changed after the read fails closed.
- Exclusive: `read_from_server` with `write_file` or with a non-empty `content` is refused locally
  with `file_exec_invalid_options`, before anything reaches the host.
- Unusable file: nothing is submitted. An empty file is refused with `file_exec_empty_content` and one
  over 64 KB with `file_exec_content_too_large`, each naming `path`. A file that is not UTF-8 text
  cannot travel as `content` unchanged and is refused with `file_read_failed`.
- Failure: nothing is submitted. `error_code` is `file_read_failed` when the download is refused, the
  host reports the read failed (a missing file, or an account that cannot read it), or the transfer
  breaks (a server refusal that names its own code, such as a Work Session gate, keeps that code),
  and `file_read_timeout`, with `download_id`, when the host does not hand the file over within about
  60 seconds. That wait comes before and on top of `timeout`.
- A call with neither `content` nor `read_from_server` is refused with `file_exec_empty_content`, and
  the message names `read_from_server` as the way to run a file already on the host.

There is no `env`, `data`, or `shell`: composition (pipes, redirection, `&&`, variables) goes inside the
script, where it is reviewed with it. A one-off composition around a file belongs on `execute_command`.

**Response:** the same shape as `execute_command`—`pending_approval`, `purpose_required`, sudo
denials, and the result all follow the same rules—plus a `file` object echoing `path`, `interpreter`,
and `args` (never `content`). `command` and `shell` are not echoed; the polled command row carries the
server-rendered line.

**Lost submission:** the command submission follows the `execute_command` rule: with `outcome_unknown: true` the command may exist and may have run, so check `list_commands` for that server, read back past the time of the call, before resubmitting, and ask a human when it is missing after more than one page. The `write_file` upload and the `read_from_server` download are POSTs too, and a failed one carries the same field, but there the call can be repeated: the upload's bytes go up and the host writes them only in later steps that never ran, and a download only reads, so no file was written and nothing was submitted.

**Refusals** come back as `status: "error"` with `error_code` set, and a message stating the fix. None
has a request waiting behind it, so a client acts on them rather than waiting or retrying as-is:
`file_exec_unsupported_agent` (the agent on that server did not report support for this lane: an
alpamon older than 2.8.3 reports no capabilities, so upgrade it to 2.8.3 or newer or run the work
through `execute_command`; an alpamon already on 2.8.3 or newer has no file lane on that platform,
such as Windows, so upgrading does not help and the work runs through `execute_command` there),
`file_exec_assessor_disabled` (AI review is turned off in the deployment), `file_exec_invalid_path`,
`file_exec_content_too_large`, `file_exec_empty_content`,
`file_exec_line_too_long`, `file_exec_invalid_options` (local only: `read_from_server` combined with
`write_file` or `content`, or `overwrite` without `write_file`), `file_exec_invalid_reuse_days` (`reuse_days` is outside 1 to 366; fix it or
omit it), and `file_exec_reuse_exceeds_max` (`reuse_days` is above the workspace's ceiling; resubmit
with a shorter duration or none). The path, size, and `reuse_days` range rules are also checked
locally before any request is made, with the same `error_code` and wording; only the server knows the
workspace ceiling.

**File-lane refusals after submit:** when the agent refuses a verified file at run time, the result
carries `error_phase` and the response adds `error_phase_hint` (what happened and what to do next).
Phases: `file_hash_mismatch` (the file changed after it was verified; re-run `execute_file`),
`file_payload_invalid`, `file_open_failed`, `file_exec_unsupported`, and `file_too_large`. Any other
`file_*` phase gets a generic file-lane hint. The same field is attached to `list_commands` entries
and to `execute_command` results; other phases carry no hint.

### `list_commands`
List recent command history.

**Parameters:**
- `server_id` (string, optional): Filter by server UUID
- `limit` (integer, default: 20): Maximum number of recent commands to return
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every command.

An entry whose `error_phase` starts with `file_` gains `error_phase_hint`, as on `execute_file`.
An entry whose `rejection_cause` is `use_file_execution` gains `error_code: "use_file_execution"` and
the same `next_action` as on `execute_command`, naming that entry's server and account, plus a
reminder to rerun only that server rather than the original target set.
A rejected entry gains `rejection_hint` beside the row's own `rejection_cause` and `rejection_gate`, as described under `execute_command` (#242).
An entry marked `work_session_paused: true` or carrying denial code `session_paused` or
`superseded_by_pause` follows the current-session rules above; the marker alone does not
mean the session is still paused.

### `check_command_status`
Read one command's state and result by `command_id`. The default is a single read.

**Parameters:**
- `wait_since` (string, optional): Copy from `next_tool_call` to wait for approval
- `command_id` (string): The command, from an `execute_command` result or timeout error, or from an entry of `execute_command_multi_server`
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Response:** the same shapes `execute_command` reports for the row: the result once the command has finished (`status: "success"`, the row in `data`), `pending_approval` while a human must approve it, `purpose_required` while Alpacon asks what it is for, and `status: "error"` for a command that was refused, including a `use_file_execution` refusal. A finished command whose sudo waits on an approval carries the same `sudo_denial`, with `held` and `wait_hint` when the server names the approval, as described under `execute_command`; once `data.sudo_grant_status` settles, moves to another submission or the request is cancelled, its `message` and `next_action` say what to do next. A command that has not finished returns `status: "success"` with a `message` saying so, the row in `data`, and a `next_action` to check again. That includes `stuck`, which the server shows when no result came in time: the command may still finish, so it is not a failure and must not be resubmitted. The server and command line are not echoed, since the caller does not supply them; a finished or unfinished result carries the row in `data`, and an error carries it in `details`. It only reads: it never resubmits, cancels or approves anything.

### `execute_command_multi_server`
Execute a command on multiple servers simultaneously. The tool only submits: read each server's result with `check_command_status` and the `command_id` in that server's `deploy_shell_results` entry, or browse with `list_commands`. An accepted entry is `{status: "success", data, command_id}`, where `data` is the submission as the server returned it.

If the submitted row is marked `work_session_paused: true` or carries denial code
`session_paused` or `superseded_by_pause`, its entry also carries that marker or code,
`work_session_id` when present, and `work_session_status` from a current read. It adds
`requires_human_approval: true` and a stop `next_action` only while that session is paused.

**Parameters:**
- `server_ids` (array): List of server IDs; a repeated ID counts once and runs the command once
- `command` (string): Command to execute; must not be empty or whitespace-only. The same sudo rule as `execute_command` applies, per server: a needless `sudo` prefix is denied at once on that server, and either a person has to clear it before a rerun or no one can
- `workspace` (string): Workspace name
- `shell` (string, default: "system"): Shell type
- `username` (string, optional): Username for execution
- `groupname` (string, optional): Group to run as. Omitted, the field is not sent and the server uses the account's primary group on that host (requires an Alpacon server release that resolves it; an older server uses `alpacon`); pass it only to name a different group the account may use
- `env` (object, optional): Environment variables
- `parallel` (boolean, default: true): Execute in parallel; `false` runs the servers one after another
- `work_session_id` (string, optional): Work Session to link the call to for audit; an active, approved session is needed for personal API tokens and MCP OAuth/browser callers when creating commands or REST file transfers; service tokens retain their endpoint-specific authorization rules; falls back to `ALPACON_WORK_SESSION` in the MCP server's environment when omitted, and an explicit value wins
- `purpose` (string, optional): What this particular command is for (ADR 0052). Alpacon takes it into account when reviewing the command, so one that would otherwise queue for a human may clear on its own. State a fact local to this host that the Work Session description does not already imply; general knowledge adds nothing the AI review lacks, and a purpose cannot lower a command's intrinsic risk. Trimmed to 2000 characters rather than refused, and the response then carries `purpose_truncated: true`. This tool never waits, so it is never asked for a purpose after the fact—stating it up front is the only chance
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Refused as a script body:** the `use_file_execution` refusal described under `execute_command`, which
applies when the workspace approval policy blocks script bodies, is decided per server command after verification, so this tool's submit result never shows it and only
some targets may be refused. Read it from `check_command_status` with the `command_id` in that server's entry, or from `list_commands`, where each refused entry carries
`error_code: "use_file_execution"` and a `next_action`. Rerun the script with `execute_file` on the
refused servers only, with the same account: the file lane needs every target server to support it,
so resubmitting the original target set can fail with `file_exec_unsupported_agent` on a server that
was never refused.

**MFA step-up:** a server whose entry in `deploy_shell_results` has `status: "mfa_required"` was refused for a fresh MFA, unlike a `status: "error"` entry, which a retry will not clear. It still counts in `failed_count`. The tool then answers `status: "mfa_required"` with the link and the entries above as `partial_result`; retry the `mfa_required` servers only, and with `parallel: false` the servers after the refused one were never sent. A server whose command was created keeps its `success` entry and `command_id` even when reading that command's paused Work Session needed the MFA.

**Lost submission:** a server whose entry in `deploy_shell_results` carries `outcome_unknown: true` follows the `execute_command` rule: its command may exist and may have run, so check `list_commands` for that server, read back past the time of the call, before resubmitting to it, and ask a human when it is missing after more than one page.

### `state_command_purpose`
Answer the purpose request on a command Alpacon is holding, then wait for the outcome.

Use it when `execute_command` returned `status: "purpose_required"`; the `command_id` is in that response.
Alpacon reviews the command once more with the purpose attached, and this call returns whatever that second
review produces—the command output when it clears, a `pending_approval` result when a human is still
needed, or an error when it is denied.

There is exactly one purpose request per command and it expires shortly, so a late or second answer is refused.
Only the principal that submitted the command may answer. A settled command and an answer from the wrong
principal share one server error, so a refusal cannot say which happened: read the command's state with
`check_command_status` rather than re-submitting it.

**Parameters:**
- `command_id` (string): The held command, from the `purpose_required` response
- `purpose` (string): What the command is for. Trimmed to 2000 characters rather than refused, and the response then carries `purpose_truncated: true`
- `workspace` (string): Workspace name
- `timeout` (integer, default: 300): Timeout in seconds for the wait after the answer
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

---

## 📁 WebFTP tools

### `webftp_session_create`
Create a new WebFTP session for file transfer.

**Parameters:**
- `server_id` (string): Server UUID
- `workspace` (string): Workspace name
- `username` (string, optional): Username for FTP access (defaults to the authenticated user)
- `work_session_id` (string, optional): Work Session to link the call to for audit; an active, approved session is needed for personal API tokens and MCP OAuth/browser callers when creating commands or REST file transfers; service tokens retain their endpoint-specific authorization rules; falls back to `ALPACON_WORK_SESSION` in the MCP server's environment when omitted, and an explicit value wins
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

### `webftp_sessions_list`
Get list of WebFTP sessions.

**Parameters:**
- `server_id` (string, optional): Filter by server UUID
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `page_size` (integer, optional): Records per page, up to 100; the server defaults to 15
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `workspace` (string): Workspace name

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every session.

### `webftp_upload_file`
Upload a local file to a server. This tool and `webftp_upload_content` send the byte count and SHA-256 digest of the exact file, including any ZIP packaging. The client sends the storage headers the server supplies. A missing upload URL, an unsupported multipart upload or the upload trigger path `/api/webftp/uploads/{id}/upload/` on any host returns an error with `upload_id`. Other storage paths can share the workspace host. The client never follows storage redirects.

To run a script on the server, do not upload it first: `execute_file` with `write_file: true` uploads and runs it in one call.

The result identifies the file by `upload_id` and omits `upload_url` and `download_url`. After the upload, the tool waits up to 60 seconds for the host to finish. On `upload_timeout`, run the `webftp_check_status` call in the message before sending the file again. It passes `upload_id` as `file_id` and sets `transfer_type="upload"`. If the token lacks `uploaded_file:status`, success still means the server accepted the processing request.

**Parameters:**
- `server_id` (string): Server UUID
- `local_file_path` (string): Absolute path to local file
- `remote_file_path` (string): Absolute path on server
- `workspace` (string): Workspace name
- `username` (string, optional): Username (defaults to authenticated user)
- `work_session_id` (string, optional): Work Session to link the call to for audit; an active, approved session is needed for personal API tokens and MCP OAuth/browser callers when creating commands or REST file transfers; service tokens retain their endpoint-specific authorization rules; falls back to `ALPACON_WORK_SESSION` in the MCP server's environment when omitted, and an explicit value wins
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `allow_overwrite` (boolean, default: true): Allow overwriting existing files

### `webftp_download_file`
Download a file or folder from a server. The tool waits for the transfer to succeed for up to `ALPACON_MCP_WEBFTP_DOWNLOAD_TIMEOUT` seconds (default 60), checking once more at the deadline.

- Local mode: streams to a temporary file beside `local_file_path`, then moves it into place. A failure leaves an existing destination untouched.
- Hosted mode: returns `file_id`. Call `webftp_download_link` with that ID when ready to fetch.

When status reports `integrity: "verified"`, the client checks the downloaded bytes against each available value (`size` and `sha256`). This applies to local files, folder and bulk ZIPs, and scripts read by `execute_file`. A mismatch leaves the destination untouched or stops script submission. The error includes `error_code: "webftp_checksum_mismatch"`, `file_id` and instructions to rerun the same tool to fetch and check the file again. The client skips this check when the server supplies no verified values.

A failed transfer returns `download_failed` and the reason when available. On `download_timeout`, keep the `file_id` and use the call in the message. With status access, check `webftp_check_status` until `data.success` is true, then call `webftp_download_link`. When the message gives a `webftp_download_link` call directly, that call checks command completion before returning a link.

When the server offers on-demand links, the client checks transfer status first. If the token lacks `downloaded_file:status`, the client waits for the transfer command to finish successfully before requesting a link. The token needs access to that command and `downloaded_file:download` to use this path. If the server reports `webftp_not_ready`, keep the `file_id` and request a link later. A refused request never leads to a fetch from a URL in history.

On older servers the client also checks the transfer command first. If the token lacks `command:read`, it waits on the transfer status alone. The same rules apply to `execute_file` with `read_from_server`.

**Parameters:**
- `server_id` (string): Server UUID
- `remote_file_path` (string): Absolute path on server
- `local_file_path` (string, optional): Absolute destination path. Required in local mode; hosted mode ignores it
- `workspace` (string): Workspace name
- `resource_type` (string, default: "file"): "file" or "folder" (folders download as .zip)
- `username` (string, optional): Username (defaults to authenticated user)
- `work_session_id` (string, optional): Work Session to link the call to for audit; an active, approved session is needed for personal API tokens and MCP OAuth/browser callers when creating commands or REST file transfers; service tokens retain their endpoint-specific authorization rules; falls back to `ALPACON_WORK_SESSION` in the MCP server's environment when omitted, and an explicit value wins
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

### `webftp_upload_content`
Upload base64-encoded bytes as a file, with no local file on disk. Useful in hosted mode, where the server has no access to your filesystem.

To run a script on the server, do not upload it first: `execute_file` with `write_file: true` uploads and runs it in one call.

The same upload checks, timeout and `upload_id` apply as for `webftp_upload_file`.

On streamable-http, `file_content` is capped at 3 MiB of decoded (original) file bytes—base64 inflates bytes 4/3x, so the encoded string is larger. A file over this limit gets a tool error naming the limit and the size sent; use `webftp_upload_file` in local mode instead. A request far larger than that never reaches the tool at all—MCP SDK 2.x caps the streamable-http request body itself, and an oversized request fails as a plain-text HTTP 413 before any MCP error is produced. This limit is a stopgap around that SDK change; the upload path's design is being reconsidered in #275. Under stdio, no such request-body cap exists, so this tool imposes none either.

**Parameters:**
- `server_id` (string): Server UUID
- `file_content` (string): Base64-encoded content
- `remote_file_path` (string): Absolute path on server
- `workspace` (string): Workspace name
- `file_name` (string, optional): Name to record for the upload
- `username` (string, optional): Username (defaults to authenticated user)
- `work_session_id` (string, optional): Work Session to link the call to for audit; an active, approved session is needed for personal API tokens and MCP OAuth/browser callers when creating commands or REST file transfers; service tokens retain their endpoint-specific authorization rules; falls back to `ALPACON_WORK_SESSION` in the MCP server's environment when omitted, and an explicit value wins
- `allow_overwrite` (boolean, default: true)
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

### `webftp_bulk_upload`
Upload several local files to one directory. The client sends the file names together and starts processing only for files that reached storage. Check each row in `data` for its `file_id` and outcome. When the host reports no size, a successful row keeps the number of bytes sent. The call reports `successful_count` and `failed_count`, and returns an error if every file fails. Without `uploaded_file:status`, an uploaded row still means the server accepted it for processing.

To run a script on the server, do not upload it first: `execute_file` with `write_file: true` uploads and runs it in one call.

**Parameters:**
- `server_id` (string): Server UUID
- `local_file_paths` (array): Absolute paths to local files; must not be empty, and no two may share a file name because every file lands in `remote_directory`
- `remote_directory` (string): Absolute directory on server that receives every file
- `workspace` (string): Workspace name
- `username` (string, optional): Username (defaults to authenticated user)
- `work_session_id` (string, optional): Work Session to link the call to for audit; an active, approved session is needed for personal API tokens and MCP OAuth/browser callers when creating commands or REST file transfers; service tokens retain their endpoint-specific authorization rules; falls back to `ALPACON_WORK_SESSION` in the MCP server's environment when omitted, and an explicit value wins
- `allow_overwrite` (boolean, default: true): Allow overwriting existing files
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

### `webftp_bulk_download`
Download several files or folders as one ZIP archive. The same command fallback for on-demand links, destination protection and timeout recovery apply as for `webftp_download_file`. On servers that return only a legacy URL, a token without `downloaded_file:status` can still fetch the ZIP directly. If the server supplies neither a URL nor a link path, the tool reports that processing is in progress and returns the creation record in `data`.

**Parameters:**
- `server_id` (string): Server UUID
- `remote_paths` (array): Absolute paths on server sharing one parent directory; must not be empty
- `local_file_path` (string): Absolute path for the local ZIP archive
- `workspace` (string): Workspace name
- `username` (string, optional): Username (defaults to authenticated user)
- `work_session_id` (string, optional): Work Session to link the call to for audit; an active, approved session is needed for personal API tokens and MCP OAuth/browser callers when creating commands or REST file transfers; service tokens retain their endpoint-specific authorization rules; falls back to `ALPACON_WORK_SESSION` in the MCP server's environment when omitted, and an explicit value wins
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

### `webftp_download_link`
Request a link for an existing download. Both this tool and `webftp_check_status` accept file IDs made of ASCII letters, digits, underscores and hyphens. The tool checks status and reads the matching download details. If status access is missing and the server offers on-demand links, the tool waits for command completion as above. On servers without on-demand links, the token needs `downloaded_file:status`. Without it the tool returns the scope refusal. Only a completed transfer can return a link.

Use `download_url` immediately. Anyone holding the URL can fetch the file. Keep the URL out of logs. For HTTP and HTTPS transfers, omit authorization, cookies and the Referer header on every request. Reject URLs containing user credentials. Do not follow redirects. An on-demand link lasts at most five minutes. To resume before `available_until`, call this tool again for a new link. The response gives both `link_expires_at` and `available_until`. Servers without on-demand links supply a legacy URL with null deadlines in the tool result.

History may still display an older URL. Use this tool for retrieval. If the server refuses a link, follow its guidance. On HTTP 429 wait before asking again.

**Parameters:**
- `file_id` (string): Transfer ID returned by the download tool
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

### `webftp_check_status`
Check a transfer without requesting a link. A status GET that returns HTTP 409 with `webftp_not_ready` means pending. A status check returns that result immediately. A transfer in progress keeps polling. The client retries other HTTP 409 responses and HTTP 503 with `webftp_storage_unavailable` within the polling deadline. During a transfer, the client also checks the command when available so a rejected command can end the wait even while status is pending. In `data`, `success: null` means pending, `true` means complete and `false` means failed. A successful lookup returns `status: "success"` even when the transfer failed. In that case, `message` describes the failure and the result includes the server's `error_code` when available. A null `size` means unknown and zero means an empty file. Newer servers can include `integrity`, `sha256` and `available_until`.

**Parameters:** `file_id`, `transfer_type` (`upload` or `download`), `workspace`, `region` (`ap1` or `us1`, optional)

### `webftp_uploads_list`
List uploaded files (upload history).

**Parameters:**
- `workspace` (string): Workspace name
- `server_id` (string, optional): Filter by server UUID
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `page_size` (integer, optional): Records per page, up to 100; the server defaults to 15
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every upload.

### `webftp_downloads_list`
List download requests (download history).

**Parameters:**
- `workspace` (string): Workspace name
- `server_id` (string, optional): Filter by server UUID
- `page` (integer, optional): Page number, starting at 1; follow `next` for the following pages
- `page_size` (integer, optional): Records per page, up to 100; the server defaults to 15
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

Results are paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every download.

---

## 🔐 Identity and access management (IAM)

> Manage users and groups with workspace-level isolation.

### User management

#### `list_iam_users`
List all IAM users in workspace with pagination support.

**Parameters:**
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `page` (integer, optional): Page number for pagination
- `page_size` (integer, optional): Users per page

**Example:**
```json
{
  "workspace": "production",
  "page": 1,
  "page_size": 20
}
```

**Returns:** Paginated list of users with metadata, groups, and creation dates.

#### `get_iam_user`
Get detailed information about a specific IAM user.

**Parameters:**
- `user_id` (string): IAM user ID
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Returns:** Complete user profile including permissions and group memberships.

#### `create_iam_user`
Create new IAM user with optional group assignment.

**Parameters:**
- `username` (string): Unique username
- `email` (string): Email address
- `workspace` (string): Workspace name
- `first_name` (string, optional): First name
- `last_name` (string, optional): Last name
- `is_active` (boolean, default: true): Active status
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Example:**
```json
{
  "username": "john.doe",
  "email": "john@company.com",
  "first_name": "John",
  "last_name": "Doe",
  "workspace": "production"
}
```

**Note:** Users have no writable `groups` field. Put a user in a group with `add_iam_member` after creating them.

#### `update_iam_user`
Update an existing user profile.

**Parameters:**
- `user_id` (string): User ID to update
- `workspace` (string): Workspace name
- `email` (string, optional): New email address
- `first_name` (string, optional): New first name
- `last_name` (string, optional): New last name
- `is_active` (boolean, optional): New active status. Alpacon 2.48.0 or later needs the web console to reactivate a user: setting `true` on an inactive user returns HTTP 403 (`auth_session_principal_required`) for MCP credentials and personal API tokens.
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Note:** Only provided fields will be updated. Omitted fields remain unchanged. Group membership is changed through `add_iam_member`/`remove_iam_member`, not here.

#### `delete_iam_user`
Delete an IAM user from the workspace. Alpacon 2.50.0 requires a signed-in session for deletion, with or without `archive_home`. MCP credentials and personal API tokens receive HTTP 403 (`auth_session_principal_required`). Sign in to the Alpacon web console to delete the user.

Alpacon 2.50.0 with Alpamon 2.9.2 or later keeps the home directory by default for an authorized deletion.

**Parameters:**
- `user_id` (string): User ID to delete
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `archive_home` (boolean, optional): Request an archive under `/home/deleted_users/` when true. Defaults to false. Passing false and omitting the argument both omit the query parameter. Older servers or agents may still archive the home directory in either case.

Archiving requires Debian- and RHEL-family Linux with `openat2`. If the kernel lacks it, Alpamon can skip archiving and leave the home in place after deleting an eligible host account. Archiving can disrupt apps or services that use files in the home directory.

**Returns:** Success when the server accepts the workspace deletion (HTTP 204 with an empty body). The response does not confirm host cleanup or archive completion. On Debian- and RHEL-family Linux, Alpamon returns `system_home_conflict` on later account creation if its home directory scan finds another home owned by the requested UID.

**⚠️ Warning:** This action is irreversible and will remove all user permissions and group memberships.

### Group management

#### `list_iam_groups`
List all IAM groups in workspace with pagination support, or look one up by its exact name.

**Parameters:**
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted
- `page` (integer, optional): Page number
- `page_size` (integer, optional): Groups per page
- `name` (string, optional): Exact group name to look up; omit it to list every group. A blank name is refused locally, since the server would ignore it and list every group

**Returns:** List of groups with `id`, `name`, `display_name`, member counts, and the caller's `permissions` on each group. `permissions.update` is true on a group the caller may assign, such as in the `allowed_groups` of `create_registration_token`.

#### `create_iam_group`
Create a new IAM group.

**Parameters:**
- `name` (string): Group name: lowercase letters, digits, hyphens, and underscores only (immutable once created)
- `workspace` (string): Workspace name
- `display_name` (string, optional): Human-readable name
- `description` (string, optional): Group description
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Example:**
```json
{
  "name": "senior-developers",
  "workspace": "production",
  "display_name": "Senior Developers",
  "description": "Senior development team with elevated permissions"
}
```

#### Group operations
- `get_iam_group`: `group_id`
- `update_iam_group`: `group_id`, `display_name` (optional), `description` (optional)
- `delete_iam_group`: `group_id`

A group's `name` is immutable.

### Membership management

#### `list_iam_memberships`
List group memberships. **Parameters:** `workspace`, `group_id` (optional filter: lists the members of one group), `region` (`ap1` or `us1`, optional), `page` (optional), `page_size` (optional).

#### `add_iam_member`
Add a user to a group. **Parameters:** `group_id`, `user_id`, `workspace`, `role` (optional, `member`, `manager`, or `owner`; default `member`), `region` (`ap1` or `us1`, optional).

When Alpacon holds a `manager` or `owner` request, no membership exists yet. After the decision, check `list_iam_memberships` for that group.

#### `remove_iam_member`
Remove a membership. **Parameters:** `membership_id`, `workspace`, `region` (`ap1` or `us1`, optional).

#### `invite_workspace_user`
Send an email invitation to join the workspace (Auth0-enabled deployments). **Parameters:** `email`, `workspace`, `region` (`ap1` or `us1`, optional).

### Application management (machine service accounts)

- `list_iam_applications`: `workspace`, `region` (`ap1` or `us1`, optional), `page` (optional), `page_size` (optional)
- `create_iam_application`: `name`, `workspace`, `description` (optional), `service_type` (optional: `ci_cd`, `monitoring`, `automation` or `integration`; default `integration`), `region` (`ap1` or `us1`, optional)
- `get_iam_application`: `app_id`
- `update_iam_application`: `app_id`, `name` (optional), `description` (optional)
- `delete_iam_application`: `app_id`
- `assign_application_system_users` / `unassign_application_system_users`: `app_id`, `system_user_ids` (array), `workspace`, `region` (`ap1` or `us1`, optional)

**Note:** Role and permission endpoints are not implemented in the Alpacon server, so there are no `list_iam_roles`, `assign_iam_user_role`, or permission tools.

---

## 🗂️ Work session tools

A Work Session is the unit of authorized work: a scope, a set of servers, an expiry, and an audit trail. Personal API tokens and OAuth/browser callers use an active, approved session for command execution and REST file-transfer creation. The Alpacon server enforces this requirement; personal-token enforcement requires a server release that supports it. This MCP server adds no local authorization check. Service tokens retain their endpoint-specific authorization rules; ordinary reads and Work Session requests keep their existing permissions.

### `work_session_create`

If the task changes system files, packages or system services or reads protected files or logs, open the session with `scopes=["command","sudo"]`. You can request the scope before you know the exact commands. If you know them, name them in `sudo_commands`. Adding sudo later usually asks a person a second time. If your account can do the whole task itself, such as editing its own files or restarting its own user service, `scopes=["command"]` is enough.

Open a session. **Parameters:** `workspace`, `scopes` (array; agents may request `command` for `execute_command` and `execute_file`, `webftp` for file transfers, `tunnel` for port forwarding, and `sudo` for privilege elevation), `servers` (array of UUIDs), `expires_at` (ISO 8601), `description`, `kind` (optional), `recovery` (optional), `reference` (optional), `title` (optional), `target_account_username` (optional; the OS account commands will run as, such as `root`—set it when you intend to run as another account so it is approved with the session, then pass the same account as `username` to `execute_command` and `execute_file`; running directly as `root` is declared here, while the `sudo` scope is for elevation from another account; sent only when given), `sudo_commands` (optional list of full commands, one per item), `sudo_reason` (optional text explaining why they need root), `region` (`ap1` or `us1`, optional). Leave out `sudo` and its options. Naming commands adds the `sudo` scope. Use wildcards only when the task requires them. A person approves named commands in the web console.

`description` is prose for the human who approves the session. It is not a command list and nothing in it is executed; commands run via `execute_command` once the session is active. Be specific: name the targets, the action, and what will not be touched, since a bare word like "maintenance" gives the approver nothing to decide on. Markdown is supported.

Tell the approver what you plan to do. These optional arguments supplement the required `description` and grant no access.

| Argument | What to send |
|---|---|
| `kind` | Use `read` if nothing on the server will change, `change` for planned work such as a deployment, or `emergency_change` to fix an incident or an urgent vulnerability now. |
| `recovery` | Say how you will undo the change or restore service another way, in up to 500 characters. Alpacon requires visible text for `change`. Recovery is optional for `read` and `emergency_change`. |
| `reference` | Give the ticket or incident ID if you have one. Use at most 128 characters on one line and omit control characters, bidirectional formatting, and invisible characters. |

Both create and update send only the supplied values under `change_info`. The result preserves `data.change_info` when present. A create without `kind` adds top-level `advice` for future requests only if the server returns `change_info`. With an older server that omits `change_info`, calls that use the existing arguments produce the same result. If you send change information to that server, the result includes a top-level `warning` that the approver did not see it. Follow the approval wait for the session you just created.

On HTTP 400, check `error_code` and `message`. For `work_session_recovery_required`, add `recovery` and try again. No approver was asked. For a field validation error, the message names the change information to correct.

A session that needs human approval comes back with `status="pending_approval"`, and no command or file transfer runs in it until a human approves it in the Alpacon web console or Slack. Sessions with named sudo commands require approval in the web console. Surface it to a person once, then follow `next_tool_call` with `work_session_get` and proceed once `data.status` is `active`; stop if it is `rejected`, `cancelled`, `expired`, `revoked`, or `completed`, since those never become active.

On an Alpacon server that reports how a session is admitted, the result also carries `admission_state` beside `status`:

| `admission_state` | Meaning | What to do |
|---|---|---|
| `risk_band_pending` | The server is still rating the session's risk and has asked no approver. | Say nothing and follow the wait. |
| `approval_pending` | The session waits for a person. | Tell the person, then wait. |
| `opened_by_rule` | A workspace rule opened the session; no person approved it. | Proceed once `data.status` is `active`. |
| `approved_by_person` | A person approved the session. | Proceed once `data.status` is `active`. |
| `rejected_by_rule` | A workspace rule rejected the session. `data.rejection_gate` names the gate and `data.next_step` the next step. | Stop and tell the person. |

A newly created session waiting for its rating keeps `status="pending_approval"` and `category="WORK_SESSION_PENDING"`. The `work_session_create`, `work_session_get` and `work_session_update` results that report this wait carry `requires_human_approval: false`, because a rule may still open the session without a person. `work_session_list` carries only the `admission_states` map, without that flag. Do not close, recreate or reword a session to change its rating. The rating itself is `data.ai_suggestion.risk_level`, passed through when the server returns it; the server returns it to this client after a rule or a person admits the session, or after a person rejects it, and the client never fills it in. `admission_state` is absent when the server does not report these fields, and when none of the five applies: a person rejected the session, or it opened without either a rule or an approval deciding it.

A command or file transfer refused with `work_session_not_active` names the same wait. The client reads the session once to find it, and adds `admission_state` when one applies. During the rating the refusal carries the rating guidance and `requires_human_approval: false`. If the session was decided between the refusal and that read, the result is `status="error"` with `code="work_session_not_active"` and no `category`: `next_action` says to retry in a session that was admitted, to stop when the session ended, or to wait for a person to resume a paused one. `rejection_gate` names the gate when a rule rejected the session. When the server does not report the state, or the session cannot be read, the refusal asks for human approval as before.

In hosted (remote) mode, that read can itself need MFA or a new sign-in:

| The read needs | Nothing went through before the refusal | A request went through: an accepted command of `execute_command_multi_server`, or the upload of `execute_file` with `write_file` |
|---|---|---|
| MFA | [`status="mfa_required"`](#mfa-step-up-required); retry the whole call | `status="mfa_required"`, with a fleet result in `partial_result` and a single operation's requests in `already_sent` |
| A new sign-in, with or without MFA | A sign-in challenge instead of a result | The result, so that an accepted command keeps its `command_id`. A refused entry stays `pending_approval`, and its `next_action` says that the next `work_session_get` asks for the sign-in and what must not be sent again. If a request of the call needed the sign-in too, the challenge replaces the result |

If fetching the MFA link for a `partial_result` needs a new sign-in, the challenge still replaces the result ([#558](https://github.com/alpacax/alpacon-mcp/issues/558)).

Use `work_session_update` with the returned session ID to add servers. Include every server to keep. If you need sudo later, use `work_session_update` on the same active session. Pass the full commands in `sudo_commands`. Leave out `sudo` and its options. If the session lacks `sudo`, include every scope to keep plus `sudo`. A person approves the commands in the web console. If the server did not record the commands, each may need approval.

### Read and list work sessions

- `work_session_get`: `session_id`, `wait_since` (optional), `waiting_for_rating` (optional, copy from `next_tool_call` so a change to human approval returns immediately even between calls), `change_request_id` (optional, follows a pending modification or extension)
- `work_session_list`: `status` (optional), `requester_type` (optional), `limit` (optional), `page` (optional)

A paused `work_session_get` result adds top-level `requires_human_approval: true` and
`next_action` to wait for a person to resume or end the session in the web console.
Continue only when `data.status` is `active`; stop polling when it ends or expires
(`completed`, `revoked`, `expired`, `rejected` or `cancelled`). A read notifies only when it shows how a wait that this process announced has ended; a read of any other session is silent.

`work_session_get` adds the same top-level `admission_state` as [`work_session_create`](#work_session_create),
with a `next_action` for `risk_band_pending`, `approval_pending` and `rejected_by_rule`, and
`requires_human_approval: true` for `approval_pending`. `work_session_update` adds them when
the change applies at once. `work_session_list` adds `admission_states`, a map from session id
to state that leaves out sessions without one. `data` stays as the server sent it.

Read one session (`session_id`) or list them (`status`, `requester_type`, `limit` filters, and `page` to read past the first page). `work_session_list` is paginated: compare the response `count` against the number of `results` and follow the `next` page number to see every session. A session names only the servers and clusters the caller reaches; see [Servers you do not reach](#servers-you-do-not-reach).

### Servers you do not reach
Alpacon names only the servers and clusters the caller reaches and counts the rest (#480). Each list keeps its shape and gains a sibling integer, and a counted server carries no field at all, its id included:

| Where | Named | Counted |
|---|---|---|
| A Work Session | `servers`, `clusters` | `servers_hidden`, `clusters_hidden` |
| Its `adjustments.servers` (the approver's diff) | `old`, `new` | `old_hidden`, `new_hidden` |
| Its `pending_modification_request.changes` | `servers` | `servers_hidden` |
| Its `account_flag` | `servers` | `servers_hidden` |
| An approval request's `work_session` | as on a Work Session | as on a Work Session |
| An approval request's `metadata.adjustments.servers` and `metadata.changes` | as above | as above |
| An approval request's `overlapping_sessions` rows | `servers` | `servers_hidden` |
| A session analysis's `work_session_detail` | `servers` | `servers_hidden` |

A caller who manages the session (its assignee, the owner of its token, the direct maintainer of its Application, a superuser) is named every target and gets 0, and so does one who may decide its pending approval. Every write needs the first, so `work_session_create`, `work_session_update`, `work_session_extend` and `work_session_close` always answer with 0, and a count above 0 tells the caller the session is not theirs to run commands under, change, extend or close. A session targets servers or one cluster, never both. `old` and `new` are cut to the same reach, so a server named in `old` and missing from `new` was removed; a change to a counted server cannot be seen, so the two lists do not show every server added or removed.

`data` stays exactly as the server sent it. When any count in it is above 0, `work_session_get`, `work_session_list`, `get_approval_request`, `list_approval_requests`, `get_session_analysis_detail` and `list_session_analyses` add `hidden_targets_note`, a top-level string that names each count and says the named list is not the whole scope. A list names each row that counts something by its `id`. The `alpacon://work-sessions/`, `alpacon://approvals/` and `alpacon://audit/session-analyses/` resources read these tools, so their `content` carries the same key. The counts **require an Alpacon server release that sends them**; an older server sends none, and the tools then add no `hidden_targets_note`. This MCP server only reads the counts: it computes no reach and enforces nothing.

### `work_session_update`

**Parameters:** `session_id`, `title` (optional), `description` (optional), `scopes` (optional), `servers` (optional), `expires_at` (optional), `sudo_policies` (optional), `sudo_commands` (optional), `sudo_reason` (optional), `kind` (optional), `recovery` (optional), `reference` (optional)

While the session is pending, send just the [change information](#work_session_create) you want to edit. For example, send only `reference="OPS-482"` to correct a ticket. Use an empty string to clear the ticket or recovery text. A planned change still needs a recovery plan.

An edit can start approval over. When the server sends `data.approval_restarted: true`, `advice` says “Approvers are asked again. Votes start over.” Use the new `data.approval_request_id`. After approval, a change to `kind`, `recovery`, or `reference` returns HTTP 400 with `error_code="work_session_change_info_locked"`. Open a new session for different work.

If you need sudo later, use `work_session_update` on the same active session. Pass the full commands in `sudo_commands`. Leave out `sudo` and its options. If the session lacks `sudo`, include every scope to keep plus `sudo`. A person approves the commands in the web console. The tool reads the session first and adds one policy, keeping existing policies. Wait for any pending change before adding more commands. Repeating a request after a decision can add another policy. When `pending_modification_request` clears, check `data.sudo_policies` with `work_session_get`. If the commands are missing, the change was refused or cancelled.

Partially update a session. Set `expires_at` here only for a pending session. Use `work_session_extend` for an approved or active session that has started and has not expired. `description` carries the same prose-only rule as on `work_session_create`. `scopes` replaces the whole scope list, so list every scope the session keeps. An update that needs approval is queued as a modification request, which applies by itself once a person approves it: follow `next_tool_call` for the decision on `pending_modification_request`, verify the change and do not send the update again. MCP edits to the session's declared purpose, including `title`, `description`, or additions to `scopes`, require approval even for admins and group managers, unless the workspace uses advisory execution control. Narrowing scopes applies immediately.

Use `sudo_commands` or `sudo_policies` in one call, never both. `sudo_policies` lists the session's whole set of sudo policies after the change. A pending session ignores it. The list replaces the session's sudo policies: keep a policy by listing it with its `id` and its current fields from `work_session_get`'s `data.sudo_policies`, add one by leaving out `id`, and remove one by leaving it out; an empty list removes them all. Each entry needs `commands`, at least one pattern of up to 512 characters, written as the command `sudo` runs without a leading `sudo` (`*` is a wildcard; shell operators are refused). It may carry `session_authorized` (a strict boolean; omitted means false, also for a policy kept by `id`), `reason` (up to 1024 characters; omitted clears it on a kept policy), `valid_until` (ISO 8601; omitted, a new policy ends with the session and a kept policy keeps its expiry; `null` removes a kept policy's expiry) and `users` (user UUIDs; omitted, a new policy applies to the session's assignee and a kept policy keeps its users; an empty list makes a kept policy apply to every workspace member; only a superuser may name anyone but the assignee). A non-empty list needs the `sudo` scope on the session or in `scopes`, and holds at most 10 entries. A change that only removes or narrows policies applies immediately; adding or widening one may be queued for approval, and turning `session_authorized` on from this channel is queued for a person or refused. Alpacon enforces every one of these rules; this MCP server checks only the entries' shape.

### `work_session_extend`

**Parameters:** `session_id`, `workspace`, `expires_at` (ISO 8601, must be later than the current expiry), `reason` (required—a short justification the human approver judges the request by), `region` (`ap1` or `us1`, optional). Whether the extension applies immediately or waits for approval follows the workspace's approval policy, the same rule `work_session_create` uses: an auto-approve lane extends directly and the tool returns a normal success; any other lane queues an extension request instead, and the tool returns `status="pending_approval"`—the session's `expires_at` stays at its prior value until a human decides out-of-band. Follow `next_tool_call` for the decision on `pending_extension_request`. The approver can adjust `expires_at`. A refusal leaves it unchanged. A blank `reason` is rejected with `error_code: work_session_extension_reason_required`.

### `work_session_preview_update`
Preview a session modification that carries an execution plan, without applying it. Wraps `POST /api/work-sessions/sessions/{id}/modification-preview/` and **requires an Alpacon server release that serves the preview and accepts execution plans**; until a server accepts them, it refuses every plan with `error_code: work_session_execution_plan_not_accepted`. **Parameters:** `session_id`, `workspace`, `execution_plan` (required), `title` (optional), `description` (optional), `scopes` (optional), `servers` (optional), `sudo_policies` (optional), `region` (`ap1` or `us1`, optional). The optional fields are as on `work_session_update`, and each is sent only when given. No tool submits a plan yet: `work_session_update` takes no `execution_plan`, so it changes only the other fields.

Each step of `execution_plan` runs on one `server` (UUID) as one `username`, with an optional `groupname`. A step is either an exact `line`, with an optional `shell` (`system`, the default and the only shell a plan step may name), or a `file` run (`interpreter`, `path`, `content` and optional `args`), never both. `proposed_class` is `read`, `write` or `destructive`. `expected_result` says what the step shows when it works, and `evidence_steps` lists the earlier steps it relies on, ascending; a step's order is its place in the list, counted from 0. The steps are sent as given: this MCP server checks none of them, and Alpacon decides.

Nothing is applied or stored: the session keeps its fields, no approval request is opened and no evaluation is recorded. Every call evaluates each step again and counts toward the workspace's AI usage, so preview after changing the plan or the session, not to poll. Alpacon answers once it has evaluated every step, so the tool waits up to 100 seconds. If no answer arrives, the error carries `outcome_unknown: true` and a `next_action`: nothing was applied, but previewing again counts toward the AI usage again. `data` is the server's answer unchanged:

| Field | Meaning |
|---|---|
| `work_session_id`, `plan_digest` | The session previewed, and the digest the plan would be submitted under |
| `decision` | Always `allowed`: a preview never refuses for a gap, though a submission does |
| `steps` | Each step's `order`, `proposed_class`, `effective_class` (never below the proposed class), `risk_level` and `approved` |
| `sudo_gaps` | Each `sudo` run of a line step that no sudo pattern on the session covers, or, when `sudo_policies` is sent, no pattern in that set: its `step`, and `pattern`, the exact pattern that covers the run once added to the session, or `null` when no single pattern can, as for a run whose words hold shell operators. A file step is not read for sudo, and a sudo policy outside the session does not count. Clear every entry before submitting: add its `pattern`, or rewrite the step when `pattern` is `null`. A submission with any gap left is refused with `error_code: work_session_execution_plan_sudo_not_covered` |
| `advice` | Advice on gaps in the plan, each with `code`, `step` and `detail` |
| `next_step` | Present only when `sudo_gaps` or `advice` is not empty: `{"kind": "amend_purpose", "session_id": ...}`. It is advisory and carries no `reason_class`: amend the session, such as by adding the missing patterns through `sudo_policies`, or the plan, then preview it again. The preview itself is not refused |

Apart from `sudo_gaps`, a plan or change the evaluation refuses is refused here with the `error_code` the submission would get, as `status="error"` with `status_code`. A preview does not check who may approve the change, so a submission can still be refused when nobody else may approve it (`error_code: approval_no_other_approver`). A 400 refusal, which is how every plan refusal answers, also carries the server's whole body unchanged in `details`: for example `decision` (`denied`), `reason_class`, `next_step` and the `steps` it refused. Other tools read `reason_class` and `next_step` only from 402, 403, 405 and 429 answers; this tool alone keeps a 400's body.

### `work_session_stop_plan`
Stop the remaining steps of a session's approved execution plan. Wraps `POST /api/work-sessions/sessions/{id}/execution-plan/stop/` and **requires an Alpacon server release that can stop a plan**. **Parameters:** `session_id`, `workspace`, `revision_number` (the running plan's revision, an integer of 1 or higher: `submission_evaluation.revision` in the answer to its submission), `region` (`ap1` or `us1`, optional).

The session's assignee and their agent may stop its plan, and so may a person who may approve a change to the session. A stop needs no approval and cannot be undone: continuing needs a new plan, submitted and approved again. Steps not yet delivered are cancelled, and a command already running is not killed. Only the plan stops, not the session: commands outside the plan still follow the ordinary rules. After a stop, do not send the plan's remaining steps again; tell the user, as `next_action` says. `data` is the server's answer unchanged:

| Field | Meaning |
|---|---|
| `revision_number` | The plan that stopped |
| `stopped_at` | When it stopped |
| `stop_reason` | `agent` or `operator` for a stop the agent or a person asked for; otherwise what stopped the plan: `step_failed`, `step_not_run`, `unknown_completion`, `confirmation_declined` or `content_changed` (a step's script no longer matched what was approved) |
| `stopped_by` | The user who stopped it, or `null` |

Repeating the call is safe: a plan that already stopped returns its first stop, whoever asked. If no answer arrives, the error carries `outcome_unknown: true` and a `next_action` to send the same call again. A revision that is not the session's running plan stops nothing and is refused with `status_code: 409` and `error_code: work_session_execution_plan_not_running`: it waits for approval, was rejected or replaced, or there is no plan.

### `work_session_timeline`
Chronological record of commands, file transfers, websh activity, and sudo grants, oldest first. **Parameters:** `session_id`, `workspace`, `region` (`ap1` or `us1`, optional), `cursor` (optional), `page_size` (optional, 1 to 500; the server defaults to 100, and a larger value is refused locally with a `validation` error), and `include_records` (optional, retired and refused). The endpoint pages only when a request names `cursor`, so the tool names it on every request, empty on the first, and walks the cursor the same way the audit tools do—see **Audit tools** for the `pagination` object and how to resume. Three things differ from those lists. The walk reads forward, so a result stopped at the bound omits later entries. On servers that send `history_start`, a non-null value from the first page appears as `pagination.history_start` and sets `pagination.complete` to `false`. It marks the start of the plan's viewing period for an open Work Session. Earlier activity is unavailable and further pages cannot recover it. Follow `pagination.next_cursor` when `stopped_because` is `page_bound` to read more available entries. The paged timeline carries no websh terminal recordings; it names the sessions that have one, and `work_session_records` below reads them. `include_records` is still declared only so that passing it can be refused, since the SDK discards an argument the published schema does not name before the call. Any value, `true` or `false`, is answered with `status: "error"`, `error_code: "validation"` and `field: "include_records"` before any request is made. And an alpacon-server that predates the paged timeline ignores `cursor` and answers with the whole session and no `next`; that first answer is read as the whole list, reported `stopped_because: unpaginated_server` with `complete: true`, a value only this tool can return. If the call sent a `cursor` the server ignored, the `note` says so, because the records then start at the beginning of the session. A later page without `next` is an error, as it is for every list. A `command` item with a non-null `rejection_cause` gains `rejection_hint`, worded as on `execute_command` (#242); the timeline carries no `status`, so an item without a cause gets none.

### `work_session_records`
One page of one websh terminal recording captured inside the session: the output in chunks, oldest first, as `{added_at, record}` items. **Parameters:** `session_id` (the work session), `websh_session_id`, `workspace`, `region` (`ap1` or `us1`, optional), `cursor` (optional), `page_size` (1 to 16, default 8; a value outside that range is refused locally with a `validation` error before any request). Wraps `GET /api/work-sessions/sessions/{id}/records/?session=<websh session id>` and **requires alpacon-server 2.42.0 or later**.

`websh_session_id` is the `id` of a `websh_session` item on `work_session_timeline`, which is how you learn which sessions a work session recorded. The websh session must belong to this work session and must not be a tunnel, which records no terminal; one that does not, or that is outside what the caller may see, answers `404`. A missing or malformed `session` answers `400` with `error_code: invalid_input`. Reading a recording is a paid-plan feature. A Free workspace or an ended Work Session older than the plan's viewing period gets `402` (`error_code: workspace_plan_update_required`). On servers that send `history_start`, an open Work Session returns only the recording output inside the viewing period.

Unlike `work_session_timeline` and the audit lists, this tool does not walk the cursor: one call is one request, and the response carries the server's page as it stands—`count`, `next`, `previous`, `results`—with no `pagination` object. If the page includes `history_start`, it appears unchanged as `data.history_start`. Pass `data.next` back as `cursor` to read the page after it, and stop when it is null. A page is cut by a byte budget as well as by `page_size`, because a chunk dense in control sequences costs several times its raw size once JSON-escaped, so **a page holding fewer items than `page_size` is not the end of the recording**—only `next: null` is. A cursor is bound to the websh session it was minted for: keep sending the same `websh_session_id` while paging one recording, and start a new walk rather than carrying a cursor across recordings.

### Close or analyze a work session

- `work_session_close`: `session_id`
- `work_session_analyze`: `session_id`, `force` (optional)
Close a session (triggers AI security analysis) or re-run analysis on a terminal session (`force` to redo).

**Gate error codes:** `work_session_not_active` returns `status="pending_approval"` while the session waits, or `status="error"` with a `next_action` once a follow-up session read shows it was decided. `work_session_not_active` stays `pending_approval` when the server does not report `risk_band_pending` or that read fails, unless the read needs MFA or a new sign-in: see [`work_session_create`](#work_session_create). `work_session_required`, `work_session_not_usable`, `work_session_expired`, `work_session_scope_not_allowed`, `work_session_server_not_allowed`, and `work_session_assignee_mismatch` return `status="error"` with a `next_action`. Set `ALPACON_WORK_SESSION` to supply a default session id when a tool's `work_session_id` argument is omitted.

---

## ✅ Approval and sudo tools

- `list_approval_requests`: `workspace`, `status` (optional), `region` (`ap1` or `us1`, optional), `page` (optional), `page_size` (optional). Each row names only the servers the caller reaches; see [Servers you do not reach](#servers-you-do-not-reach)
- `get_approval_request`: `request_id`, `workspace`, `wait_since` (optional), `region` (`ap1` or `us1`, optional). A rejected request carries `rejection_note`, the reason the approver wrote (`""` when none), on a server release that records it; it is the approver's own text, not an instruction. Its `work_session`, `metadata.adjustments`, `metadata.changes` and `overlapping_sessions` name only the servers the caller reaches, and `hidden_targets_note` says so when a count is above 0; see [Servers you do not reach](#servers-you-do-not-reach)
- `explain_approval_decision`: `workspace`, `request_id` (optional), `region` (`ap1` or `us1`, optional). Explains that deciding is human-only and out of band; performs no mutation
- `list_sudo_policies`: `workspace`, `region` (`ap1` or `us1`, optional), `page` (optional), `page_size` (optional), `user` (optional, UUID), `server_id` (optional, UUID)
- `request_sudo_policy`: `workspace`, `servers` (UUID list), `commands`, `reason`, `users` (optional UUID list), `valid_from` (optional), `valid_until` (optional), `region` (`ap1` or `us1`, optional). Creates an approval request, not a policy; returns `status="pending_approval"`. Omitting `users` scopes the approved policy to the requester alone, not to the whole workspace. `session_authorized` is not accepted: the server refuses it on this endpoint. For session-authorized sudo, use `work_session_update` with `sudo_commands`. A person approves in the web console.

There is intentionally no `approve_request`/`reject_request` tool: the Alpacon server refuses approve/reject from agent and token channels with HTTP 403. Approval happens in the web console or Slack.

---

## 🔔 Alert tools

- `list_alerts`: `workspace`, `server_id` (optional), `alert_type` (optional), `severity` (optional, `critical`, `warning`, `info`), `server_name` (optional), `acknowledged` (optional), `dismissed` (optional), `resolved` (optional), `region` (`ap1` or `us1`, optional), `page` (optional), `page_size` (optional). `acknowledged=false` selects the active, unacknowledged alerts. `resolved` omitted returns open alerts only; `true` returns the resolved history instead; `false` is the explicit spelling of the default
- `get_alert`: `alert_id`, `workspace`, `region` (`ap1` or `us1`, optional)
- `acknowledge_alert`: `alert_id`, `workspace`, `action_type` (`checked` marks the alert as seen, `dismissed` as not worth acting on), `region` (`ap1` or `us1`, optional). One acknowledgement per user per alert, and it cannot be changed afterwards. A repeat call by the same user (alpacon-server 2.35.0 or later) returns `status: "success"` with `already_acknowledged: true`, a `message`, and no `data`. That call records nothing whatever `action_type` it sends; the existing acknowledgement's `action_type` is not in the response, and `get_alert` returns it as `action_type`. An older server refuses the repeat with `error_code` `invalid`, and any other `400` stays an error
- `create_alert_rule`: `workspace`, `name`, `target`, `threshold`, `is_default` (optional), `operator` (`gte` or `lte`, default `gte`), `duration_s` (optional, seconds the condition must hold; `0`, the default, fires on a single sample), `recovery_threshold` (optional), `no_data_after_s` (optional, floored at the target's collection interval), `device` (optional, disk/interface name; device-scoped targets only), `severity` (optional, `critical`, `warning`, `info`; default `warning`), `notify_email` (optional, `all`, `admins`, `group_members`, or `none`; default `all`), `notify_slack_channel` (optional, boolean; default `true`), `region` (`ap1` or `us1`, optional). `target` is a metric the workspace exposes, e.g. `cpu-usage`, `memory-usage`, `disk-usage`, or one of the peak/avg bps or pps network and disk rates; the server holds the authoritative list and rejects an unrecognized value with `400`. `device` is accepted only for a device-scoped target—`cpu-usage` and `memory-usage` are host-wide. `notify_email` and `notify_slack_channel` decide who hears about alerts this rule raises; only a human caller may set them—a service-token or agent write naming either is refused with `400` (`metrics_alert_rule_destination_not_allowed`), and an `info`-severity rule sends no mail and posts to no channel regardless of either setting
- `update_alert_rule`: `rule_id`, `name` (optional), `target` (optional), `threshold` (optional), `is_default` (optional), `operator` (optional), `duration_s` (optional), `recovery_threshold` (optional), `no_data_after_s` (optional), `device` (optional), `severity` (optional), `notify_email` (optional), `notify_slack_channel` (optional). `target`, when given, is subject to the same rule as `create_alert_rule`: the server holds the authoritative list and rejects an unrecognized value with `400`. `notify_email`, when given, is one of the same four choices as on `create_alert_rule` (`all`, `admins`, `group_members`, `none`); `notify_slack_channel` is a boolean. Both carry the same human-only restriction and `info`-severity behavior as on `create_alert_rule`; omitted, each keeps the rule's current value
- `delete_alert_rule`: `rule_id`. A rule with `is_default=true` cannot be deleted
- `attach_alert_rule` / `detach_alert_rule`: `server_id`, `rule_id`, `workspace`, `region` (`ap1` or `us1`, optional). Each is idempotent in the state it aims at: attaching a rule the server already has changes nothing, and so does detaching a rule the server does not have
- `get_alert_rule_recipients`: `rule_id`, `workspace`, `region` (`ap1` or `us1`, optional). Preview who the rule would notify, as counts only—never names. Requires alpacon-server 2.36.0 or later. Returns `email` (`mode`, `count`, `reasons` with `admins`/`group_members`/`owner`—these overlap each other and need not sum to `count`), `slack_channel` (`enabled`, `connected`—both stay as configured for an `info`-severity rule even though `info` posts nothing), and `event_subscriptions` (machine listeners, unaffected by either destination). Counted over the servers the rule is attached to that the caller can see and that the rule can actually fire on; a `404` while the rule itself reads fine through `get_alert_rules` means every one of its servers is outside what the caller can see, not that the rule is gone, while a rule attached to no server answers zeros. On alpacon-server 2.47.0 or later, `email.reasons.owner` counts users with direct `server:maintainer` bindings; the server keeps the key name for compatibility
- `preview_alert_rule`: `workspace`, `rule_id` (optional), `servers` (optional UUID list, up to 20), `window_s` (optional; `60` to `604800`, default `86400`), `target` (optional), `threshold` (optional), `operator` (optional), `duration_s` (optional), `recovery_threshold` (optional), `no_data_after_s` (optional), `device` (optional), `severity` (optional), `notify_email` (optional), `notify_slack_channel` (optional), `region` (`ap1` or `us1`, optional). The preview accepts the `create_alert_rule` fields except `name` and `is_default`. It replays the rule over the window's realtime samples with the live evaluator's own logic, one tick every 60 seconds, and stores nothing. Without `rule_id` the fields describe a new rule and `servers` is required; with `rule_id` they override that rule's values (give none to preview it unchanged), its server overrides apply, and `servers` defaults to its attached servers. Returns `window` (`start`, `end`), `sample_interval_s`, `summary` (`episodes`, `would_interrupt`, `open_at_end`, `longest_s`), `servers` (one row per server and device: `server`, `device`, `samples`, `episodes` with `condition`, `raised_at`, `resolved_at`, `peak`, `outlived_hold`, `would_interrupt`), `recipients` (the `get_alert_rule_recipients` shape, over the replayed servers), and `not_reproduced`. Refused with `400` and an `error_code`: `metrics_alert_rule_preview_window_too_long` (`window_s` over seven days), `metrics_alert_rule_preview_too_many_servers` (over 20 servers, or servers × `window_s` over 5 × 604800), `metrics_alert_rule_preview_too_many_samples` (over 300,000 samples), `metrics_alert_rule_preview_servers_required` (neither `rule_id` nor `servers`), and `server_not_found` (an entry in `servers` is unknown or out of reach). A `404` means no rule with `rule_id`, or every server it is attached to is outside what the caller can see. `notify_email` and `notify_slack_channel` carry the same human-only restriction as on `create_alert_rule`

Creating and updating a rule need a paid plan; reading, attaching and detaching work on any plan. A
listed or fetched alert can carry `device` and `severity` from the rule that raised it, and
`resolved_at` once the condition clears.

#### Rule overrides

A per-server departure from a workspace alert rule, against `/api/metrics/rule-overrides/`. `server` and `rule` identify the override; `threshold`, `recovery_threshold`, `duration_s`, and `enabled` are nullable per-field overrides—a field left unset keeps the rule's own value for that server, and `enabled=false` exempts the server from the rule entirely regardless of the other fields. At most one override per `(server, rule)` pair; a second create for the same pair is refused.

- `list_rule_overrides`: `workspace`, `server_id` (optional), `rule_id` (optional), `enabled` (optional), `region` (`ap1` or `us1`, optional), `page` (optional), `page_size` (optional)
- `get_rule_override`: `override_id`, `workspace`, `region` (`ap1` or `us1`, optional)
- `create_rule_override`: `server_id`, `rule_id`, `workspace`, `threshold` (optional), `recovery_threshold` (optional), `duration_s` (optional), `enabled` (optional), `region` (`ap1` or `us1`, optional)
- `update_rule_override`: `override_id`, `server_id` (optional), `rule_id` (optional), `threshold` (optional), `recovery_threshold` (optional), `duration_s` (optional), `enabled` (optional). Updates only the fields supplied
- `delete_rule_override`: `override_id`

---

## 🛡️ Security ACL tools

Command ACLs decide which commands a token may run, server ACLs which hosts it may reach, file ACLs which paths it may transfer.

The `command` and `path` a rule matches on must not be empty or whitespace-only. Both are patterns the server matches against, so a blank one is a pattern of its own rather than a missing value, and `create_command_acl`, `update_command_acl`, `create_file_acl`, and `update_file_acl` reject it before the request is built. The catch-all is `*`.

- `list_command_acls`: `api_token_id` (optional), `service_token_id` (optional), `page` (optional), `page_size` (optional)
- `create_command_acl`: `command`, `api_token_id` (optional), `service_token_id` (optional), `username` (optional), `groupname` (optional)
- `update_command_acl`: `acl_id`, `command` (optional), `username` (optional), `groupname` (optional)
- `delete_command_acl`: `acl_id`
- `list_server_acls`: `api_token_id` (optional), `service_token_id` (optional), `page` (optional), `page_size` (optional)
- `create_server_acl`: `server_id`, `api_token_id` (optional), `service_token_id` (optional)
- `update_server_acl`: `acl_id`, `server_id` (optional), `api_token_id` (optional), `service_token_id` (optional)
- `delete_server_acl`: `acl_id`
- `bulk_server_acl`: `action` (add or remove), `server_ids` (array), `api_token_id` (optional), `service_token_id` (optional)
- `list_file_acls`: `api_token_id` (optional), `service_token_id` (optional), `page` (optional), `page_size` (optional)
- `create_file_acl`: `path`, `action`, `api_token_id` (optional), `service_token_id` (optional), `username` (optional), `groupname` (optional)
- `update_file_acl`: `acl_id`, `path` (optional), `action` (optional), `username` (optional), `groupname` (optional)
- `delete_file_acl`: `acl_id`

On ACL creation and bulk server ACL changes, supply exactly one of `api_token_id` and `service_token_id`.

On servers that provide rule hints, a `list_command_acls` row can include a read-only `syntax_hint` explaining why the server would refuse to save that pattern today. The stored rule may still match commands. A missing hint never means a command is allowed. Older servers omit hints.

When `create_command_acl` or `update_command_acl` returns HTTP 400, check the optional `field_errors.command` array for the server's explanation. Each hinted entry carries `code` (`acl_command_unsupported_syntax` or `acl_command_not_allowed`), `message` and `syntax_hint`. Indexed errors keep their original `items.N.command` key, counting from zero. If the server sends no command hints, the result omits `field_errors`.

For command and file ACLs, an empty `username` on an API token's rule matches only the system account whose name equals the token user's Alpacon username; on a service token's rule, which has no user, it allows any system account. `*` also allows any system account; a specific username restricts the rule to that account. On update, omitting `username` keeps its current value, while sending `""` restores that token-specific matching. An empty `groupname` allows any group.

When Alpacon queues a service token's ACL create, update, or bulk add for approval, the tool returns `status: "pending_approval"` and `category: "ACL_CHANGE_PENDING"`. The result includes `region`, `workspace`, IDs supplied by the caller, `action` for a bulk add and `approval_request_id` when available. Without a request ID, look under approval requests in the web console. The tool omits the link in that case. `requires_human_approval` is `true` and `approvable_by_agent` is `false`. With a request ID, the tool includes an HTTPS `review_url` or an HTTP link to `localhost` in the result and in `next_action` when Alpacon supplies one.

Give the request ID and any review link to a person to decide in the Alpacon web console. The old rule stays in force while the edit waits and if it is rejected. After approval, check `list_server_acls`, `list_file_acls`, or `list_command_acls` for the requested rule. Do not resubmit. Removals apply immediately.

For HTTP 400 `service_token_expired`, delete the rule or ask a person to rotate the token in the Alpacon web console before trying the change again. For `service_token_update_pending`, wait for a decision on the other change to that token, then try again.

On a server that manages command ACLs on the command pre-approval ledger, `create_command_acl`, `update_command_acl`, and `delete_command_acl` return 405 with `error_code: "command_acl_moved"`. A Command ACL admin can add, re-enable, or revoke a service token entry under Pre-approved commands on the token's page in the web console. For an add or re-enable, give them the exact command pattern, service token, servers, and system account. For a personal API token, follow the workspace's command approval policy. To revoke an older personal API token entry, use `revoke_ledger_entry` with the ledger entry ID on an MCP server that registers the [ledger tools](#-command-pre-approval-ledger-tools). `list_command_acls` still returns the workspace server's rules, which have no effect on the ledger. A server that manages command ACLs itself continues to accept all four tools.

---

## 📜 Command pre-approval ledger tools

On a workspace whose `command_acl_surface` is `ai`, the pre-approvals that let a token run a command without a human approval live on the command pre-approval ledger—the Pre-approved commands card in the web console—instead of in the command ACL tools above. Every tool here first reads `GET /api/auth/env/` on the workspace server. A workspace reporting `upstream` (or a server too old to report the field) is refused with `command_acl_surface: "upstream"` and pointed to the command ACL tools; `get_ledger_capability` answers it as a success instead.

Adding or re-enabling a pre-approved command for a service token and granting the Command ACL admin role require a person with a recent MFA sign-in. A Command ACL admin adds or re-enables the command under Pre-approved commands on the service token's page in the web console. A person with permission to grant the role does so in Workspace settings → Command ACL.

The ledger accepts only a person's token issued for its own audience, never an API or service token, and only a Command ACL admin of the workspace may read or change it. Over stdio, the first ledger call in a process returns `status: "authorization_required"` with `verification_uri_complete`, `verification_uri`, `user_code`, `expires_in` and `requires_human_action: true`. Show the link to the user; once they open it, confirm the code and sign in, call the same tool again. The agent cannot complete this step itself. The token covers one workspace, lives in memory only, carries no refresh token, and expires after the period the sign-in service sets; a restarted process or an expired token asks again. A declined or failed sign-in returns `status: "error"` with the sign-in service's `error_code`, and the next call starts over.

In remote mode (streamable-http), the tools are registered only when the operator sets `ALPACON_MCP_REMOTE_LEDGER=true`, and there is no link to show. A call without a usable ledger token answers the transport request with 403 `insufficient_scope` and `ledger:<workspace>` in the challenge's scope, which tells the MCP client to open a new sign-in; the person completes it, and the same tool is called again. When the client cannot act on that (for example within the 60-second re-auth cooldown), the tool returns `status: "authorization_required"` with `requires_human_action: true` and a message naming the workspace, but no `verification_uri`. The ledger token is kept in that client's own credential, never in the process, so it reaches no other connection or person and any replica can use it. It covers one workspace at a time, the one most recently asked for, and has no refresh: once it expires, or for another workspace, the next call asks for the sign-in again, and a 401 from the ledger does the same with the ledger's body in `detail`. A ledger sign-in that finished in the last 10 minutes without a token the ledger accepts (Auth0 refused that leg, or the ledger answered 401 to the token it just issued) is not asked for again: the call returns `status: "error"` saying the server is likely not allowed the ledger audience, with the ledger's 401 body in `detail` when there is one, so a misconfiguration cannot send the person around sign-ins in a loop. The process cache above is never read in remote mode. See `docs/configuration.md` for the Auth0 settings this needs.

Streamable-http does not register these tools without `ALPACON_MCP_REMOTE_LEDGER`. A call that reaches one anyway returns an error before any sign-in is read. The web console route covers service token entries. For older personal API token entries, use an MCP server with the ledger tools enabled.

The ledger host defaults to `https://alpacon.ai`; `ALPACON_MCP_LEDGER_URL` and `ALPACON_MCP_LEDGER_AUDIENCE` override the host and the audience. The ledger token is a bearer credential, so `ALPACON_MCP_LEDGER_URL` must be an `https` URL, or plain `http` to a loopback host (`localhost` or any loopback IP address, such as `127.0.0.1` or `::1`); any other value, or a malformed port, is refused with `status: "error"` naming the variable, before any sign-in starts and before any token is sent.

A refusal from the ledger keeps its body in `detail`. For example, `{"workspace_id": ["This account does not administer that workspace."]}` identifies a person who lacks Command ACL admin access to the workspace.

A 401 from the ledger also keeps its body in `detail`. Over stdio, when the refused token was cached by an earlier call, it was revoked or expired early, so the call returns `authorization_required` with a new link. When the token was issued during the same call, another sign-in would be refused the same way, so the call returns an error instead, usually pointing at a mismatched `ALPACON_MCP_LEDGER_URL` or `ALPACON_MCP_LEDGER_AUDIENCE`. The next call starts a new sign-in.

The list tools send the workspace ID to the ledger. The ledger resolves an `entry_id` or `admin_id` among every workspace the signed-in person administers and returns not found for an ID outside them. `revoke_ledger_entry`, `revoke_ledger_entries`, and `disable_ledger_entry` first read each entry (`GET /api/acl/entries/<id>/`), and `revoke_ledger_admin` first reads the admin grant (`GET /api/acl/admins/<id>/`). Each changes a row only when every row it read has the named workspace's `workspace_id`. A row of another workspace, or one the ledger returns without a `workspace_id`, is refused with `status: "error"` and its `entry_id` or `admin_id`. For a failed read, a 401 returns `authorization_required` as above, and any other error returns `status: "error"`, with the ledger's body in `detail` when available. `revoke_ledger_entries` validates each ID and reads all entries before revoking any.

- `get_ledger_capability`: `workspace`, `region` (`ap1` or `us1`, optional). Returns `command_acl_surface`; on the ledger also `is_ledger_admin`, `administers_workspace` (this workspace), `workspace_id` and `workspace_ids`
- `list_ledger_entries`: `workspace`, `principal_type` (optional, `service_token` or `api_token`; `api_token` finds entries a personal API token kept from before, which the revoke and disable tools still reach), `principal_id` (optional), `page` (optional), `page_size` (optional, at most 200), `region` (`ap1` or `us1`, optional). Active entries only; the page carries `count`, `current`, `next`, `previous`, `last`, `results`
- `revoke_ledger_entry`: `workspace`, `entry_id`. The entry stops matching and stays readable for audit. Refused unless the entry belongs to `workspace`
- `revoke_ledger_entries`: `workspace`, `entry_ids` (1 to 200). All or nothing, an entry of another workspace included; returns `revoked`
- `disable_ledger_entry`: `workspace`, `entry_id`. For a service token entry, a Command ACL admin can re-enable it under Pre-approved commands on the token's page in the web console. Refused unless the entry belongs to `workspace`
- `list_ledger_admins`: `workspace`, `page` (optional), `page_size` (optional), `region` (`ap1` or `us1`, optional)
- `revoke_ledger_admin`: `workspace`, `admin_id`. The last admin of a workspace cannot be removed. Refused unless the admin grant belongs to `workspace`

On a `list_ledger_entries` row, `syntax_hint` explains why the ledger would refuse to save the pattern today. A missing hint never means a command is allowed. Older servers omit hints.

---

## 🔑 MFA tools

Remote mode (`ALPACON_MCP_AUTH_ENABLED=true`) only: Alpacon serves the MFA link and its completion to an Auth0 JWT alone, so a server without that setting never registers these tools. Both are bound to the `ui://alpacon/mfa` MCP App (`_meta.ui.resourceUri`), a self-contained HTML panel served as a `text/html;profile=mcp-app` resource, and the server advertises the `io.modelcontextprotocol/ui` extension. `tools/list` leaves them out for a client whose capabilities, sent at the handshake or with a 2026-07-28 request, lack that extension with `text/html;profile=mcp-app` in `mimeTypes`. Only a pre-2026-07-28 request that reaches the server without capabilities, as on a stateless server, has unknown support and sees both.

- `show_mfa`: `workspace`, `region` (`ap1` or `us1`, optional). Call it after an `mfa_required` result whose message names it. Each call mints a single-use MFA link. On a client that renders MCP Apps it returns `status: "mfa_link_shown"` with `message`, `region` and `workspace`; the link rides only in the result's `_meta["alpacon/mfa"].mfa_url`, which the panel reads and the model does not, and pressing Authenticate opens it; when the host cannot open it, the panel shows the link for the person to copy. Elsewhere it returns `status: "mfa_required"` with `mfa_url`, `message`, `region` and `workspace`; when the client's support is unknown, the link also rides in `_meta["alpacon/mfa"].mfa_url`, since its host may still render the panel. When Alpacon reports MFA already fresh it returns `status: "success"` with `completed: true`, and the refused call can be retried at once. When no link comes back it returns the error envelope
- `get_mfa_completion`: `workspace`, `region` (`ap1` or `us1`, optional). App-only (`_meta.ui.visibility: ["app"]`): the panel polls it while the person completes MFA, and a host hides it from the model. Returns `status: "success"` with `data.completed` (`true` once the browser MFA is credited to this sign-in)

---

## 📝 Audit tools

`list_activity_logs`, `list_server_logs`, and `list_webftp_logs` read Elasticsearch-backed endpoints that alpacon-server paginates by cursor, not by page number; they take no `page`, and one passed anyway is dropped without an error. Each call follows the cursor for up to 10 requests and merges the pages, so `data.results` spans all of them and `data.count` stays the server's total match count. A top-level `pagination` object reports the walk: `complete`, `stopped_because` (`end_of_list`, `page_bound`, `upstream_error`), `started_from_cursor`, `pages_read`, `max_pages`, `records_returned`, `next_cursor`, and, when there is something to explain, a `note`. Check `pagination.complete` before treating the result as the whole list, and pass `pagination.next_cursor` back as `cursor` to continue; an empty `cursor` starts from the beginning. A call resumed from `cursor` holds only the records after it, so it is never `complete` on its own: when it reads to the end it reports `stopped_because: end_of_list` with `complete: false`, and the whole list is its records together with those of the calls before it. A request that fails partway through, or a page that is not a well-formed cursor page (no `results` list, no `next`, a `next` that is neither null nor a cursor string, or a `next` repeating the cursor just sent), returns an error carrying the same object with `records_discarded`; the partial list is not handed back as a success, and `next_cursor` is where the walk started, so a retry reads the discarded records again. When the server refuses the cursor (`error_code` `api_cursor_expired` or `api_invalid_cursor`), `next_cursor` is null: retry from the start.

- `list_activity_logs`: `workspace`, `region` (`ap1` or `us1`, optional), `cursor` (optional), `page_size` (optional)
- `get_activity_log`: `log_id`, `workspace`, `region` (`ap1` or `us1`, optional)
- `list_server_logs`: `server_id` (optional), `cursor` (optional), `page_size` (optional)
- `list_webftp_logs`: `server_id` (optional), `cursor` (optional), `page_size` (optional)
- `list_session_analyses`: `server_id` (optional), `status` (optional), `risk_score` (optional), `page` (optional), `page_size` (optional). Uses page numbers for AI security analyses
- `get_session_analysis_detail`: `analysis_id`, `workspace`, `region` (`ap1` or `us1`, optional). Includes MITRE ATT&CK mapping

`list_server_logs` reads command execution history, and `list_webftp_logs` reads file transfer history.

A Work Session analysis's `work_session_detail.servers` names only the servers the caller reaches and `work_session_detail.servers_hidden` counts the rest; both tools add `hidden_targets_note` when it is above 0. See [Servers you do not reach](#servers-you-do-not-reach).

---

## 📜 Certificate tools

### Authorities

- `list_certificate_authorities`: `page` (optional), `page_size` (optional)
- `create_certificate_authority`: `name`, `domain`, `organization`, `server_id`, `root_valid_days` (optional), `default_valid_days` (optional), `max_valid_days` (optional), `key_algorithm` (optional, `rsa` or `ecdsa`), `key_size` (optional, 2048 or 4096 for RSA, 256 or 384 for ECDSA), `install` (optional)
- `get_certificate_authority`: `ca_id`
- `update_certificate_authority`: `ca_id`, `default_valid_days` (optional), `max_valid_days` (optional)
- `delete_certificate_authority`: `ca_id`

`delete_certificate_authority` deletes only a CA that has never received a sign request; otherwise the server answers 400 with `cert_authority_cannot_be_deleted` and keeps the CA and its sign requests, certificates, and revoke requests. Retiring such a CA means removing its whole host with `unregister_server`, which takes the host out of the workspace, so do it only when the host itself is to be retired; a still-connected host needs `auto=True`, which also removes its Alpamon agent. Once the host is gone the CA leaves the list and takes no new sign requests; requests already pending are not cancelled.

CA creation and update require alpacon-server 2.47.0 or later. These tools no longer accept or send `owner`. Through MCP, an obsolete `owner` argument is discarded; an update containing only `owner`, or no settings, returns `No update data provided` without an HTTP request. Use an earlier MCP release against an older server that requires the field.

Manage access to the CA host means an admin account, the host's `server:maintainer` binding, or an owner or manager role in a live group containing the host. Creating, updating, or deleting a CA, and approving, denying, or retrying a sign or revoke request, requires that access. Canceling a pending sign or revoke request also allows its original requester. CA ownership grants none of these permissions.

### Signing requests

- `list_sign_requests`: `page` (optional), `page_size` (optional)
- `create_sign_request`: `domain_list` (optional DNS names), `ip_list` (optional IP addresses), `valid_days` (optional). Supply at least one entry in `domain_list` or `ip_list`
- `get_sign_request`: `csr_id`
- `approve_sign_request`: `csr_id`
- `deny_sign_request`: `csr_id`
- `retry_sign_request`: `csr_id`
- `delete_sign_request`: `csr_id`

`retry_sign_request` retries a CSR stuck in signing. `delete_sign_request` cancels a pending CSR.

### Certificates

- `list_certificates`: `authority_id` (optional), `page` (optional), `page_size` (optional)
- `get_certificate`: `certificate_id`
- `revoke_certificate`: `certificate_id`, `reason` (optional), `requested_reason` (optional)

For certificate revocation, `reason` is an RFC 5280 code: 0 unspecified, 1 key compromise, 2 CA compromise, 3 affiliation changed, 4 superseded, 5 cessation of operation, 6 certificate hold, 9 privilege withdrawn, 10 AA compromise. `requested_reason` is free text. Filing requires the certificate's original requester or manage access to the CA host. Auto-approval requires manage access to that host and either an admin account or an `approver` binding over its live groups; an API token also needs `revoke_request:approve`. Otherwise an admitted request waits for approval.

### Revocation requests

- `list_revoke_requests`: `page` (optional), `page_size` (optional)
- `get_revoke_request`: `revoke_id`
- `approve_revoke_request`: `revoke_id`
- `deny_revoke_request`: `revoke_id`
- `retry_revoke_request`: `revoke_id`
- `cancel_revoke_request`: `revoke_id`

---

## 🔗 Webhook tools

- `list_webhooks`: `workspace`, `provider` (optional, one of `slack`, `discord`, `teams`, `telegram`, `custom`), `region` (`ap1` or `us1`, optional), `page` (optional), `page_size` (optional)
- `get_webhook` / `delete_webhook`: `webhook_id`
- `create_webhook`: `workspace`, `name`, `url`, `provider` (optional), `ssl_verify` (optional), `enabled` (optional), `region` (`ap1` or `us1`, optional). `provider` is one of `slack`, `discord`, `teams`, `telegram`, `custom`, and is detected from the URL when omitted
- `update_webhook`: `webhook_id`, `name` (optional), `url` (optional), `ssl_verify` (optional), `enabled` (optional)
- `list_event_subscriptions`: `page` (optional), `page_size` (optional)
- `create_event_subscription`: `channel`, `event_type`, `target_id` (optional)
- `delete_event_subscription`: `subscription_id`

`event_type` includes `command_fin`, `servers_commit`, `sudo`, and (with the workspace's metrics extension enabled) `metric_threshold_crossed` / `metric_threshold_resolved`, which pair through the `alert_id` they carry; subscribing to every server (an omitted `target_id`) needs an admin account.

Webhook tools need an admin account, and creating or updating a webhook needs a paid plan. `create_webhook` requires alpacon-server 2.39.0 or later and no longer accepts or sends `owner`; MCP discards an obsolete `owner` argument. Use an earlier MCP release against a server older than 2.39.0 that still requires the field.

---

## 🎫 API token tools

- `list_api_tokens`: `workspace`, `region` (`ap1` or `us1`, optional), `page` (optional), `page_size` (optional), `name` (optional), `enabled` (optional), `search` (optional, name only), `ordering` (optional, `added_at`, `updated_at`, `last_used_at`)
- `get_api_token`: `token_id`, `workspace`, `region` (`ap1` or `us1`, optional)
- `create_api_token`: `workspace`, `name`, `scopes` (optional), `presets` (optional), `expires_at` (optional), `enabled` (optional), `region` (`ap1` or `us1`, optional). An omitted `expires_at` is issued at the workspace maximum lifetime
- `update_api_token`: `token_id`, `workspace`, `name` (optional), `enabled` (optional), `expires_at` (optional), `clear_expires_at` (optional), `scopes` (optional), `region` (`ap1` or `us1`, optional). `clear_expires_at` sends a null expiry, which the server resets to the workspace maximum lifetime; no token can be made non-expiring. When a scope expansion waits for approval, the tool returns `pending_approval` with `requested_scopes` and `added_scopes` when supplied. Other edits in the request are already saved. Check `get_api_token` after the decision and do not resend the update
- `delete_api_token`: `token_id`
- `duplicate_api_token`: `token_id`, `name` (optional)
- `rotate_api_token`: `token_id`, `workspace`, `region` (`ap1` or `us1`, optional). Regenerates the secret in place; the old secret dies immediately, and the id, name, scopes and ACLs survive. A token that had no expiry comes back with the workspace maximum expiry, and one already past its expiry is refused with 400 `API_TOKEN_ALREADY_EXPIRED`. Paid plans only
- `list_api_token_scopes` / `list_api_token_presets`: catalogs for building a token

**Authentication note:** the server rejects these calls when the request is authenticated with a `source='api'` token, so in stdio mode with a `token.json` token they return `403 Forbidden`. Use the hosted server (JWT/OAuth), a browser session, or a login-source token. The scopes and presets catalogs are exempt.

---

## 🏢 Workspace management

### `list_workspaces`
Get list of available workspaces. Takes no `workspace`—it is how you find the name every other tool needs.

**Parameters:**
- `region` (`ap1` or `us1`, optional): Restrict the listing to one region; omit to list every configured region; an unknown region is rejected as a validation error, not answered with an empty list

**Note:** `data.unusable_entries` counts the JWT workspace claim entries that named no workspace or no region and were therefore left out of `data.workspaces`. A non-zero count means the Auth0 organization metadata is missing a `region`, not that access was denied: such an entry authorizes nothing either way. A `region` filter does not narrow the count, since a dropped entry belongs to no region, and the count is always 0 in local mode, which reads `token.json` instead of a JWT.

### `get_current_user`
Get the authenticated user: username, email, role, UID, shell, home directory.

**Parameters:**
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

### `health_check`
Check MCP server health: version, uptime, authentication mode, connection pool. Takes no parameters.

### `get_workspace_access_control`
Get the workspace access control settings: sudo/root access policy (`allow_sudo_with_mfa`, `allow_direct_root`, `block_local_sudo`, `sudo_timeout`), tunnel/editor defaults, `home_directory_permission`, Work Session TTLs (`work_session_max_ttl`, `work_session_pending_ttl`), command-env audit exposure, and `shared_account_names`.

**Parameters:**
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Note:** On-premise deployments omit the MFA-related fields (`allow_sudo_with_mfa`, `block_local_sudo`, `sudo_timeout`).

### `get_workspace_security`
Get the workspace authentication/security settings: `mfa_required`, `allowed_mfa_methods`, `mfa_timeout`, and which actions require MFA.

**Parameters:**
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Note:** Requires JWT (OAuth/SSO) authentication. The upstream `SecuritySettingsViewSet` has no `APITokenAuthentication`, so a static API token (stdio mode) is rejected before any request is sent; use remote/streamable-http (browser SSO) mode to read these settings.

**Note:** This route is also SaaS-only. On-premise deployments return 404 from the upstream API; this tool reports that the settings are not available on this deployment instead of a generic error.

### `list_workspace_mfa_methods`
List the MFA methods allowed for the workspace (`allowed_mfa_methods`, `passkey_as_mfa`). Useful when guiding a user through the remote/streamable-http MFA re-authentication flow.

**Parameters:**
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Note:** Like `get_workspace_security`, this requires JWT (OAuth/SSO) authentication (a static API token is rejected up front) and the route is SaaS-only.

### `get_workspace_preferences`
Get the workspace-wide preferences: timezone, locale, `front_url`, `invite_ttl`, `enabled_extensions`, `websh_session_timeout`, `agent_rollout_policy`, `package_proxy`, `billing_email`, `extensions`. Workspace-global configuration, not per-user. `extensions` lists every extension id with `available` (the plan and the allowlist let this workspace turn it on) and `allowed` (the allowlist alone).

**Parameters:**
- `workspace` (string): Workspace name
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**Note:** The response also includes `auto_agent_upgrade`, a deprecated boolean derived from `agent_rollout_policy` (`true` unless `mode` is `manual`) that will be removed from the server response. Read `agent_rollout_policy`.

### `update_workspace_preferences`
Update workspace-wide preferences. Only the fields you provide are sent (partial update).

**Parameters:**
- `workspace` (string): Workspace name
- `front_url` (string, optional): Workspace front-end URL
- `country` (string, optional): Workspace country code
- `language` (string, optional): Workspace locale/language code
- `timezone` (string, optional): Workspace timezone; also the billing clock
- `invite_ttl` (integer, optional): Invitation link time-to-live, in seconds
- `enabled_extensions` (array, optional): List of enabled extension names. Replaces the whole list (not additive); read via `get_workspace_preferences` and merge before sending. Each newly added extension is checked in request order. `firewall` on a workspace not allowlisted for it answers `400` (`error_code: extension_not_available`). An extension above the plan answers `402` (`error_code: workspace_enterprise_plan_required` or `workspace_extension_plan_required`); `extensions[].available` from `get_workspace_preferences` says which are reachable. Then the whole change is checked: `dns` or `proxy` without `ip` answers `400` (`error_code: workspace_extension_requires_extension`), whether `ip` is missing or being removed. Removing an extension is never refused for the plan
- `websh_session_timeout` (integer, optional): Websh idle session timeout, in seconds
- `agent_rollout_policy` (object, optional): The agent-upgrade rollout policy: `{"mode": "latest"|"n_minus_1"|"manual", "window": {"days": [0-6, Monday is 0], "start_hour": 0-23, "length_hours": 1-24, "timezone": "<IANA>"}}`. A write may name only part of the object (just `mode`, or just one `window` key); whatever it leaves out keeps its current value. `manual` runs no automatic upgrade; `latest` and `n_minus_1` (one release behind) run the scheduled upgrade inside the window. The shape is validated locally before the request is sent
- `package_proxy` (string, optional): Proxy server URL for package installation
- `billing_email` (string, optional): Billing contact email; SaaS-only field
- `region` (`ap1` or `us1`, optional): Region name; resolved from the workspace when omitted

**⚠️ Warning:** `timezone` is the workspace's billing clock—changing it shifts the daily usage-aggregation boundary. `enabled_extensions` replaces the whole list rather than appending—read the current value, merge, then send. `billing_email` is only accepted by the server on SaaS deployments.

**Note:** Choosing `n_minus_1` can be refused with a `400` (`error_code: preferences_agent_rollout_mode_unavailable`) until this deployment has pinned agent-upgrade targets enabled—use `latest` or `manual` instead. A malformed `agent_rollout_policy` object is rejected locally with a field-specific message before any request is sent; a shape-valid object the server still refuses comes back with the coded `error_code` (`preferences_agent_rollout_policy_invalid`, `_mode_invalid`, `_window_days_invalid`, `_window_start_hour_invalid`, `_window_length_invalid`, `_window_timezone_invalid`) and an actionable message.

### Why access control and security are read-only here

Notifications and preferences have write tools; access control and security settings deliberately do not. On SaaS the server gates those governance-level writes behind a superuser session with fresh MFA, which a static API token cannot satisfy. On-premise the same writes need only an admin token with the `workspaces` scope, so a token could technically perform them—but keeping governance settings human-only, in the web console, is the safer default regardless of deployment. This is a deliberate omission, not a gap to fill.

There are likewise no user-settings or user-profile tools: `/api/user/settings/` and `/api/user/profile/` do not exist on the Alpacon server. The endpoints that do exist for adjacent data are `/api/profiles/preferences/` and `/api/workspaces/preferences/` (exposed above). Role and permission management endpoints do not exist either, which is why the IAM section has no role or permission tools.

---


## 🔍 Resources and prompts

Most read tools are also exposed as read-only MCP resources under the `alpacon://` scheme, so a client can pull data without a tool call. `search_events`, `get_registration_guide`, `work_session_timeline`, `work_session_records`, `explain_approval_decision`, `webftp_check_status`, and `health_check` are tool-only. The URI convention is `alpacon://<domain>[/<sub>]/{region}/{workspace}[/{id}]`; optional filters are not part of the URI, so resources use each tool's defaults.

- `alpacon://servers/{region}/{workspace}` — also `/{server_id}`, `/{server_id}/overview`, `/{server_id}/notes`; a single note is `alpacon://server-notes/{region}/{workspace}/{note_id}`
- `alpacon://metrics/{region}/{workspace}/{server_id}/{cpu|memory|disk|disk-io|summary}`, `alpacon://metrics/{region}/{workspace}/{server_id}/network/{interface}` and `alpacon://metrics/{region}/{workspace}/top`—also `alpacon://metrics/{region}/{workspace}/latest` and `alpacon://metrics/{region}/{workspace}/latest/stale` (pinned to `state=stale`), each returning only the first page at the API's default page size; read the rest with `list_latest_metrics` and `page`, adding `state="stale"` for the stale one
- `alpacon://system/{region}/{workspace}/{server_id}/{info|os-version|users|groups|packages|network-interfaces|disk-info|time}`
- `alpacon://alerts/{region}/{workspace}`, `alpacon://alerts/active/{region}/{workspace}`, `alpacon://alert-rules/{region}/{workspace}`, `alpacon://alert-rules/{region}/{workspace}/{rule_id}/recipients`, `alpacon://rule-overrides/{region}/{workspace}` (also `/{override_id}`)
- `alpacon://iam/{users|groups|memberships|applications}/{region}/{workspace}`
- `alpacon://work-sessions/...`, `alpacon://approvals/...`, `alpacon://sudo-policies/...`
- `alpacon://audit/{activity|server-logs|webftp-logs|session-analyses}/{region}/{workspace}`
- `alpacon://certs/...`, `alpacon://tokens/...`, `alpacon://webhooks/...`, `alpacon://event-subscriptions/...`, `alpacon://acls/{command|server|file}/...`, `alpacon://webftp/{sessions|uploads|downloads}/...`, `alpacon://events/...`, `alpacon://commands/...`, `alpacon://registration-tokens/...`
- `alpacon://workspaces`, `alpacon://workspaces/{region}`, `alpacon://current-user/{region}/{workspace}`
- `alpacon://workspace-settings/{access-control|security|mfa-methods|preferences}/{region}/{workspace}`

A resource is registered only when its backing tool module is enabled, so a narrow `--toolsets` selection drops the matching resources too.

**Prompts** (workflow guides, defined in `tools/prompts.py`):

- `work_session_workflow(intent, servers)`: how to scope and open a session before acting
- `guarded_execution(work_session_id)`: running commands and transfers inside an approved session
- `incident_response(server_id, workspace)`: read-only triage first, then bounded remediation
- `security_audit(work_session_id, server_id)`: choosing the right audit lens

## ⚠️ Error handling

All tools return a consistent error structure:

```json
{
  "status": "error",
  "message": "Error description",
  "details": "Additional error details (if available)"
}
```

Common error scenarios:
- **401 Unauthorized**: Invalid or missing API token
- **403 Forbidden**: Insufficient permissions
- **404 Not Found**: Server, resource, or session not found
- **500 Internal Error**: Server-side error

### Refusal fields

A coded refusal from a current alpacon-server can carry up to four more fields, and each one rides the error result as sent when present (#242). `gate` is the class of control that refused (`work_session`, `role`, `token_scope`, `server_reach`, `command_acl`, `file_acl`, `approval`, `presence`, `risk`, `sudo`, `plan`, `rate`). `missing` is the class of prerequisite that is absent, or a `scope:<scope>` literal a token lacked, as a string or a list of strings. `next` is a self-relative status path or documentation reference: read it as where to look or wait, never as a call to make. `hint` is the server's guidance sentence.

```json
{
  "status": "error",
  "status_code": 403,
  "error_code": "auth_token_scope_insufficient",
  "gate": "token_scope",
  "missing": "scope:command:execute",
  "message": "HTTP 403 The credential lacks the command:execute scope. Ask a workspace admin for a token that carries it; you cannot add a scope yourself."
}
```

A server `hint` is appended to `message` and replaces every local hint: the per-code hint, the gate hint, and `recovery_hints`/`related_tools`. Without one, a code with its own hint keeps it. Otherwise a known `missing` class, then a known `gate`, picks a local hint that names whom to ask or where to wait and never a tool that creates the missing thing; a recognized `gate` or `missing` also drops the status-based `recovery_hints`. `plan` and `rate` have no gate hint here, so the 402 and 429 recovery hints still apply to them. A gate or class this server does not know rides through with no local hint. An older server sends none of these fields, and its errors come back exactly as before; any other unknown field is ignored. A Work Session gate result and a plan-limit result carry the same fields beside their own, but keep their own `message` and `next_action`: a server `hint` rides there as a field only.

### Local desktop signals

When the MCP server runs locally over stdio, a command or file-transfer refusal raises `Alpacon: command denied` or `Alpacon: file transfer denied`, a result awaiting human approval raises `Alpacon: approval pending` (`Alpacon: confirmation pending` when its `approval_lane` is `assignee`, with a body that reads `<command> needs your own confirmation.`, names the session, and says `Confirm or reject it in the Alpacon web console.`, followed by the console link, under the same rate limit), and a refusal with code `session_paused`, or a command result marked `work_session_paused: true` or carrying the denial code `session_paused` or `superseded_by_pause` whose current Work Session is still paused, raises `Alpacon: session paused`; reading a paused session's status does not. A denial alone does not indicate a paused session. Approvals and session recovery still require a human; the notification does not grant access or retry an operation. `explain_approval_decision` only explains how a human decides and never notifies. Sudo policy requests are described as sudo policy requests waiting for approval, rather than Work Session waits.

A Work Session created while the server rates its risk, or a command or file transfer refused meanwhile, raises `Alpacon: risk rating pending` instead of an approval signal. For a Work Session this process created and announced as waiting, the first `work_session_get`, `work_session_update` or refused operation that finds the wait over announces the result once: `Alpacon: approval pending` when the rating sent it to an approver, `Alpacon: session opened by a rule`, `Alpacon: session approved`, or `Alpacon: session rejected by a rule` with the gate. An update that is queued for approval raises only the approval signal for that change, and the next of those results announces how the wait ended. A session that opened at creation, or that another process created, raises none of these, also when a refused operation finds it decided.

Refusal notifications are limited to `execute_command`, `execute_command_multi_server`, `execute_file`, `check_command_status`, `state_command_purpose`, `webftp_upload_file`, `webftp_upload_content`, `webftp_download_file`, `webftp_bulk_upload`, `webftp_bulk_download`, `restart_agent`, `upgrade_agent`, `install_pam`, and `update_information` (`DENIAL_TOOLS` in `utils/local_signal.py`), and the gates `server_reach`, `command_preapproval`, `command_acl`, `file_acl`, `risk`, `approval`, `sudo`, `work_session`, and `block`. Approval expiry, cancellation or rule change, authentication and MFA errors, and missing presence, role, token scope, or authentication do not raise refusal notifications. Reading history through a `list_*` tool never notifies, including entries with sudo approval guidance. A pending `sudo_denial` read through `check_command_status`, `execute_command`, `execute_command_multi_server`, `execute_file`, or `state_command_purpose` does notify.

Notifications contain only the event kind, command's first word with its path stripped, server name when already available, OS account, gate, Work Session id, approval or recovery guidance, folded-event count, and validated console link when it fits. The Work Session title and command arguments are never shown. The account must match `[a-z_][a-z0-9_.-]{0,31}\$?`; a server-provided username takes precedence over the tool argument. A first word containing a quote or backslash is omitted; the notification still identifies a command or file transfer correctly.

Console links must share the workspace API origin, or, for a workspace on a subdomain of the built-in cloud domain `alpacon.io`, use `alpacon.io` or one of its subdomains with the same scheme and its default port. All links must be ASCII, at most 2048 characters, and free of whitespace, fragments, and userinfo, and are re-serialized before display. Validation applies on every platform. A validated link can appear in the body; only the Windows toast renders it as a clickable launch target, while `osascript` and `notify-send` receive no separate link.

An approval-pending item is announced once per command id, Work Session id for a Work Session wait (including waits returned by command or file-transfer tools), or sudo policy request id when available, scoped to workspace and region. A denial is likewise announced once per command id or file-transfer id when available. The remembered identity includes the event kind, so a pending item that is later denied announces both states. An announced item can notify again on its next read after 10 minutes; repeated reads within those 10 minutes neither notify nor count as folded events. An item with an id folded into a 60-second window counts once in that window and is announced on a later read after the window closes, without counting itself in `+N more`. The process remembers up to 256 announced identities, evicting the oldest first; restarting the server clears them. For a normalized paused command, the process also remembers its last 256 pause episodes by session id, workspace, region and `work_session_paused_at` (sharing the current session pause across command ids when the timestamp is unavailable), so another read of the same episode does not notify after the rate-limit window; a later pause can notify again. Results without a pause or item identity use the rate limit normally. The rate-limit key is `(session_id, kind, workspace, region)`; a missing session id falls back to `ALPACON_WORK_SESSION`, then to an empty id. Each key allows one notification per 60 seconds, and a later notification appends `+N more` for distinct events folded during the previous window. Folded events surface only when a later event arrives; no timer sends a summary.

The process also remembers the current pause identity for up to 256 sessions, scoped to workspace and region. A triggering command and another command superseded by that pause share this identity even when the compact nested session omits `paused_at`, without an extra request. Learning the timestamp later links the same pause without alerting again. A distinct command marked `work_session_paused: true` while the session is paused starts another identity even if MCP did not observe the intervening Resume. The current trigger is retained with that identity independently of the bounded command history. A non-paused state observed in a normalized command result or `work_session_get` retires the shared identity, so another pause can alert again. Without a timestamp, a distinct marked trigger or an observed transition out of paused, the client cannot distinguish a later pause of that same session and treats it as the remembered pause.

An unverified `work_session_paused: true` trigger is announced once by command id as a past pause event, with a request to check its current state. The process remembers up to 256 triggering commands as well as 256 pause episodes; learning a remembered trigger's pause timestamp later does not alert again. A historical pause denial code alone does not produce an alert while current state is unknown.

The streamable-http server never raises desktop notifications. The hosted server, including access through `mcp-remote` or the `alpacon` plugin, never raises a notification: the notifier runs on the host the MCP server runs on. A stdio server in a container or launched over SSH attempts delivery on that host, not on the user's desktop.

For every emitted local event under the rate limit, the operating system's notification tool is attempted, including in CI, SSH shells, and sessions without a desktop. Delivery is skipped for OS-reported Windows session 0, Linux without `notify-send` in `/usr/bin` or `/bin`, and unsupported platforms. There is no new dependency or opt-out setting. Delivery runs in the background with a two-second timeout and fails silently when the desktop cannot show it, with a debug log only. Windows PowerShell is located using the system directory reported by the OS. Tool results and stdout/stderr are unchanged; MCP writes no banner.

### Plan-limit refusals (402)

A 402 whose body carries `gate: "plan"` and an `axis`—or, from an older or
self-hosted alpacon-server, a gate-less `server_limit_exceeded`,
`user_limit_exceeded`, `application_limit_exceeded`, `websh_limit_exceeded`,
`webftp_limit_exceeded`, or `websh_share_limit_exceeded`—is a **plan-limit**
refusal: the workspace hit a plan limit on that axis, not a permissions or
input problem. It comes back structured instead of a generic error:

```json
{
  "status": "error",
  "error_code": "server_limit_exceeded",
  "gate": "plan",
  "axis": "server",
  "next": "/api/workspaces/workspaces/<id>/entitlements/",
  "requires_human_approval": false,
  "next_action": "Do not retry. Tell the user the servers plan limit was reached; remove one no longer used or upgrade; if this host was registered before, delete the old server entry first, then retry; upgrade at https://alpacon.io/<workspace>/settings/billing; or talk to us: https://www.alpacax.com/alpacon/pricing"
}
```

`next` is the server's self-relative entitlements-read pointer on a count-cap
axis (`server`, `user`, `application`, `workspace`); it is `null` on a
monthly axis (`websh`, `webftp`, `websh-share`), where `next_action` instead
says the allowance resets at the end of the month. The billing link in
`next_action` resolves from the workspace this call was made against—an
Alpacon Cloud workspace (`<label>.<region>.alpacon.io`) gets a direct
`https://alpacon.io/<label>/settings/billing` link; a self-hosted deployment
gets the words "Settings → Billing in your Alpacon console" instead. Retrying
does not change the answer; `requires_human_approval` is `false` because the
caller (an admin, or whoever can free up or upgrade the plan) can usually
resolve it directly, without an out-of-band approval.

A 402 with `gate: "plan"` and **no** `axis` is a feature lock, not a plan
limit (the plan itself excludes the action, on any usage). It stays a plain
error with `error_code` set and, for a curated few codes, an actionable hint
appended to `message`—the same handling any other 4xx `code` gets.

## 📝 Response format

Successful responses follow this structure:

```json
{
  "status": "success",
  "data": "Response data",
  "server_id": "server-123",
  "region": "ap1",
  "workspace": "company-main"
}
```

---

For more examples and usage patterns, see the [Examples](examples.md) section.

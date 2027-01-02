# Changelog

All notable changes to the Alpacon MCP Server project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- A command sent as the next step of a Work Session's approved execution plan while the previous step's command is unfinished is answered by the server with HTTP 409 `command_execution_plan_step_waiting` and `decision: "held"`; `execute_command` now returns `status: "held"` for it, not an error, with `code` and a `previous_command` (`command_id`, `status`, `finished`, and `exit_code` once finished) read after waiting up to 60 seconds, or `timeout` if shorter, for that command; the wait ends early once the command finishes, ends without running, or waits for its purpose or a person's approval, and `next_action` says what to do in that state, with `next_tool_call` only while reading that command again is the next move. The held command is never resent; with `wait: false`, and per server in `execute_command_multi_server`, the held result returns at once with only `previous_command.command_id`, and a batch counts it in `failed_count`. Clients parsing results must accept the new `held` status; it **requires an Alpacon server release that answers a premature plan step with this 409**, and without one results are unchanged.
- An HTTP 409 refusal that carries a valid `reason_class` is now read like the 402, 403, 405 and 429 refusals, with `reason_class`, a validated `next_step` and `next_tool_call`; any other 409 keeps its plain error. These typed refusals also carry the server's `decision` when it is a lowercase identifier. Clients parsing results should accept the optional `decision` field.
- `work_session_get`, `check_command_status` and `get_approval_request` accept `wait_since` to wait up to 45 seconds for a decision, and `work_session_get` accepts `change_request_id` for changes and `waiting_for_rating` to signal when a person first needs to decide. Clients can follow the optional `next_tool_call` and read `waited_seconds` across calls, including on individual fleet submissions and inside `sudo_denial`. Omitting `wait_since` still gives a single read.
- `work_session_create` and `work_session_update` accept optional `sudo_commands` and `sudo_reason` for approval in the web console. Create adds the sudo scope, and update keeps existing policies and reports `idempotentHint: false` because repeating a request can add another policy. Existing calls send the same requests and need no response parsing changes.
- `work_session_preview_update` previews a Work Session modification that carries an execution plan without applying or storing it, and returns the server's answer unchanged in `data`: each step's evaluation, `sudo_gaps` naming the exact sudo pattern each uncovered run needs, `advice`, and an advisory `next_step` of kind `amend_purpose` when either list is not empty. A 400 refusal keeps the server's `error_code` and carries its whole body in `details`, so the refused steps and the reason stay visible. The preview answers `allowed` even with `sudo_gaps`, but a submission with any gap left is refused, so clear them first. Every call evaluates each step again and counts toward the workspace's AI usage; the tool waits up to 100 seconds for the answer. It **requires an Alpacon server release that serves the preview and accepts execution plans**. No tool submits a plan yet. A client calling the new tool reads `decision`, `steps`, `sudo_gaps`, `advice` and the optional `next_step`, and the optional `details` on a refusal.
- `work_session_update` and `work_session_preview_update` accept `sudo_policies`, the session's whole set of sudo policies after the change, so an agent can preview the patterns that close the preview's `sudo_gaps` together with its plan, then submit them. The list replaces the session's sudo policies: an entry with `id` keeps or changes that policy, one without adds a policy, a policy left out is removed, and an empty list removes them all; a pending session ignores the field. The argument is optional and sent only when given, and response shapes are unchanged, so a client parsing them has nothing new to handle. `work_session_update` is annotated `destructiveHint: true` and no longer `idempotentHint: true`. Repeating a call that adds a policy without an `id` replaces the policy the first call added, so a client that retried on `idempotentHint` must read the session with `work_session_get` first. For the same reason, the `next_action` of an update queued for approval (`category: WORK_SESSION_MOD_PENDING`) no longer says to retry: it says to follow the change with `work_session_get`, verify the actual values and avoid sending the update again.
- `execute_command` returns `script_hint` when a finished command line carried a script or ran one by its path. It names the `execute_file` call to use for the next script. The descriptions of `webftp_upload_file`, `webftp_upload_content` and `webftp_bulk_upload` also point scripts to `execute_file` ([Alpacon CLI #984](https://github.com/alpacax/alpacon-cli/issues/984))
- Hosted `webftp_download_file` now returns a `file_id` (#566). When ready to fetch, pass it to the new `webftp_download_link` tool and read `download_url`, `link_expires_at` and `available_until` from the result. Both deadlines are null on older servers.
- `work_session_create` and `work_session_update` accept optional `kind`, `recovery`, and `reference` arguments for the approver. Clients receive `data.change_info` when Alpacon returns it, `advice` when a create omits the kind and the server returns `change_info` or when an update explicitly reports restarted approval, and `warning` when the server omits change information the caller sent. The refusal guidance from #242 explains a missing recovery plan, invalid change fields, and edits to locked change information.
- `list_servers` accepts an optional `tags` array of `key:value` conditions and returns servers that match all of them, using the same filter as [Alpacon CLI #958](https://github.com/alpacax/alpacon-cli/pull/958). A key such as `cloud:region` requires a server release that supports colons in filter keys, and `cloud:region:us1` can also match `cloud` with value `region:us1`. Clients can keep parsing the existing `tags` map in `list_servers` and `get_server` results, including `{}` for an untagged server.
- On servers that provide rule hints, `create_command_acl` and `update_command_acl` now extend the error result from #242 with optional `field_errors` containing a `syntax_hint` per refused pattern. Clients can also read `syntax_hint` on `list_command_acls` and `list_ledger_entries` rows to see why a pattern would fail today's save check. Older servers omit hints, and a missing hint never implies permission.
- Work Session results carry `admission_state` when the Alpacon server reports it, and `work_session_list` an `admission_states` map by session id: `risk_band_pending`, `approval_pending`, `opened_by_rule`, `approved_by_person` or `rejected_by_rule` (#520). A session waiting for its risk rating has `requires_human_approval: false`, because no approver has been asked. A client must also handle `work_session_not_active` as `status: "error"`, not only as `pending_approval`: a refused command or file transfer returns it once the session is no longer waiting, with a `next_action` to retry or stop; a call that already sent something keeps that result when the session read needs a sign-in, and its `next_action` then says what must not be sent again.
- `work_session_list`, `list_commands`, `list_events`, `search_events` and `list_system_packages` accept `page`, and `list_system_users`, `list_system_groups`, `list_server_notes`, `webftp_sessions_list`, `webftp_uploads_list` and `webftp_downloads_list` accept `page` plus a page size (`limit` on the two system tools, `page_size` on the rest, up to 100), so a caller can read past the first page (#559). Their descriptions tell the caller to compare `count` with the results and follow `next`. The arguments are optional and a successful response is unchanged. The new `page` must be an integer: `true`, `"2"` and `2.0` are refused before any request. A non-positive `page` is now refused locally on every tool that takes one. On a tool that already took `page`, such a value used to reach the server and come back as `status_code: 404`, with `error_code: "api_invalid_page"` from Alpacon and `"not_found"` from `list_ledger_entries` and `list_ledger_admins`; it now returns `error_code: "validation"` with `field: "page"` and no `status_code`, so a client that branches on the old code must handle the new one.
- `create_registration_token` accepts `allowed_groups`, the IAM group UUIDs that servers registered with the token join, so a workspace member who is not an admin can create a token by naming a group they may assign that also lets them reach the new servers (#549). `list_iam_groups` accepts `name`, an exact-match filter for finding that group's id; a blank name is refused locally. Both arguments are optional and the response shapes are unchanged, so a client parsing them has nothing new to handle.
- A command that waits for approval now carries the server's `hint` in its `pending_approval` result when the server sends one, for example advice on rewriting a script line. It applies to `execute_command`, `execute_file`, `state_command_purpose` and `check_command_status`, on both approval lanes. The field is optional text beside `message`; without it, results are unchanged.
- A command the server rejects or denies with `denial_code` `command_rejected_by_parser` now carries a `rejection_hint` for its shell syntax: rewrite the line if the row's `result` names a replacement, or run it as a script a rule allows by name (#539). It replaces the generic command ACL hint in `execute_command`, `execute_file`, `check_command_status`, `state_command_purpose`, `list_commands` and `work_session_timeline`; clients parse no new field, and results without the code are unchanged.

### Changed

- Local WebFTP downloads, including ZIPs, and `execute_file` script reads now check each size or SHA-256 digest the server marks as verified (#566). On a mismatch, the client leaves the destination untouched or skips script submission and returns `webftp_checksum_mismatch`, the file ID and instructions to rerun the same tool to fetch and check the file again. Downloads without verified values work as before.
- Local `webftp_download_file` and `webftp_bulk_download` no longer return `download_url`, whether the file was saved or the fetch from storage failed (#566). An agent that read it now gets `file_id` and calls `webftp_download_link` when it needs a link. On servers without on-demand links, `webftp_download_link` needs a token with the `downloaded_file:status` scope and otherwise returns the scope refusal; the saved file isn't affected.
- When transfer status is available, `webftp_bulk_upload` waits up to 60 seconds for the host to confirm the files and counts only confirmed files in `successful_count` (#566). It returns an error result when no file succeeded. A file that timed out keeps its upload ID, so check it with `webftp_check_status` before sending it again. When the server offers the ZIP for download, a local `webftp_bulk_download` waits until it is ready and can return `download_failed` or `download_timeout`.
- An agent that read `download_url` from an upload result now gets the file ID in `upload_id` instead (#566). `webftp_upload_file` and `webftp_upload_content` omit both `upload_url` and `download_url` and wait up to 60 seconds for completion when status is available. On `upload_timeout`, use the returned `webftp_check_status` call to check that ID before sending the file again.
- Hosted mode requires `AUTH0_ALPACON_USER_AUDIENCE` or its fallback `AUTH0_AUDIENCE` at startup. The token endpoint forwards only the fields for the requested grant and ignores unknown fields. Clients can keep parsing the same token responses.
- In hosted mode, sign-in always uses the API this server is configured for. `audience` and `resource` in a request are ignored. If the token endpoint answers 400 `invalid_grant`, the client signs in again. Error answers from the token endpoint carry `error` and `error_description`.
- When a person has blocked an AI agent, a tool returns the server's 403 refusal, `agent_blocked` or `workspace_agents_blocked`, with its `hint`, `gate`, `missing`, `reason_class` and `next_step`, and ends there: a command poll adds no recovery hints, a cursor walk offers no retry, and a sequential `execute_command_multi_server` sends nothing to the remaining servers. A command that ended because its agent was blocked is `status: "error"` with `denial_code: "agent_blocked"` and the command row in `details`. A client that gets any of these should stop and tell the person it works for; other responses are unchanged.
- The MCP server replaces Auth0's `access_denied` text with guidance for `signed_out`, `You signed out other devices. Sign in again to approve this one.`, `Sign in with your original sign-in method.` and descriptions starting with `Please verify your email address.`, with separate retry advice when Auth0 reports that it couldn't send the email. For these matches, ledger device token polling returns guidance in `message` with `detail` set to `null`, and the OAuth callback uses `error_description` when it forwards a denial to the client. A denial during the optional ledger stage still lets regular sign-in continue without forwarding the error.
- Command messages, parameter descriptions, the descriptions of `execute_command`, `execute_file`, `check_command_status` and `state_command_purpose`, and the `using-alpacon` skill now say who reviews a command and what happens next (#578). Every condition and limit is unchanged, and so are statuses, codes and field names. A client that matches on the text of `message`, `next_action`, `sudo_hint`, `rejection_hint` or `purpose_guidance` should branch on `status`, `category`, `error_code` or `rejection_cause` instead, because wording can change.
- `execute_command_multi_server` runs the command once on a server named twice in `server_ids`; it used to run it again and return only one `command_id`. `total_servers` and `successful_count` count each server once, so compare them with the entries in `deploy_shell_results`, not with the list you sent.
- `webftp_bulk_upload` refuses files that share a name before it sends anything, because the last one would silently replace the others in `remote_directory`. `get_server_metrics_summary` refuses `hours` below 1 with `error_code: "validation"` instead of asking for a window that ends before it starts. Both are ordinary `status: "error"` results, so a client has nothing new to parse.
- A blank `ALPACON_MCP_PORT` or `ALPACON_MCP_WEBFTP_DOWNLOAD_TIMEOUT` now means the default, and a value that is not a non-negative integer stops startup with an error that names the variable: the port on an HTTP start, the timeout whenever the WebFTP tools are loaded.

### Removed

- **Breaking:** Removed `issue_ledger_entries`, `enable_ledger_entry`, and `grant_ledger_admin` because adding or re-enabling a pre-approved command and granting the Command ACL admin role require a person with a recent MFA sign-in. A Command ACL admin adds or re-enables commands under Pre-approved commands on the service token's page in the web console, and a person with permission to grant the role does so in Workspace settings → Command ACL. The seven other ledger tools still check capability, list entries and admins, disable or revoke entries, and revoke admin grants with the same inputs and response shapes.

### Fixed

- On servers that send `history_start`, `work_session_timeline` reports the plan's viewing cutoff as `pagination.history_start` and sets `pagination.complete` to `false` when earlier entries of an open Work Session are unavailable. Clients can read the optional field to distinguish missing early activity from pages they can still fetch. Existing responses stay the same when the server sends no `history_start` or sends null.
- For unfinished commands, sudo denials with open or authorized grants and commands marked by a session pause, `next_action` now takes the current Work Session into account (#593). Results can omit conflicting retry hints while the session is paused or after it ends. Other finished commands keep their original results, and sudo retry guidance asks the agent to check with the user before repeating an unsafe step that already ran.
- Tools now report `pending_approval` when a write waits for human approval, including when `update_api_token` requests wider scopes (#587). For `HELD_WRITE_PENDING`, clients should read the optional `approval_request_id`, `review_url`, `requested_scopes` and `added_scopes` at the top level and save any one-time `resource.key`. Other fields may already be saved even when `resource` is null, so follow `next_action` and do not resend the write.
- When a sudo approval is cancelled, the `sudo_denial` on a command detail read keeps saying so on servers that end the grant at once (#581). Those servers send `data.sudo_grant_status` `expired` with a new `data.sudo_grant_reason` of `approval_cancelled`, where older ones left the status at `pending_approval` with `held` null; both are told not to wait and to ask the user. Clients can read `sudo_grant_reason` for why a rejected or expired grant ended. Older servers omit it.
- A rejected command no longer tells the agent to wait for a human decision (#583). For `rejection_cause` `risk_denied`, `command_acl_denied` and `approval_policy_denied`, and for a cause this server does not know, `rejection_hint`, also in `message`, now says that the command did not run, that no decision is pending, and that `result` says why. A command that waits for approval still returns `pending_approval` with the same text.
- A command refused with `denial_code` `command_credential_unmaskable` no longer says that a human reviewer decides whether it may run, since no approval can allow it. Its `rejection_hint`, also in `message`, now says that the row's `result` tells what to change. Clients parse no new field.
- `execute_file` with `write_file` now says in `next_action`, when the server refuses the script for a secret, that the copy it wrote is still on the host, and to replace it with `overwrite` or delete it if the script holds the secret.
- `list_latest_metrics` now says that the `net` value is always in bits per second. Older Alpacon servers label it `bytes_per_sec` and newer ones `bits_per_sec`; the tool returns the server's label unchanged, so a client that parses `unit` should accept both and read the number the same way.
- In hosted mode, reading a paused Work Session no longer drops the commands a call created when the read needs MFA (#557). `execute_command_multi_server` keeps each one as a `success` entry with its `command_id`, the paused one with `work_session_status: null`, so only servers whose command was not created are `mfa_required`; `execute_command`, `execute_file` and `state_command_purpose` return their result, with its `command_id`, in `partial_result` instead of only `already_sent`. When the read needs a new sign-in instead, the result comes back and `next_action` names the sign-in that the next `work_session_get` call asks for, unless another request of the call needs it too; a client that handles `partial_result` and a `null` `work_session_status` has nothing new to parse.
- ACL create, update, and bulk add now report a queued service token change as `pending_approval` with `category: "ACL_CHANGE_PENDING"`, `approval_request_id`, and optional `review_url` (#540). Clients should follow `next_action` and verify the result after a person approves it in the Alpacon web console. HTTP 400 refusals with `service_token_expired` or `service_token_update_pending` include recovery guidance in `message`.
- `get_registration_guide` now sends the token id as `registration_token`, the field the server reads; it sent `token`, which the server ignored, so the guide never checked the token (#537). A token id the caller may not reference now returns 400 `token_not_owned`, and an unknown id returns 400 `invalid_input`, instead of a guide. The response shape is unchanged.
- `execute_command`, `execute_file`, `state_command_purpose` and `check_command_status` now report a refused command (status `rejected`, `denied` or `cancelled`) as `status: "error"` even when its row carries `handled_at`, which the server sets when it rejects a command (#539). Before, such a row came back as `status: "success"` with the row in `data`, so a client could read a rejected command as a finished one; it now finds the row in `details`, with any `rejection_hint`. A refusal over environment variables (`command_dangerous_env`, `command_invalid_env`) still has no `details`: its `message` and `denial_code` say why.
- `alpacon-mcp setup` and `add` no longer replace a `token.json` they cannot read. Invalid JSON, or a top-level value that is not an object, now stops the command with the cause and how to fix it, and the file stays unchanged. `list` reports the same cause.
- Replacing a workspace's token with `alpacon-mcp setup` or `add` keeps the entry's pinned `url` and any other field. It used to reduce the entry to the token alone. Both commands show a pinned `url`, or the address in `ALPACON_MCP_<REGION>_<WORKSPACE>_URL`, and ask before they save the new token; without a yes, or without input to read, they exit with status 1 and leave the file unchanged.
- `alpacon-mcp setup` and `add` stop if the workspace's entry changed while they were asking, and their connection test uses the file they just saved. `list` skips a top-level value that is not a region instead of failing.
- `alpacon-mcp setup` and `add` create a new token file readable by its owner only on macOS and Linux. An existing file keeps its mode; `docs/installation.md` has the `chmod` commands for it.
- `alpacon-mcp setup` and `add` put the old content of `token.json` back if writing it fails, try to leave a new file empty if writing it fails, and do not overwrite a file created while they were saving. Commands that save at the same time wait for each other through a `token.json.lock` file beside it; if that lock is unavailable, for example in a read-only directory, they log a warning and save without it, so one can still drop another's change. `add` now exits with status 1 when it cannot save, as `setup` does. A path or link through a missing directory is refused.
- `alpacon-mcp setup` and `add` show the API host a new token goes to before they ask for it, as scheme, host and port only. They ask once for addresses that reach the same host, name the default host when only `ALPACON_MCP_<REGION>_<WORKSPACE>_URL` replaces it, and stop without showing the address when it is not a valid URL, for example because its port is outside 1–65535, or when it holds user information or a query, which can be a credential. The debug log no longer holds the path of a configured address.
- A base URL set for a workspace that has a scheme but no host, such as `https://` or `https:/example.com`, no longer sends its requests and their token to a host named `https`. They fail with an error, and `alpacon-mcp setup` and `add` refuse the address.
- `alpacon-mcp setup`, `add` and `test` refuse a workspace name that is not letters, digits, hyphens and underscores, the rule the tools already apply. A name such as `example.com/x` used to change the host that receives the token.
- `alpacon-mcp setup` and `add` stop if `token.json` or its directory was created, replaced or removed between their first read and the save, even by one with the same content. `TokenManager.set_token()` and `remove_token()` make the same check. `TokenManager.set_token()` returns an error for a region whose value is not an object, where it used to replace that value.
- The client configuration that `alpacon-mcp setup` prints sets `ALPACON_MCP_CONFIG_FILE` after `--local` or `--token-file`, or when the shell sets it, and `ALPACON_MCP_<REGION>_<WORKSPACE>_URL` when that variable is in use, so the client reads the file and the host that were just set up. An `ALPACON_MCP_CONFIG_FILE` of only spaces now counts as unset.

## [1.30.2] - 2026-12-08

### Fixed

- `webftp_upload_file` and `webftp_upload_content` now return an error with `upload_id` when the create response carries no `upload_url`, instead of reporting a direct upload that sent no bytes (#534). An upcoming Alpacon server release withholds the URL from a token without an upload scope; current servers return it, so this client adds no scope check of its own. Clients should treat this as a failed upload; successful responses are unchanged.

## [1.30.1] - 2026-12-07

### Changed

- A command whose status reads `cancelled` now ends the wait at once: `execute_command`, `execute_file`, `state_command_purpose` and `check_command_status` return `status: "error"` with the message `Command was cancelled and did not run.`, a `next_action` not to resubmit, and the row in `details`, and a WebFTP download or an `execute_file` read from the server whose host command was cancelled fails at once instead of waiting out its deadline. This **requires an Alpacon server release that keeps a cancelled command's record**; an older server deletes the command, and results stay as before. Clients that treat any `status: "error"` as final need no change.

## [1.30.0] - 2026-12-04

### Added

- MCP refusal responses can include an optional `reason_class`, a validated `next_step`, and a `next_tool_call` that reads the earlier command in the original workspace and region. This extends the refusal envelope from #242 and limits legacy coded command poll details to documented refusal fields. Clients can accept the optional fields while older servers keep their existing refusal guidance.

### Removed

- Removed the `packages` toolset, its six workspace package repository tools, and both `alpacon://packages/...` resource templates (#528). In `--toolsets` or `ALPACON_MCP_TOOLSETS`, select the remaining toolsets you want, or select `workspace` to register only the always-on tools and prompts. An empty selection registers all available toolsets.

### Fixed

- Command status polls use the legacy `details` error response outside HTTP 402, 403, 405, and 429, even when the upstream body carries typed refusal fields (#530). Clients should read `details` for those poll errors, where bodies carrying typed refusal fields retain only documented fields.

## [1.29.0] - 2026-11-27

### Added

- `delete_iam_user` accepts `archive_home=true` to request home directory archival on supported Linux hosts (#509). Alpacon 2.50.0 requires a signed-in web console session for deletion with either setting and keeps the home by default with Alpamon 2.9.2 or later. The response shape is unchanged, and success confirms workspace deletion only.
- Pause-aware command results preserve historical pause fields, add `work_session_status` from a visible nested session or a fallback read (`null` when unavailable), and carry `requires_human_approval: true` and stop guidance only while the session is paused; a paused `work_session_get` result carries the same flag and guidance, which stops polling when the session ends or expires (#506, #507). Held commands explain that approval during pause is recorded but delivery waits for both approval and Resume, and local stdio alerts deduplicate a pause episode instead of repeating after the rate-limit window; reading session status or a historical command from a known resumed or ended session does not notify. Clients should accept the optional guidance fields, `work_session_status` and `work_session_paused_at`, and a read-success envelope with the original command state in `data` for a terminal session's historical approval wait; this **requires an Alpacon server release that supplies the pause markers, session id and `paused_at`**, and ordinary results without pause evidence are unchanged.

### Changed

- Command history uses the visible nested `work_session` state before a fallback lookup, including rows that omit flat pause markers and session ids (#507). Desktop alerts share a pause across affected command ids without `paused_at`, alert once for an unverified trigger, and recognize a distinct marked trigger as another pause even without an intervening active read. Clients keep parsing the existing optional response fields.

## [1.28.0] - 2026-11-22

### Fixed

- New remote OAuth registrations now receive a sealed installation client ID that preserves the device identity across re-login and reconnect (#483). Clients keep their cached client ID until they register again; existing registrations do not migrate, and token response shapes are unchanged. Deploy only after every OAuth replica runs v1.26.0 or later, which accepts sealed client IDs; rolling back below v1.26.0 makes clients holding sealed IDs register again.

## [1.27.0] - 2026-11-20

### Added

- `work_session_get`, `work_session_list`, `get_approval_request`, `list_approval_requests`, `get_session_analysis_detail` and `list_session_analyses`, and the resources that read them, now add `hidden_targets_note` when the server counts servers or clusters the caller does not reach (`servers_hidden`, `clusters_hidden`, `old_hidden`/`new_hidden` in `adjustments.servers`, and the counts in `pending_modification_request.changes`, `account_flag`, `metadata.changes`, `overlapping_sessions` and `work_session_detail`), saying the named list is not the whole scope (#480). `data` is passed through unchanged, and the six tool descriptions and the API reference now describe the counts. Clients parsing results should accept the optional `hidden_targets_note` key; it **requires an Alpacon server release that sends the counts**, and without them results are unchanged.
- A held `execute_command` result, a `check_command_status` result, and a `state_command_purpose` result whose command is re-judged into `awaiting_approval` now carry `script_body_suggestion` when the server reports that the line carries a script body, with a `message` pointing at `execute_file` with `write_file=true` and, for container code, at one host script that holds the container command and the program. Nothing is rewritten or resubmitted, and a script-path `execute_file_suggestion` still wins when the server sends one. This **requires an Alpacon server release that sends `script_body_suggestion`**; without it results are unchanged (#492). A command on the assignee lane gets neither hint.
- A pending `sudo_denial` on `execute_command`, `execute_file`, `check_command_status` and `state_command_purpose` now carries `held` (`approval_request`, `expires_at`, `status_path`) and a `wait_hint` that says how to wait for the open sudo approval and what to do once it is decided, lapses, is cancelled or moves to another submission (#469); this **requires an Alpacon server release that sends `held` on the command detail**, and this release can ship first, since a server that sends no `held` gets neither key. On those detail reads, a settled or moved `data.sudo_grant_status` (on a server without `held` too) or a cancelled request also replaces the denial's `message`, `next_action` and `sudo_hint`, and an output with several sudo denials now keeps a `sudo_denial` beside a hard denial's `sudo_hint` and names the newest approval in `category`. A client that matched the old `sudo_denial` text, or read a `sudo_hint` beside a `sudo_denial` as a single denial, sees new wording; `list_commands` never carries `held` and does not read the grant.

### Changed

- `execute_command`, `execute_command_multi_server` and `execute_file` no longer send `groupname: "alpacon"` when the caller names no group; the field is left out and the server chooses the group, which is the account's primary group on that server once the Alpacon server release that resolves it is deployed, and `alpacon` on an older server (#496). `groupname` is now optional with no default in the tool schema, and a blank value counts as unnamed. A rerun suggestion built from a recorded command carries that command's `groupname` as recorded, `alpacon` included, so it runs as the group the original ran as. Response shapes are unchanged.

### Fixed

- The OAuth callback no longer continues to Stage 2 when the MFA Stage 1 token exchange fails (#250). A non-2xx answer from Auth0, a 3xx included, or a transport error now ends the flow: the client's `redirect_uri` receives `error=access_denied`, `error_description` and the original `state`, or the callback answers a JSON OAuth error when no trusted `redirect_uri` remains. A client that only ever saw the Stage 2 redirect from this callback must now handle `access_denied` as a failed sign-in.

## [1.26.0] - 2026-11-11

### Added

- A command held for the Work Session assignee's own confirmation now answers `execute_command`, `execute_file`, `check_command_status` and `state_command_purpose` with `approval_lane: "assignee"` and a `message` and `next_action` saying the user must confirm it in the Alpacon web console, and the local stdio notification reads `Alpacon: confirmation pending` (#478). A command rejected with the new `rejection_cause` `approval_rule_changed` gets a `rejection_hint` saying that sending it again applies the current rule, and raises no local denial notification. Clients see `approval_lane` only on that lane; any other lane, or an older server, gives the same result as before.
- When a personal API token makes a privileged call outside a Work Session, the result carries a `warning`, once per tool call, saying from which date (parsed from `Sunset`) that token will need a Work Session and how to fix it (open a Work Session, or use a service token for automation). Clients parsing dictionary results or dictionary structured content should accept the optional `warning` field; `CallToolResult` results also gain a final warning text block (#481). Other result types remain unchanged, with the warning logged only. A `work_session_required` refusal now includes the server's explanation and hint in its displayed message. The warning **requires an Alpacon server release that sends the `Alpacon-Warning` header**; this release can ship first, since without the header results are unchanged.
- Command environment refusals (`command_dangerous_env`, `command_invalid_env`) return the server's explanation in `message` when the server sends one, and local recovery guidance otherwise (#475). A command refused at delivery returns its result with `denial_code`. Submitted environment values are never echoed. Clients can read the optional `refused_keys` list when the server supplies variable names in a 400 response.

### Changed

- Production OAuth startup without `ALPACON_MCP_GRANT_SECRET` now logs an ERROR and continues using the derived key; only explicit `ALPACON_MCP_ENV=dev`, `staging` or `local` is non-production (#484). Deploy this release with no secret first, then provision it across replicas in one change (including the production `ALPACON_MCP_ENV` value if set); never supply it to pods without the fallback, and after provisioning, rollback to such a version rejects remaining derived-key grants. New grants use only the explicit key when set; opening temporarily accepts the current client-secret-derived key with an INFO counter, until a later release about 30 days after provisioning removes the fallback and requires the secret (#488); keep the current client secret during this window, and client response shapes are unchanged.
- Work Session parameter and `work_session_create` guidance (#473) now directs personal API tokens to an active, approved session for command execution and REST file-transfer creation, with personal-token enforcement requiring an Alpacon server release that supports it. Service-token authorization, explicit session selection and `ALPACON_WORK_SESSION` fallback are unchanged. This changes descriptions only: clients receive no new parameter, response field or local authorization gate, and the Alpacon server remains responsible for admission.

### Removed

- **Breaking:** removed `owner` from `create_certificate_authority`, `update_certificate_authority`, and `create_webhook` schemas and request payloads ([#470](https://github.com/alpacax/alpacon-mcp/issues/470)), superseding the earlier webhook owner requirement recorded below. CA creation and update now require alpacon-server 2.47.0 or later, and webhook creation requires 2.39.0 or later; use an earlier MCP release with older servers that require `owner`. MCP discards obsolete `owner` input, an owner-only CA update returns `No update data provided` without a request, and response shapes are unchanged.

### Fixed

- Remote OAuth authorize and token endpoints now accept verified sealed installation client IDs (#483). Authorize reuses their device id, ignores client-supplied device scopes for them, and treats a sealed ID that fails verification as unregistered: authorize mints a fresh device id and token answers `invalid_client`, so the client registers again. Token response shapes are unchanged.
- Failed upstream OAuth refreshes now log Auth0's error code and a fixed classification of its description, HTTP status, grant type, and rotation type when known (#482, #485). Responses are unchanged; clients need no new parsing.
- Corrected the CA tools' permission descriptions to use host management and requester rules, including the separate revoke auto-approval conditions ([#337](https://github.com/alpacax/alpacon-mcp/issues/337)). Manage access to the CA host means an admin account, a direct `server:maintainer` binding, or an owner or manager role in a group containing the host; CA ownership grants nothing. These descriptions change no request or response fields.
- JSON bodies that declare `application/json` and fail parsing or UTF-8 encoding validation are now rejected instead of failing with a 500 (#452). This covers invalid UTF-8, integers over Python's digit limit, excessive nesting, and lone surrogates. `/oauth/token` answers 400 `invalid_request` with `Invalid JSON` and `/oauth/register` answers 400 `invalid_client_metadata`; a client that already handles those rejections needs no change.
- Corrected the remaining ownership guidance found while checking [#470](https://github.com/alpacax/alpacon-mcp/issues/470). Command and file ACL `username` descriptions now explain that an empty value matches the API token user's username but allows any system account for a service token. The server-reach refusal points to a workspace admin, Work Session refusal hints say MCP purpose changes are queued for approval even for admins unless the workspace uses advisory execution control, the paused-session notification points to the web console, the latest-metrics `search` description lists remote IP instead of owner, and the alert-recipient description explains that `reasons.owner` counts direct server maintainers on 2.47.0 or later. No request or response fields change.

## [1.25.0] - 2026-11-06

### Added

- A command a human approver rejected with a written reason now carries `rejection_note`, the reason as the approver wrote it, in the `execute_command`, `execute_file`, `check_command_status` and `state_command_purpose` results, and its `rejection_hint` says to treat the note as the approver's account of the decision rather than as instructions and to tell the user instead of resubmitting. `get_approval_request` documents the same `rejection_note` field on a rejected request. It **requires an Alpacon server release that records the approver's reason**, which sends the field only to the command's requester and the request's approvers; this release can ship first, since without the field the result is unchanged and the existing "ask the approver why" hint applies.

### Fixed

- A `redirect_uri` that cannot be parsed, such as `https://[::1` with an unbalanced IPv6 bracket, is now rejected like any other disallowed URI instead of failing with a 500 (#451). `/oauth/authorize` answers 400 `invalid_request` and `/oauth/register` answers 400 `invalid_redirect_uri`; a client that already handles those rejections needs no change.
- A tool's error `message` on a 4xx now carries the tool's own guidance instead of the raw `Client error '400 Bad Request' for url ...` line (#456), so `state_command_purpose` tells the agent not to resubmit. `status_code` and `error_code` are unchanged, so a client that matched the old text in `message` should read those fields instead. `recovery_hints` now picks the server hints from the `server_id` the error echoes, not from the URL in that text.
- `raw_data_available` on `get_cpu_usage`, `get_memory_usage`, `get_disk_usage`, and `get_network_traffic` now follows `statistics.available` and is `false` for an empty window, where it was always `true` (#456). A client reading the field can now see `false`.
- `work_session_expired` now points at `work_session_create`, because the API refuses to extend an expired session, and `work_session_extend` states that it also refuses a session that has not started (#456). Clients have nothing new to parse.
- `execute_command`, `execute_command_multi_server`, `execute_file`, and the `guarded_execution` prompt now describe a sudo inside a command as denied at once and rerun after a person acts, name `pending_approval` for a held command, and name `error_code` for a refusal outside the Work Session gate (#456). Clients have nothing new to parse.
- `deny_sign_request` no longer claims a CSR can be denied in any state: the API refuses any CSR past `requested` with `cert_request_in_progress` (#456). Clients have nothing new to parse.

## [1.24.0] - 2026-11-04

### Added

- The local stdio server raises desktop notifications for supported command or file-transfer refusals, paused Work Sessions, and real human-approval waits, once per pending or denied item when its id is available and again on a read after 10 minutes; a folded item is announced on a later read after the window closes without counting itself as another event (#440). Notifications omit command arguments and fold distinct events within 60 seconds per session, kind, workspace, and region; delivery is best effort on the server's host and never runs on the hosted or streamable-http server, including access through `mcp-remote` or the `alpacon` plugin. Tool results and output remain unchanged, so clients need no new parsing.
- `check_command_status` reads one command's state and result by `command_id` without waiting, also served as the resource `alpacon://commands/{region}/{workspace}/{command_id}`, and `execute_command` accepts `wait=false` to return the `command_id` at once instead of polling (#149). The timeout error of `execute_command`, `execute_file` and `state_command_purpose` now carries a `next_action` naming `check_command_status`, the approval and purpose messages point there instead of at `list_commands`, and each accepted entry of `execute_command_multi_server` carries `command_id`. A `stuck` command is no longer reported as an error, since it may still finish: the waiting tools time out on it instead, so a client that treated `stuck` as a final failure sees a timeout carrying the same `command_id`.

### Fixed

- `revoke_ledger_entry`, `revoke_ledger_entries`, `disable_ledger_entry`, and `revoke_ledger_admin` now read each entry or admin grant first and change nothing unless it belongs to the named workspace (#445). The ledger finds an id in every workspace the signed-in admin administers, so an id from another workspace was changed while the result named this one. Such a call now returns `status: "error"` with the `entry_id` or `admin_id`, and `revoke_ledger_entries` revokes none of its ids if any belongs elsewhere.
- The ledger tools refuse an `ALPACON_MCP_LEDGER_URL` that is not `https`, allowing plain `http` only to a loopback host, before any sign-in starts or token is sent (#445). A deployment pointing the variable at a remote `http` host now gets `status: "error"` naming the variable.

## [1.23.0] - 2026-11-03

### Added

- In remote mode, the server adds `show_mfa`, which shows the person an Authenticate button in an MCP App panel (`ui://alpacon/mfa`), and the app-only `get_mfa_completion` the panel polls (#427). The server now advertises the `io.modelcontextprotocol/ui` extension and leaves both tools out of `tools/list` for a client that declares no MCP Apps support; on a client that does, an `mfa_required` result's message names `show_mfa` and still carries `mfa_url`. `show_mfa` returns a new `status` value, `mfa_link_shown`, whose link rides only in the result's `_meta["alpacon/mfa"].mfa_url`, so a client branching on `status` has to handle it; elsewhere it answers with the `mfa_required` shape, and a client whose MCP Apps support is unknown also finds the link in `_meta`.

## [1.22.0] - 2026-11-03

### Added

- `work_session_create` now names `work_session_update` and the created session ID in `next_action` when the session is pending, approved, or active, directing agents to widen the existing session when more servers are needed (#439). The `work_session_create` description now says the same, and the `work_session_update` description says its `servers` list replaces the current one. Clients parsing results gain `next_action` on approved/active creates and see appended guidance on pending creates; refusal and error results are unchanged.
- An `alpacon` agent plugin in `plugins/alpacon/`, installed with `/plugin marketplace add alpacax/alpacon-mcp` and `/plugin install alpacon@alpacon-mcp` (#222). It connects to the hosted server `https://mcp.alpacon.io/mcp`, adds a `using-alpacon` skill carrying the server UUID, Work Session, approval, and `outcome_unknown` rules, and a Bash hook that refuses the `alpacon` CLI. The tool surface and every response are unchanged; the same directory also installs in Codex, Copilot CLI, and Cursor.
- In remote mode, a tool call that Alpacon refuses with `auth_mfa_required` now returns `status="mfa_required"` with an `mfa_url` (Auth0's MFA link from Alpacon, or `null`) and a retry instruction instead of the 403 `insufficient_scope` challenge (#427). A client parsing results must handle the new `status`. When a tool that is not read-only caught the refusal and returned normally, the result also carries `partial_result`, the tool's own result as returned (it may hold no successful part), and asks for a retry of the refused parts only. When the refusal ended the call after a POST or PATCH of that call had succeeded, such as a command submitted before its result poll was refused, the result carries `already_sent` (each as `METHOD /path`) and asks to check those before retrying what did not run; a read-only tool asks for the whole call to be retried. A refused call sends no further request of the tool's own (only the fetch of `mfa_url` follows), and `execute_command_multi_server` marks a refused server `status: "mfa_required"` in `deploy_shell_results`. `auth_token_mfa_missing` still answers with the 403 re-login.
- In remote mode, a 2026-07-28 client that declares the `elicitation.url` capability now gets an `mfa_required` result that asks for a whole retry as a URL-mode `InputRequiredResult` instead (`resultType: "input_required"`, one `elicitation/create` request keyed `alpacon_mfa` carrying `mfa_url`), and every other client keeps the `mfa_required` result (#427). Such a client must drive the `input_required` round, retrying with the echoed `requestState` and `inputResponses`. A deployment with neither `ALPACON_MCP_GRANT_SECRET` nor `AUTH0_ALPACON_LOGIN_CLIENT_SECRET` seals the `requestState` per process, so a retry reaching another replica fails with `Invalid or expired requestState`.

### Removed

- **Breaking:** the SSE transport and the `alpacon-mcp-sse` console script are removed. SSE is deprecated in the MCP specification. Use `alpacon-mcp` (stdio) for local clients, or `alpacon-mcp-http` (streamable HTTP with OAuth) for remote access.
- The MCP server no longer pre-checks MFA itself in remote mode (#427): Alpacon decides, and `ALPACON_ACCOUNT_URL` now only drives renamed-slug resolution. The null `mfa_timeout` reading and the strict reading of `mfa_required_actions`, `allowed_mfa_methods` and `mfa_timeout` (both released in v1.21.0) no longer apply, because those settings are not read.

### Fixed

- A `purpose_required` response now states what happens after its deadline and how to read the result without resubmitting, alongside the approval-expiry guidance introduced in #417. Clients parsing the response gain `deadline_at`, the server's absolute ISO 8601 expiry, alongside the existing `deadline_seconds` when the server reports a valid expiry; statuses, error codes, and the 60-second purpose window are unchanged.
- On a deployment with `ALPACON_MCP_ENV` set to `staging` or `dev`, every tool's `region` parameter also accepts `dev`, the region `list_workspaces` reports there (#434). Since #404 the SDK refused `region: "dev"`, so a client that passed back the region it had just been given failed with `Input should be 'ap1' or 'us1'`. Production publishes `ap1` and `us1` only, as before; a client has nothing new to handle.
- The `enabled_extensions` description on `update_workspace_preferences` no longer claims that narrowing the list fails with HTTP 402, and now states which additions Alpacon server 2.44.0 and later refuse, including the `ip` that `dns` and `proxy` require (#350). The two 400s it names, `workspace_extension_requires_extension` and `extension_not_available`, now append a hint to `message` saying what to change, and `get_workspace_preferences` documents the `extensions` field (`id`, `available`, `allowed`). Responses are unchanged, so a client needs no new handling.

## [1.21.0] - 2026-10-29

### Added

- The command pre-approval ledger tools can be served in remote mode (streamable-http) when the operator sets
  `ALPACON_MCP_REMOTE_LEDGER=true` (#362). A ledger call without a usable ledger token asks the MCP client to sign
  in again through a 403 `insufficient_scope` challenge naming `ledger:<workspace>`; the OAuth proxy then obtains a
  ledger token for that person and carries it, encrypted, in the access token it hands that one client. The
  returned access token can therefore be an opaque `amcpl1.` value rather than an Auth0 JWT, and when the client
  cannot step up the tool returns `authorization_required` without a `verification_uri`.
- A coded refusal's `gate`, `missing`, `next` and `hint` now ride the error result as sent, and a server `hint` replaces the local hints, `recovery_hints` included; without one, a known `gate` or `missing` class picks a local hint that says whom to ask (#242). A rejected command on `execute_command`, `execute_file` and `list_commands` carries `rejection_cause`, `rejection_gate` and a new `rejection_hint`, and a rejected `command` item on `work_session_timeline` carries `rejection_hint`. A client parsing `message` sees two changes: a rejected command's message ends with its hint, an older server's rejected command included, and a refusal whose `gate` or `missing` this client recognizes no longer carries `recovery_hints` or `related_tools`. An older server's other errors are unchanged, and a current server's feature-lock 402 now also carries the `gate: "plan"` it sends.
- `list_latest_metrics` accepts `metric_severity` and `-metric_severity` ordering and preserves
  row `metric_severity`, cell `threshold` and `operator`, and envelope `summary` fields (#397).
  Clients parsing responses see these new keys, including permission-dependent nulls; no
  existing fields are removed. Severity ordering and these fields require a server deployment
  that supports them; earlier deployments ignore that ordering (the default order applies) and omit the fields, as does a caller without `alert:read` for the ordering.
- Command pre-approval ledger tools (#362): `get_ledger_capability`, `list_ledger_entries`,
  `revoke_ledger_entry`, `revoke_ledger_entries`, `disable_ledger_entry`, `list_ledger_admins`, and
  `revoke_ledger_admin`, in a new `ledger` toolset. They manage Pre-approved commands and Command ACL admins on a workspace whose
  `command_acl_surface` is `ai`. They are served over stdio, and in remote mode as the entry above
  describes; a call that reaches one where they are not served is refused before any
  sign-in is read. Over stdio the first call returns a new `status` value, `authorization_required`, carrying a
  sign-in link a person must open before the call is retried, so a client branching on `status` has to handle it.
  `list_ledger_entries` still accepts `principal_type: "api_token"` to find older personal API token
  entries for revocation by ledger entry ID.
- `execute_command`, `state_command_purpose` and `list_commands` now recognize a command the server refused because its line carries a script body, which can happen when the workspace approval policy blocks script bodies (`rejection_cause: "use_file_execution"` on the command row, read after verification rather than from a submit-time 4xx) and return `error_code: "use_file_execution"` with a `next_action` to rerun the script through `execute_file` with `write_file: true` on the same server and account (#358). A client parsing the response sees the new `error_code` on the `execute_command` error and on refused `list_commands` entries; for `execute_command_multi_server`, only the refused servers should be resubmitted.

### Changed

- Every remaining rule that binds one argument now sits on that argument's schema description instead of the tool description (#175): the shared `workspace`, `servers`, `server_ids` and `session_id` arguments carry one description each, and every other argument that had such a rule (for example `expires_at`, `cursor`, `force`, `purpose` and the `update_workspace_preferences` fields) carries the sentences that used to open or close its tool's description. Tool descriptions keep the behavior, cost and routing guidance. Arguments and responses are unchanged, so a client has nothing new to handle.
- Every `server_id`, `region` and `work_session_id` argument now carries its rule as a parameter description (#175): `server_id` is a UUID, never a server name; `region` names what an omitted value resolves to; `work_session_id` states the audit link, which callers the server requires it from, and the `ALPACON_WORK_SESSION` fallback. The `work_session_id` sentences are removed from the descriptions of `execute_command`, `execute_command_multi_server`, `execute_file`, `webftp_session_create`, `webftp_upload_file`, `webftp_download_file`, `webftp_bulk_upload` and `webftp_bulk_download`. Arguments and responses are unchanged, so a client has nothing new to handle.
- The rules that bind one argument now sit on that argument's schema description instead of the tool description (#175): `description` and `scopes` on `work_session_create` and `work_session_update`, and `command` on `execute_command` and `execute_command_multi_server`. The four tool descriptions drop those sentences and keep the cost and routing guidance; the parameter descriptions also add rules the tool descriptions never stated: `command` must not be empty or whitespace-only, `sudo` scope is requested only when the work requires root, `work_session_update`'s `description` asks for the same specific statement as create's, and its `scopes` replaces the whole scope list. Arguments and responses are unchanged, so a client has nothing new to handle.
- Sudo tool descriptions, denial hints, and next actions now describe the policy as session-authorized sudo and name the `session_authorized` field a human sets on the Work Session's sudo policy in the Alpacon web console. `request_sudo_policy` still cannot carry that field; tool names, parameters, error codes, and response shapes are unchanged, so clients parsing responses have nothing new to handle.
- Auth0 settings now use `AUTH0_ALPACON_DOMAIN`, `AUTH0_ALPACON_LOGIN_CLIENT_ID`, `AUTH0_ALPACON_LOGIN_CLIENT_SECRET`, `AUTH0_ALPACON_USER_AUDIENCE`, `AUTH0_ALPACON_MFA_AUDIENCE`, and `AUTH0_ALPACON_NAMESPACE`, with the legacy names accepted as fallbacks and a deprecation warning once per process per variable. The legacy names will be removed in a later release; defaults, seal-key derivation, and response shapes are unchanged, so clients parsing responses have nothing new to handle.
- Command ACL guidance distinguishes the service token page in the web console from the tools for older personal API token entries. Command recovery hints offer ledger tools when the MCP server registers them.
- Remote mode reads the JWT and the workspace security settings more strictly, only for values the Alpacon API server and Auth0 do not send. A token whose `sub` or `scope` is not a string, or whose `exp` is not an integer, is refused, where a string `exp` used to be accepted. A malformed security setting takes its strictest reading: an `mfa_required_actions` that is not a list of strings requires MFA for every action, an `allowed_mfa_methods` that is not a list of strings lets no method satisfy MFA, and a non-numeric or boolean `mfa_timeout` counts no MFA as fresh. `list_workspaces` reports a non-string `auth0_id` from the workspaces claim as an empty string. In local mode, a top-level `token.json` value that is not an object, such as a `_comment` key, is no longer counted as a region or reported by `list_workspaces`, where it used to appear as a workspace named after its key, and saving a token keeps it in the file.
- A plan-limit error (a 402 with `gate: "plan"`, or with no `gate` and a legacy `*_limit_exceeded` code from an older or self-hosted server) now reports `next` as null when the server body carries a non-string `next`, where the value used to be passed through unchanged. The Alpacon API server sends a string path or null, so a client that already reads `next` as a string or null has nothing new to handle.
- The WebFTP and command tools now check the type of each response field they read, and the metrics tools check each metric row field they read (`timestamp`, `usage`, the disk `device`, `mount_point` and byte counts, the traffic `interface` and rates). A body of the wrong shape returns an error whose message contains `Unexpected upstream response shape:` followed by each bad field's path, where several of these reads used to say `Expected a JSON object from upstream, got <type>`; a WebFTP transfer answer without an `id` is now such an error before any bytes are uploaded. `webftp_bulk_download` and the device lookup in `get_disk_usage` now return this error for a non-object body instead of answering as if no URL or no device came back, and `execute_file` reports it as `file_read_failed` or `file_write_failed`. `get_server_metrics_summary` now marks a metric whose `results` is not a list as unavailable instead of failing the whole summary. The error response shape is unchanged; a client matching the old message text has to match the new one.
- Every tool's `region` parameter now publishes its accepted values, `ap1` and `us1`, and defaults to null instead of an empty string; leaving it out still resolves the region from the workspace, and `list_workspaces` still lists every region. A client that sends `region: ""` must omit the field or send null instead, since the SDK now refuses an empty string, like any other value outside the two, with a tool error before the call runs, where it used to resolve the region or return a `validation` error response.

### Fixed

- `acknowledge_alert` now answers a repeat acknowledgement by the same user with `status: "success"` and `already_acknowledged: true` instead of an error, when alpacon-server (2.35.0 or later) refuses it with `alert_already_acknowledged` (#191). That call records nothing and its response omits the existing `action_type`, so a client branching on `status` should read `already_acknowledged` and call `get_alert` for the recorded `action_type`; every other `400` is still an error, and the tool's `idempotentHint` is now `true`.
- `get_disk_io` and its `alpacon://metrics/{region}/{workspace}/{server_id}/disk-io` resource no longer fail with HTTP 400 `api_insufficient_data` when no `device` is given: they read the alphabetically first device with data in the last day, or return an error when there is none (#413). The response gains `devices`, the sorted device list when `device` was omitted or blank and null otherwise, so a client on a multi-disk server should read it and call again per device. `get_disk_usage` now picks its discovered device the same way, where it used to take whichever the server listed first.
- Every `alpacon://` resource now publishes its tool's description, the text `tools/list` shows, instead of the tool function's docstring, so every resource description changes (#407). The descriptions of `get_server`, `get_collection_profile`, `get_top_servers`, `get_server_metrics_summary`, `list_latest_metrics`, `get_alert_rule_recipients`, `list_rule_overrides`, `list_alerts`, `get_alert` and `list_workspaces` gain the response-reading notes their docstrings alone carried. The field is free text, so a client has nothing new to parse.
- `webftp_download_file` now waits for the host to transfer the file before answering, in both modes (#393). Both modes now wait up to `ALPACON_MCP_WEBFTP_DOWNLOAD_TIMEOUT` and can return `download_failed` or `download_timeout` where they used to return success, so a client has to handle both; a create response with no download URL, which used to be polled in remote mode and reported as a created request in local mode, now fails at once with `download_failed`. Remote mode no longer hands out a URL before the file is behind it, except on `download_timeout`, which carries `download_url` for use once `webftp_check_status` reports the download completed; local mode no longer replaces an existing file at `local_file_path` unless the transfer is confirmed, and `execute_file` with `read_from_server` no longer reports `file_read_timeout` for a read that finished in time. A scoped token without `command:read`, such as one from the `file_download` or `file_transfer` preset, is no longer refused: both tools then wait on the transfer status alone and fetch the file only once it reports success.
- A `POST` or `PATCH` is no longer resent after its request may have reached the server: a read or write timeout, a broken connection, a 5xx, or an unexpected error such as a 2xx whose body cannot be read now returns at once, and only a request that never reached the server is retried—no connection opened or came free from the pool, the proxy refused the tunnel, the URL scheme cannot be sent, or the server answered 503 `auth_verification_unavailable`, which it sends before any view runs (#392). A timed-out `execute_command`, `execute_file`, or `execute_command_multi_server` submission used to post the command again, so the host could run it twice. Every POST or PATCH tool error that may have acted now carries `outcome_unknown: true` and no `recovery_hints`, and a command error also tells the caller to check `list_commands` before resubmitting; a client that retried any write on error has to check first.
- In remote mode, the MFA pre-check now reads a workspace whose `mfa_timeout` is null as the server does, as 3600 seconds. It used to fail the comparison and treat every completed MFA as stale, so a call needing MFA kept asking for re-authentication. Responses are unchanged.

## [1.20.0] - 2026-10-25

### Changed

- The `get_workspace_preferences` description now marks the `auto_agent_upgrade` response boolean as deprecated and due for removal from the server response (#292). Clients should read `agent_rollout_policy`; the current response shape is unchanged.

### Removed

- BREAKING: `update_workspace_preferences` no longer accepts `allowed_domains`, which the server already ignored (#377). The SDK drops this argument before the request: a call that sends only it returns `No update data provided`, while other fields in the same call are still sent. The response shape is unchanged.

## [1.19.0] - 2026-10-25

### Removed

- BREAKING: `update_workspace_preferences` no longer accepts the deprecated `auto_agent_upgrade` boolean; use the existing `agent_rollout_policy` object instead (`{"mode": "manual"}` replaces the old `false`) (#376). Responses no longer include the alias-specific `deprecation_note`; the preferences response shape is otherwise unchanged. The SDK drops the alias before the request: a call that sends only it returns `No update data provided`, while other fields in the same call are still sent.

### Fixed

- When Auth0 returns an error to `/oauth/callback` without an `error_description` and no client `redirect_uri` is known, the JSON error now carries `error_description: ""` instead of `null`. RFC 6749 allows the field to be absent or a string, never null; a client that read the field as nullable needs no change (#372).

## [1.18.2] - 2026-10-23

### Added

- `execute_file` gained an optional `write_file` (boolean, default `false`) that writes `content`
  to `path` on the host through WebFTP, then submits the same bytes once the host reports the file
  written, and an `overwrite` that lets it replace an existing file (#360). A client parsing errors
  sees two new `error_code` values, `file_write_failed` and `file_write_timeout`, neither of which
  has submitted anything; the API reference has the ownership and refusal rules. With this and
  `read_from_server`, `commands` alone reaches WebFTP, so leaving `webftp` out of `--toolsets` no
  longer keeps file transfers from the agent.
- `execute_file` gained an optional `read_from_server` (boolean, default `false`) that reads the
  script already at `path` on the host and submits its exact bytes, so `content` is no longer
  required (#360). A client parsing errors sees three new `error_code` values,
  `file_exec_invalid_options`, `file_read_failed` and `file_read_timeout`, none of which has
  submitted anything. A held `execute_command` response may now carry an `execute_file_suggestion`
  object, whose `arguments.interpreter` is `null` with an added `interpreter_name` and `instruction`
  when the held line names a bare interpreter.

### Changed

- The `file_exec_unsupported_agent` hint and the `execute_file` description now name alpamon 2.8.3,
  the first release that reports its capabilities, instead of 2.6.0, and separate two cases: an agent
  older than 2.8.3 reports no capabilities (upgrade it), while one already on 2.8.3 or newer has no
  file lane on that platform, such as Windows (upgrading does not help; use `execute_command`). The
  `error_code` is unchanged, so a client parsing the response has nothing new to handle.

### Fixed

- `create_command_acl`, `update_command_acl`, and `delete_command_acl` explain HTTP 405 `command_acl_moved` when the server uses the command pre-approval ledger. The guidance points service token changes to the web console and older personal API token revocations to `revoke_ledger_entry` by ledger entry ID. Clients keep parsing the same fields.

## [1.18.0] - 2026-10-14

### Added

- `install_pam` (`server_id`, `workspace`, `region`): install the `alpamon-pam` package as root
  through the host's package manager on a host provisioned with alpamon alone, a no-op when the host
  is already current; it wraps the new `install_pam` value of
  `POST /api/servers/servers/{id}/actions/` (alpacax/alpacon-server#4239), **requires an
  alpacon-server release carrying that action**, takes no `force` because it is not disruptive, and
  needs the workspace's "Use sudo with MFA" setting on. A client parsing these errors sees three new
  `error_code` values, each a plain `status: "error"` to act on: `server_pam_install_unsupported`
  (400: the host has no package path—macOS, Windows, or a package manager Alpacon does not drive),
  `server_pam_install_requires_sudo_with_mfa` (400: sudo with MFA is off—turn the setting on; or
  this deployment cannot complete its step-up—the workspace cannot fix this, report it to the
  operator) and `server_pam_install_in_progress` (409: an install is already pending on that
  server; try again after it finishes).
- Over stdio, when the client sends no `clientInfo` name, the agent is declared to the server from
  the same environment markers the Alpacon CLI reads (`AI_AGENT`, `CLAUDE_CODE_CHILD_SESSION`,
  `CODEX_THREAD_ID` and the rest of the CLI's table). A `clientInfo` name always wins, and the SSE
  and streamable-HTTP transports never read the environment. Tool responses are unchanged.
- `work_session_create` gained an optional `target_account_username` (string), sent to the server
  as `target_account_username` only when given, so an agent can have an account such as `root`
  approved with the session (#343). An existing caller's request is unchanged.
- `work_session_records` (`session_id`, `websh_session_id`, `workspace`, `cursor`, `page_size`,
  `region`): read one page of a websh terminal recording captured inside a Work Session, as
  `{added_at, record}` chunks oldest first (#347). Wraps
  `GET /api/work-sessions/sessions/{id}/records/?session=<websh session id>`
  (alpacax/alpacon-server#4142) and **requires alpacon-server 2.42.0 or later**. It closes the gap
  `work_session_timeline` left when it stopped carrying recordings: the timeline names the sessions
  that have one, as `websh_session` items whose `id` this tool reads. Unlike the timeline and the
  audit lists it does not walk the cursor—one call is one request, and `data` is the server's page
  as it stands (`count`, `next`, `previous`, `results`) with no `pagination` object, because one
  page is already bounded at roughly 2 MiB of rendered chunks and merging ten would put tens of
  MiB in one response. Pass `data.next` back as `cursor` and stop when it is null; a page holding
  fewer items than `page_size` is not the end, since a byte budget cuts pages too. `page_size` is
  1 to 16 (default 8), and a value outside that range is refused locally with
  `error_code: "validation"` before any request. A 400 carries `error_code: invalid_input` for a
  missing or malformed `session`, a 404 means the websh session is not in this Work Session, is a
  tunnel, or is outside what the caller may see, and a 402 (`workspace_plan_update_required`)
  means the workspace is on the Free plan, which cannot read a recording whole, or that the
  session is older than the plan's audit window.

### Changed

- `execute_file` and its `file_exec_reuse_exceeds_max` hint now state that standing approvals
  always expire: the workspace ceiling is 1 to 366 days (default 90), a requester may propose a
  shorter `reuse_days` but never a longer one, omitting it proposes no duration (the approver may
  still grant reuse up to the ceiling), and a proposal above the ceiling is refused. The previous
  wording said an omitted `reuse_days` could run with no expiry when the workspace had no ceiling.
- `work_session_timeline` now asks the server for a paged timeline, follows the cursor for up
  to 10 requests, and reports the walk under a top-level `pagination` object as the audit tools
  do (#325): check `pagination.complete` before treating a result as the whole session, since a
  result stopped at the bound holds the start of the session and not its end. `data` is now the
  walk's `{count, results}` envelope with `count` null, and a server that predates the paged
  timeline is reported `stopped_because: unpaginated_server` with `complete: true`.
  `include_records` is retired and any value is refused with `error_code: "validation"` rather
  than dropped; the refusal and the tool description now point at `work_session_records`, which
  reads a recording one page at a time (#347).

### Fixed

- In remote mode, a tool call that needs MFA now answers 403 with `WWW-Authenticate: Bearer error="insufficient_scope", scope="... mfa"` instead of 401. MCP clients answer a 401 by refreshing the token first and drop its scope while the refresh succeeds, so the browser MFA flow never started and the refreshed token was refused again ("Server returned 401 after re-authentication"); on `insufficient_scope` they skip the refresh and authorize with `mfa`. This covers both the existing `auth_mfa_required` step-up and the new `auth_token_mfa_missing` from alpacon-server (the token was issued without the workspace's sign-in MFA), which is now recognized as an MFA signal too. A client without step-up support sees a 403 where it saw a 401. In stdio and SSE mode, which have no browser re-authentication, the tool answers `auth_token_mfa_missing` with `message: "MFA verification required"` instead of the raw HTTP error; the response keeps its `status: "error"` shape.
- An `AI_AGENT` version now reaches the server in the case it was given: `my-agent/1.0.0-Beta.1`
  is declared as version `1.0.0-Beta.1`, not `1.0.0-beta.1`. Only the agent name is lowercased.

## [1.17.0] - 2026-10-09

### Added

- A finished command whose `error_phase` starts with `file_` now carries an `error_phase_hint`
  in `execute_command`, `execute_file` and `list_commands`: one sentence on what happened and what
  to do next, for `file_hash_mismatch`, `file_payload_invalid`, `file_open_failed`,
  `file_exec_unsupported` and `file_too_large`. An unrecognized `file_*` phase gets a generic
  file-lane hint; every other phase is unchanged.
- `execute_file` gained an optional `reuse_days` (integer, 1 to 366): a proposed number of days
  for which the approver should let the same unchanged file be rerun without a new review
  (#323). It is sent as `file.reuse_days` only when given, so an existing caller's request is
  unchanged and a server that predates the field ignores it. A client parsing errors sees two
  new `error_code` values, `file_exec_invalid_reuse_days`
  (outside 1 to 366, also refused locally) and `file_exec_reuse_exceeds_max` (past the workspace
  ceiling; the server refuses rather than shortens), each a plain `status: "error"` to act on.

### Changed

- `list_activity_logs`, `list_server_logs`, and `list_webftp_logs` now take `cursor` instead of
  `page`, which alpacon-server's cursor paginator ignored, so page two used to return page one
  again (#325). Each call follows the cursor for up to 10 requests and merges the pages; `data`
  drops `next` and `previous`, and a new top-level `pagination` object reports the walk, so check
  `pagination.complete` before treating a result as the whole list. A `page` argument is now
  dropped without an error; see `docs/api-reference.md` for the `pagination` fields and resume.
- `delete_certificate_authority`'s description now matches alpacon-server after alpacax/alpacon-server#4057 (#333): a CA that has received a certificate sign request can no longer be deleted, and the call surfaces `error_code` `cert_authority_cannot_be_deleted` with the CA and its records kept. The description points to `unregister_server` on the CA's server for retiring such a CA. A client that treated the delete as always succeeding must handle the new 400.

## [1.16.2] - 2026-10-04

### Fixed

- In JWT mode, a `workspace` argument that is a renamed URL slug is now resolved to the workspace's fixed `schema_name` through the account service lookup before it is matched against the token claims. An argument that already equals a claim's `schema_name` makes no network call; the lookup is skipped when `ALPACON_ACCOUNT_URL` is unset, and any lookup failure keeps the previous rejection. Tool responses keep their shape, so a client parsing them needs no change. `list_workspaces` still reports each domain from `schema_name`, since the token claims carry no slug.

## [1.16.1] - 2026-10-02

### Fixed

- A 503 with `auth_verification_unavailable` from alpacon-server (it could not check the credential during an identity provider, cache or database outage) now reaches the agent as `error_code` with a hint to retry shortly and not to re-authenticate. The call was already retried; only the code was dropped once retries ran out. A 5xx result now carries `error_code` when the server sent one, never the raw response body, and `get_server_metrics_summary` reports it per section with the same hint.

## [1.16.0] - 2026-10-01

### Added

- `initialize` and `server/discover` now report the package version in `serverInfo.version`, which was previously an empty string (#144). A client that parsed the empty value as "unknown" will now see a real version string.

### Changed

- The CPU, memory, disk, and network usage tools, the interface lookup behind `get_server_metrics_summary`, and `webftp_check_status` now return an error when upstream answers with a bare JSON scalar (#236), and all but `webftp_check_status` also when a paginated body's `results` is not a list; they used to report "no data", or a transfer still in progress. The WebFTP upload, download, and bulk tools already failed on such a body with a generic error and now name the unexpected body type instead. Object and list bodies behave as before; a client parsing these responses may now see an `error` status where it used to see an empty result.
- `list_servers` error responses now carry the upstream `code` the way every other server tool does (#237): an ordinary coded 4xx adds `error_code`, a WorkSession gate code adds `code` and `next_action`, a code with a known hint appends that hint to `message`, and a 402 plan-limit response returns the plan-limit shape (`error_code`, `gate`, `axis`, `next`, `requires_human_approval`, `next_action`). The success response is unchanged; a client parsing `list_servers` errors may now see those fields.
- Tool descriptions now match what the tools do. `work_session_create` names `work_session_id`, the parameter `execute_command` takes, and says a session that needs approval returns `pending_approval` until a human approves it; `webftp_upload_file`, `webftp_bulk_upload`, and `webftp_bulk_download` say they return `remote_mode_unsupported` in remote mode, where the MCP server cannot reach your local filesystem; `duplicate_api_token` says the copy drops scopes that can no longer be granted and caps expiry at the workspace maximum; and the pending-approval guidance lists `completed` among the states that mean stop polling. The `remote_mode_unsupported` error message now names the tools that work in remote mode; the codes are unchanged, so a client parsing responses needs no change.
- `webftp_upload_content` now rejects file content over 3 MiB decoded with a tool
  error naming the limit and the size sent, instead of relying on the transport
  to reject it (#144). The check only applies on streamable-http and SSE, the
  transports the SDK's request-body cap actually constrains; stdio is unaffected.
  MCP SDK 2.x added a 4 MiB request-body cap on streamable-http/SSE that didn't
  exist under SDK 1.x; the ASGI limit is now raised to 5 MiB so a too-large
  request reaches this check rather than failing as a bare HTTP 413 with no
  JSON-RPC body. A request far larger than 3 MiB (roughly 3.75 MiB of file bytes
  and up, once base64 envelope overhead is included) still gets that plain-text
  413 before reaching the tool at all; use `webftp_upload_file` in local mode
  for such files. The upload path's design is being reconsidered in #275.
- MCP SDK 2.x also changed two error shapes clients should account for (#144): a
  `resources/read` on an unknown URI now returns JSON-RPC code `-32602`
  (invalid params) with `error.data.uri` set, instead of `0`; and an unknown
  method now returns `-32601` (method not found) instead of `-32602`.
- The auth error middleware now streams the response instead of buffering it in
  full, so a long-lived tool call is no longer held back from the client until it
  finishes (#144). Nothing else about the response changes: on a second upstream
  401 within the cooldown window the app's own response still passes through.
- A plan-limit 402 (`gate: "plan"` with an `axis`, or, from an older or self-hosted
  alpacon-server, a gate-less `server_limit_exceeded`, `user_limit_exceeded`,
  `application_limit_exceeded`, `websh_limit_exceeded`, `webftp_limit_exceeded`, or
  `websh_share_limit_exceeded`) now comes back as a structured result—`error_code`, `gate`,
  `axis`, `next` (passed through unmodified), `requires_human_approval: false`, and a
  `next_action` telling the agent not to retry and what to tell the user, with a console
  billing link when the workspace host resolves to one (#296). A client parsing error
  responses should check for `axis` before falling back to generic error handling. A feature
  lock (`gate: "plan"` with no `axis`) is unaffected and keeps its existing generic-error
  handling.

### Removed

- BREAKING: the `owner` filter on `list_webhooks` (alpacax/alpacon-server#3647). A server
  carrying alpacax/alpacon-server#3925 ignores `?owner=`, so the filter would have answered an
  unfiltered list; a client still sending `owner` now has it dropped and gets every webhook. Those
  servers return no `owner` on a webhook either, so `list_webhooks` and `get_webhook` results
  carry none.

### Fixed

- The tool entry log no longer writes the command a call runs (#311). It writes an argument's value
  only for a reviewed set of identifiers, names, paths, enums, filters and timestamps
  (`_LOGGED_VERBATIM_KEYS`); every other argument, `command`, `commands`, `search` and
  `search_query` among them, keeps its key and is recorded as `<str len=N>`, `<list items=N>` or
  `<dict items=N>`, so a credential typed inline on a command line never reaches the log. At DEBUG
  the HTTP client records request and response bodies and query parameters by field name and size,
  and headers by name; an upstream 4xx or 5xx error body is logged by field name, not text. httpx
  and httpcore now log warnings and errors only, the MCP SDK nothing below INFO, and the uvicorn
  access log drops query strings, since those write request URLs with their query, each client
  message, and the OAuth callback's authorization code. Nothing changes for a client, but an
  existing `logs/alpacon-mcp.log` can hold commands as they were typed.
- A client-supplied value can no longer start a second log record (#310). The stderr and file sinks,
  uvicorn's own records included, escape every control character in a message and indent each line
  of a traceback, and the OAuth
  callback `error` and `error_description`, a mismatched `client_id`, a JWT `kid`, and JWT claim
  values are escaped and bounded where they are logged. Nothing changes for a client.
- `get_server_metrics_summary` now reads disk usage and network traffic for the root partition (a non-virtual one when several exist) and the first active interface (a non-virtual name such as `eth0` before `docker0` or `br-…`), and reports a failed or empty lookup in `metrics.disk.error` or `metrics.network.error` (#298). `get_network_traffic` now requires `interface`, an interface ID, so its resource URI is now `alpacon://metrics/{region}/{workspace}/{server_id}/network/{interface}`. The CPU, memory, disk, and network metrics now report the newest sample as `current` and a `time_range` running oldest to newest, so a client reading `current` sees different values, and because the realtime endpoints keep only 12 hours, the CPU, memory, disk usage, disk I/O, and network tools now default to the last 12 hours, with `hours` defaulting to 12 and capped at 12 (it was 24 and 168).
- `webftp_check_status` now returns a `message` naming the transfer state—still in progress, completed, or failed with the server's own message when it gives one (#247). The top-level `status: "success"` only means the status call itself succeeded, and a running transfer used to come back as `{"success": null, "message": null}` with no words at all. `data` is unchanged, so a client already branching on `data.success` needs nothing new.

## [1.15.0] - 2026-09-27

### Added

- `preview_alert_rule` (`workspace`, `rule_id`, `servers`, `window_s`, and the `create_alert_rule`
  fields minus `name` and `is_default`, `region`): replay an alert rule, saved or not, over up to
  seven days of stored samples and report the episodes it would have raised, how many would have
  interrupted someone, and who would receive them, without storing anything (#288). Wraps
  `POST /api/metrics/alert-rules/preview/`; a server without that endpoint refuses the request. The
  preview's four limit codes (`metrics_alert_rule_preview_window_too_long`, `_too_many_servers`,
  `_too_many_samples`, `_servers_required`) surface as `error_code` with a hint naming what to
  narrow, and `server_not_found` surfaces as `error_code` as elsewhere.

### Changed

- `restart_agent`, `upgrade_agent`, and `update_information` now state in their description and
  docstring that the server's action endpoint accepts only these three actions (#290).
- BREAKING: `work_session_extend` now requires `reason` (#294): a short justification the
  human approver judges the request by, sent on every request, including one an auto-approve
  lane extends directly. A call that omitted `reason` before now fails with a `TypeError`
  at the tool boundary instead of extending the session. Whether the extension applies
  immediately or waits for approval follows the workspace's approval policy, the same rule
  `work_session_create` uses—an auto-approve lane still returns a normal success, but any
  other lane now queues an extension request and the tool returns `status="pending_approval"`
  instead of applying it; the session's `expires_at` stays at its prior value until a human
  decides out-of-band. Poll `work_session_get` until `expires_at` changes to see the outcome.
  A blank `reason` now surfaces as `error_code: work_session_extension_reason_required` with
  an actionable hint instead of an opaque `400`. Matches alpacon-server's extension-approval
  change (alpacax/alpacon-server#3805); this must ship in the same MCP release as, or
  before, the server release that enforces it.
- `get_workspace_preferences` and `update_workspace_preferences` now read and write
  `agent_rollout_policy` (#292), the workspace's agent-upgrade rollout policy:
  `{"mode": "latest"|"n_minus_1"|"manual", "window": {"days": [0-6, Monday is 0],
  "start_hour": 0-23, "length_hours": 1-24, "timezone": "<IANA>"}}`. A write may name
  only part of the object; whatever it leaves out keeps its current value, and the
  shape is validated locally—naming an unknown key, an out-of-range hour, a duplicate
  day, or an unrecognized timezone fails before any request is sent. `update_workspace_preferences`
  no longer sends `auto_agent_upgrade` to the server. Choosing `n_minus_1` while this
  deployment has no pinned agent-upgrade targets enabled comes back as a readable
  `error_code: preferences_agent_rollout_mode_unavailable` instead of an opaque `400`;
  the window validation codes (`preferences_agent_rollout_{policy,mode,window_days,
  window_start_hour,window_length,window_timezone}_invalid`) surface the same way.

### Removed

- BREAKING: `shutdown_agent`, `upgrade_system`, `reboot_system`, and `shutdown_system` (#290,
  #291). Privileged power operations on a host or its agent—a shutdown, a reboot, an OS-level
  package upgrade—now go through a Work Session with sudo, MFA, policy, or approval, and
  recording, rather than a one-click action. The four action verbs were removed from the
  server's action endpoint, which answers a removed action with `400`; a caller still naming
  one of these tools gets a `Tool not found` error instead of the action it used to perform.
  `restart_agent`, `upgrade_agent`, and `update_information` are unaffected; for the host
  upgrade/reboot flow, see "Keeping hosts current" in [examples.md](docs/examples.md).

## [1.14.0] - 2026-09-22

### Added

- `list_latest_metrics` (`workspace`, `region`, `search`, `groups`, `tag`, `is_connected`, `state`,
  `ordering`, `page`, `page_size`): the latest CPU, memory, disk usage, disk I/O and network reading
  for many servers in one request, one row per server. Wraps `GET /api/metrics/latest/`
  (alpacax/alpacon-server#3654) and **requires alpacon-server 2.37.0 or later**. It is the servers
  list with five metric cells added — filters, search, and pagination are `list_servers`'s own, plus
  `state` (`stale`, which includes `no_data`, or `no_data` alone) and `ordering` (any of `name`,
  `starred`, `sampled_at`, or a metric family by its hyphenated wire name or underscore spelling,
  `-`-prefixed for descending; both `state` and `ordering` are validated client-side before the
  request is built). Each metric cell carries `value`, `unit`, `sampled_at`, `device`, `collected`,
  `reason`, and `interval_s`, with `value`/`sampled_at`/`device` null when nothing is stored for
  that family. `get_server_metrics_summary`'s description now says explicitly that it answers for
  one server; use the new tool for many servers at once. Two new resources proxy it:
  `alpacon://metrics/{region}/{workspace}/latest` and
  `alpacon://metrics/{region}/{workspace}/latest/stale` (pinned to `state=stale`).

### Changed

- `work_session_timeline` now defaults `include_records` to false, so websh terminal records are omitted unless requested (#286). A client that relied on the previous default must now pass `include_records=True` to keep seeing those records. Superseded by #325: `include_records` is now refused, and a recording is read with `work_session_records`.

## [1.13.0] - 2026-09-17

### Added

- `create_alert_rule` and `update_alert_rule` gained `notify_email` (`all`, `admins`,
  `group_members`, or `none`; validated against those four choices before the request is built)
  and `notify_slack_channel` (boolean), matching the alert-rule notification-destinations feature
  in alpacon-server (alpacax/alpacon-server#3594, deployed in server 2.35.3). Both are optional and
  sent only when given, so an existing caller's request is unchanged; omitted on create, the server
  default (`all`, `notify_slack_channel: true`) applies, and omitted on update the rule's current
  value is left alone. Only a human caller may set either field—the server refuses a service-token
  or agent write naming one with a 400 (`metrics_alert_rule_destination_not_allowed`), and
  `severity: "info"` suppresses the mail and the channel post regardless of what these two say.
- `get_alert_rule_recipients` (`rule_id`, `workspace`, `region`): preview who an alert rule would
  notify, as counts only—never names. Wraps `GET /api/metrics/alert-rules/{id}/recipients/`, added
  in alpacon-server (alpacax/alpacon-server#3618) and **requires alpacon-server 2.36.0 or later**.
  Returns `email` (`mode`, `count`, `reasons` with `admins`/`group_members`/`owner`—these overlap,
  so they need not sum to `count`), `slack_channel` (`enabled`, `connected`—both stay as configured
  for an info-severity rule even though info posts nothing), and `event_subscriptions`. A 404 while
  the rule itself reads fine through `get_alert_rules` means every server the rule is attached to
  is outside what the caller can see, not that the rule is gone; a rule attached to no server
  answers zeros instead.
  A new `alpacon://alert-rules/{region}/{workspace}/{rule_id}/recipients` resource proxies it.

## [1.12.0] - 2026-09-16

### Added

- `list_rule_overrides`, `get_rule_override`, `create_rule_override`, `update_rule_override`, and
  `delete_rule_override` tools against `/api/metrics/rule-overrides/` (#244): a per-server departure
  from a workspace alert rule, keyed on `server` and `rule`, with `threshold`, `recovery_threshold`,
  `duration_s`, and `enabled` as nullable per-field overrides—a field left unset keeps the rule's
  own value, and `enabled=false` exempts the server from the rule entirely. At most one override per
  `(server, rule)` pair; the server refuses a second. `get_collection_profile`: what a server
  collects and at what cadence, wrapping `GET /api/servers/servers/{id}/collection-profile/`.
  Read-only and not gated behind the metrics extension, so it answers on every plan; `core[]` and
  `metrics[]` entries carry `interval_s`, `last_sample_at`, `collected`, `scope`, and `reason` when
  not collected, `metrics[]` entries also carry `retention_days`, the core disk-usage entry alone
  carries `latest[]` per-volume readings, and `not_collected[]` entries carry `reason` and
  `unlocked_by`. `update_server` gained `offline_alert_enabled` (boolean), a server's own
  offline-alert toggle independent of any workspace rule; the server refuses it from the host's own
  agent credential. `get_server` and `list_servers` responses can now also carry
  `offline_alert_enabled`—no new handling required for a client that already reads fields it
  recognizes by name. Three new `alpacon://` resources proxy the read-only tools above:
  `alpacon://rule-overrides/{region}/{workspace}`, `alpacon://rule-overrides/{region}/{workspace}/{override_id}`,
  and `alpacon://servers/{region}/{workspace}/{server_id}/collection-profile`.
- `create_alert_rule` and `update_alert_rule` gained `operator`, `duration_s`, `recovery_threshold`,
  `no_data_after_s`, `device`, and `severity`, matching the alpacon-server metrics-extension rule
  shape (#243). All six are optional and sent only when given, so an existing caller's request is
  unchanged; `device` is accepted only for device-scoped targets (disk usage, disk I/O, network),
  and `duration_s=0` (the server default) still fires on a single breaching sample.
- `list_alerts` gained a `resolved` filter (#243): omitted, it returns open alerts only as before;
  `true` returns the resolved history. `list_alerts` and `get_alert` responses can now also carry
  `resolved_at`, `device`, and `severity` from the rule that raised the alert — no new handling
  required for a client that already reads fields it recognizes by name.
- `list_event_subscriptions` and `create_event_subscription` now document two more event types,
  `metric_threshold_crossed` and `metric_threshold_resolved` (#243), which the server already
  accepted once a workspace's metrics extension was enabled. Both carry an `alert_id` pairing the
  crossing to its resolution; subscribing to every server (an omitted `target_id`) needs an admin
  account.

## [1.11.1] - 2026-09-15

### Added

- Actionable hints for two error codes the workspace extension gates return:
  `workspace_extension_plan_required` (402, the workspace's plan excludes the extension that
  owns the endpoint) and `workspace_extension_not_enabled` (403, the plan allows it but a
  workspace admin has not enabled it yet). The metrics, DNS, proxy, and Private SSL extensions
  share these codes (alpacax/alpacon-server#3559) and the body does not name the extension, so
  the hints stay generic. A client already reading `error_code` from an error response needs no
  new handling; the hint text is appended to `message`.

### Changed

- `create_alert_rule` and `update_alert_rule` no longer validate `target` against a
  client-side copy of the server's metric list before sending the request; an unrecognized
  `target` now reaches the server and comes back as its own `400` with an `error_code`
  instead of a local validation error. The client-side list drifted from the server's, so a
  metric the server had added was rejected locally until the tool caught up.
- List filters that are supplied but blank are now forwarded to the API instead of being
  silently dropped (#226), matching the rule #200 established. Affects `reporter` on
  `list_events`; `status` and `requester_type` on `work_session_list`; `username_filter`
  on `list_system_users`; `groupname_filter` on `list_system_groups`; `package_name` and
  `architecture` on `list_system_packages`; and `partition`, `interface`, and `end_date`
  on the metrics window tools, plus `device` on `get_disk_usage` when a `partition` is
  also given, and unconditionally on `get_disk_io`. A client that passed one of these as
  `""` meaning "no filter" now gets whatever the server does with a blank filter value.
  `server_id`, `limit`, and `page_size` are unaffected: a blank one was already rejected
  before the request was built.

## [1.11.0] - 2026-09-10

### Added

- `execute_file`: run a script that already exists on a server as a verified file (#207, the
  client half of ADR 0053). It submits `POST /api/events/commands/` with a `file` object—`path`,
  `interpreter`, `args`, and the script's `content` byte-for-byte—instead of `line`, so the
  reviewer judges the exact bytes and the agent executes only an on-disk file that hashes to them;
  an approver can then make an unchanged re-run standing, which a `bash /path` line never is. The
  response is the `execute_command` shape plus a `file` object echoing `path`, `interpreter`, and
  `args`, and no `command` or `shell` echo. A client parsing errors sees six new `error_code`
  values (`file_exec_unsupported_agent`, `file_exec_assessor_disabled`, `file_exec_invalid_path`,
  `file_exec_content_too_large`, `file_exec_empty_content`, `file_exec_line_too_long`), each a
  plain `status: "error"` to act on, never a pending approval.
  `execute_command`'s description now points scripts and heredocs at the new tool.

### Changed

- `list_session_analyses`'s `status` and `risk_score`, and `list_approval_requests`'s
  `status`, now forward an empty string to the API instead of silently dropping it (#200).
  A client that passed `status=""` meaning "no filter" now gets whatever the server does
  with a blank filter value, not the unfiltered list it got before.

### Fixed

- `webftp_upload_content` no longer writes the uploaded file into the log (#233). `with_logging`
  logged every argument value in full, and `file_content` carries the base64 payload, so the whole
  uploaded file landed in one INFO line, measured at 1.4 MB of log for a 1 MB upload. The entry
  log now records the payload by its length, replaces a kept string over 256 characters with
  `<str len=N>` and a list or dict over ten entries with `<list items=N>` or `<dict items=N>`, and
  builds the summary only when INFO is enabled. Nothing changes for a client, but an
  existing `logs/alpacon-mcp.log` can hold uploaded file contents and should be treated
  accordingly.
- The entry log no longer records the free text, personal data, environment maps, and config lists
  a tool receives (#233). The payload and free text a person wrote, the webhook and proxy URLs
  that are themselves a credential, personal data, the `env` map that could carry a secret under
  any key, and bulk config lists are recorded by type and size alone; the identifiers, paths,
  filters, and the `scopes` and `presets` a credential was granted are kept. Nothing changes for a
  client.

## [0.10.0] - 2026-09-03

### Added

- `state_command_purpose`, and a `purpose` argument on `execute_command` and
  `execute_command_multi_server` (#186). When the verification gate holds an agent's command
  and asks what it is for (ADR 0052), `execute_command` now reports it as
  `status: "purpose_required"` instead of a result, and `state_command_purpose` answers it.
  A client parsing command responses has to handle that status: it is not a pending approval,
  and no approver has been notified. Three response fields are new: `purpose_truncated` on a
  success whose purpose was cut to the 2000-character ceiling, and `purpose_guidance` plus an
  optional `deadline_seconds` on `purpose_required` — the last is absent when the server
  reports no expiry, so a parser must tolerate it missing.

### Changed

- Arguments that are supplied but blank are now rejected in the tool instead of being
  forwarded to the API (#199). `limit` and `page_size` must be positive integers on every
  tool that takes one, and the `command` on `execute_command` and `execute_command_multi_server`
  and the `command`/`path` match patterns on the ACL tools must not be empty or
  whitespace-only. A client that sent any of these gets a `status: "error"` naming the field
  instead of an opaque 400 or an ACL rule built on a blank pattern.

### Fixed

- The published input schema of every tool behind `@mcp_tool_handler` no longer carries
  `kwargs`, the catch-all the decorator injects the token through (#211). FastMCP did not read
  it as a catch-all and published it as a required string, so a client that sent only the
  documented arguments was rejected with a `Field required` validation error naming `kwargs`,
  and reached the tool only by adding a meaningless `kwargs: ""`. A client that has been
  sending that keeps working, since an unknown property is not rejected, but every client reads
  a different schema now: `kwargs` is gone from `properties` and from `required`, and on
  `list_workspaces`, whose only required field it was, the `required` key is gone entirely.
- `get_server_overview` no longer writes the caller's credential into the log (#211). It used
  to forward its own `**kwargs` into the five tools it fans out to, and by then that catch-all
  held the resolved API token in stdio mode or the raw JWT in remote mode. Each sub-tool bound
  it as `arguments['kwargs']`, a key `_UNLOGGED_KEYS` did not cover, so the entry log wrote
  the credential in cleartext at INFO five times per call, and `utils/logger.py` applies no
  redaction. Nothing changes for a client, but `logs/alpacon-mcp.log` from any earlier
  `get_server_overview` call can hold a live token and should be treated accordingly.
- `list_workspaces` is now registered through `@mcp_tool_handler` like every other tool, so a
  failure comes back as the standard `error_response` envelope instead of an uncaught traceback
  (#201). A malformed `token.json` was the way to hit it. Two things change for a client: an
  unknown `region` value is now rejected with a `validation` error naming the field, where it
  previously returned an empty workspace list; and a failure carries `status: "error"` with a
  `Failed in list_workspaces:` message. `health_check` keeps its raw registration, because it
  has to answer before any workspace or JWT exists, but it now returns the same error envelope
  on failure.
- `list_workspaces` now reports `data.unusable_entries`, the number of JWT workspace claim
  entries dropped for naming no workspace or no region (#201). The Auth0 Action that mints the
  claim writes `region: org.metadata?.region || null` when an organization has no region in its
  metadata, and such an entry authorizes nothing, so it is left out of `data.workspaces`. Without
  the count the workspace simply vanished from the tool whose job is enumeration. A client that
  reads the count can tell a short list from a complete one; it is 0 in local mode and a `region`
  filter does not narrow it.
- `TokenManager` now rejects a `token.json` whose top level is not a JSON object (#201). An
  array or a bare string parsed cleanly and was handed to callers that walk it as a map of
  regions, so the first `.items()` raised an `AttributeError` far from the real problem. Such a
  file is now logged as an error and read as no tokens at all, the same as an unparseable one.
- A JWT `workspaces` claim entry that does not name both a workspace and a region as
  non-blank strings is now dropped instead of being passed on, and the warning names the
  offending fields rather than dumping the entry (#201).
  `list_workspaces` used to report such an entry as a workspace with an empty name and the
  domain `..alpacon.io`, and an entry that was not an object at all crashed the region
  auto-detection with an `AttributeError` that no tool error handler covers, so it reached
  the client as a traceback. A client in remote mode may now see fewer entries than the
  claim carries.

## [0.9.5] - 2026-08-27

### Fixed

- Arguments whose name ends in `_id` are now validated before any request is built: the value must
  be a string matching `[A-Za-z0-9._~-]+` and must not be `.` or `..` (#204). Most of them are
  interpolated into an endpoint path, where `urljoin` resolves `..` as a path climb and carries
  percent-encoded climbs such as `%2e%2e%2f` to the wire still encoded. The rest only reach a query
  parameter or a request body, and are held to the same rule because it picks arguments by the name
  rather than by where the value ends up. A client sending anything else—a separator, a `?` or `#`,
  a trailing newline, or a value that is not a string at all, such as a list—receives the usual
  validation error envelope naming the field instead of a response from another resource.
  `server_id` and `session_id` keep their stricter UUID check, and `work_session_id` is exempt,
  keeping its documented whitespace tolerance.

## [0.9.4] - 2026-08-27

### Added

- `acknowledge_alert`, `attach_alert_rule`, and `detach_alert_rule` tools.
- `list_alerts` gained the `alert_type`, `severity`, and `server_name` filters that
  `AlertFilter` defines.
- `list_webhooks` gained the `owner` and `provider` filters that
  `WebhookViewSet.filterset_fields` already exposed.
- `create_server_note` and `update_server_note` gained `private` and `pinned`, and
  `create_server_note` alone gained `mentioned_users`, which only the create serializer
  reads.
- `rotate_api_token`: regenerate an API token's secret in place through
  `POST /api/auth/tokens/{id}/rotate/` (#140). Unlike `duplicate_api_token`, which mints a second
  token and leaves the original live, rotation overwrites the secret on the same row, so the old
  one stops authenticating immediately with no grace period. The response carries the new secret;
  the token id, name, scopes and ACLs are unchanged. An expiry the token already had survives too,
  but a token with no expiry comes back carrying the workspace maximum, and a token already past
  its expiry is refused with `400 API_TOKEN_ALREADY_EXPIRED`. Paid plans only. The tool is annotated
  destructive rather than idempotent, so a client that auto-retries on idempotent hints will not
  silently invalidate a secret the first call already issued.
- `force` on the two disruptive server actions: `restart_agent` and `upgrade_agent` (#140). The
  server has refused these while a host is busy with an open Websh/WebFTP session or an in-flight
  command since alpacax/alpacon-server#2553, and `force=true` is the only way through. It defaults to
  `false`, so an existing caller sends the same effective request as before; `update_information`
  is not disruptive and gains nothing.
- `request_sudo_policy`: ask for a sudo policy through `/api/sudo/policy-requests/`, which mints an
  approval request an admin has to approve before the policy exists (#140). The tool returns
  `status="pending_approval"` with category `SUDO_POLICY_REQUEST_PENDING`, so a client that already
  branches on the pending-approval shape needs no new handling. Omitting `users` scopes the
  approved policy to the requester alone rather than to the whole workspace, which is how the
  server narrows an approved request. `session_authorized` (formerly `allow_bypass_mfa`) is
  deliberately not a parameter: the server refuses it on this endpoint.
- `suse` (openSUSE / SLES) as a `platform` value on `get_registration_guide`, matching
  the platform choices the server offers for token-based installs (#182). The guide
  response keeps its existing shape—the zypper commands arrive in the same
  `install_commands` list every other platform uses.

### Changed

- BREAKING: `create_alert_rule` and `update_alert_rule` now take a `target` metric (one of
  a fixed set mirroring the server's `AlertRule.TARGET_METRICS`) and a `threshold`, instead
  of the invented `metric_type` and `condition`, which the serializer never read. A call
  still passing the old names now fails outright instead of being accepted and dropped.
- BREAKING: `create_webhook` now requires `owner`, a user UUID, because `WebhookSerializer`
  requires it. A call without it is a TypeError, and a username in its place is rejected
  before the request goes out.
- Values a closed server-side set defines are now checked in the tool rather than at the
  API: `action_type`, `provider`, the webhook `owner` UUID, and the 512-character
  cap on note `content`. Each returns a validation error naming the accepted values, in
  place of an opaque 400.
- The validation error an update tool returns when it receives no writable field now reports
  `field: "payload"` and names the accepted fields in the `suggestion` sentence, rather than
  packing the whole list into `field`. Affects `update_alert_rule`, `update_server`,
  `update_server_note`, and `update_webhook`.

### Removed

- BREAKING: the invented `title` on `create_server_note` and `update_server_note`. The note
  serializer has no such field, so the server discarded whatever was sent.
- BREAKING: `mentioned_users` on `update_server_note`. Only the `create` action routes to
  `NoteCreateSerializer`, so the update path never read it.
- BREAKING: the `status` filter on `list_alerts`, which `AlertFilter` does not define.
  `acknowledged` and `dismissed` are the filters that work.
- `mute_alert`. The server has no endpoint behind it, and no way at all to silence an alert
  for a while. `acknowledge_alert` is the closest thing and is not a substitute: it records
  one permanent acknowledgement per user per alert—`action_type='checked'` for seen,
  `'dismissed'` for not worth acting on—and that choice cannot be changed afterwards.
- The GET response cache, and the `cache_size` field it contributed to the health payload.
  It had never actually cached anything, since the whitelisted path prefixes were compared
  against whole URLs, and every read it covered—the server list, process info, IAM users
  and groups—comes back filtered by the calling token's permissions. Nothing in the process
  sees a grant revoked in the web console, in Slack, or by another MCP process, so a hit
  would have kept answering with access the caller had already lost. Reads now always go to
  the server, the only place that decision is current.
- The `remote_ip` parameter on `list_api_tokens`. The server narrowed the viewset's filters to
  `name` and `enabled` because `remote_ip` and `user_agent` are only ever populated for
  `source='login'` tokens, and this endpoint lists `source='api'` ones (#140). django-filter
  discarded the parameter silently, so a caller passing it got an unnarrowed result set that looked
  filtered. The `search` and `ordering` documentation now matches the server as well: search covers
  `name` alone, and the orderable fields are `added_at`, `updated_at` and `last_used_at`.
- `create_sudo_policy`. It posted five fields (`name`, `groups`, `run_as`, `no_password`,
  `description`) that no longer exist on the server's serializer, to a path that had been 404 for
  four months. Its replacement is `request_sudo_policy`, which routes through human approval instead
  of writing a live policy; the direct-write endpoint `/api/sudo/policies/` demands owner or manager
  rights on every target server and stays off the MCP tool surface on purpose (#140).

### Fixed

- `unregister_server` now sends the `auto` and `purge_provisioned_accounts` query parameters the
  server's delete endpoint reads (#140). Both default to `false`, matching the server, so an
  existing caller sends the same effective request as before and a still-connected host is still
  refused with `400 SERVER_CANNOT_BE_DELETED`. Pass `auto=true` to tear the agent off a host that
  is still running. A client parsing the response sees no new fields.
- `list_sudo_policies` now calls `/api/sudo/policies/`. The server moved sudo policies out of the
  `approvals` app and renamed the URL prefix, so the old `/api/approvals/sudo-policies/` path had
  been returning 404 unconditionally (#140). The tool also accepts the `user` and `server_id` UUID
  filters the server's `SudoPolicyFilter` exposes, which its description already claimed;
  `server_id` carries the repo's usual name so a server name is rejected by the input validator
  rather than by the API. The response shape is unchanged.
- Dropped the root `__init__.py` that 0.4.1 added, together with its wheel include. It made the
  checkout directory a package, so under pytest `sys.modules['main']` was pre-registered with that
  package and `import main` no longer reached `main.py` in a clone directory named `main` (#189).
  The console scripts and the Dockerfile load `main.py` as a top-level module and are unaffected.
- `eu1` is no longer accepted as a `region`. Only `ap1` and `us1` are served, so `eu1` now fails
  validation before any HTTP call instead of dying at DNS on `{workspace}.eu1.alpacon.io`, and every
  docstring that advertised it as a choice now lists only `ap1` and `us1` (#165). A client that
  sends `eu1` gets an error response with `field: "region"` rather than a connection error; nothing
  else about the response shape changed. A workspace that pinned its host explicitly—the `token.json`
  object form or `ALPACON_MCP_<REGION>_<WORKSPACE>_URL`—loses access too, even though that host never
  resolved `*.eu1.alpacon.io`: the region check runs before the override is read. Re-register such an
  entry under `ap1` or `us1` and keep its `url` as it is.
- The setup wizard checks the region it prompts for instead of writing whatever is typed into
  `token.json`. A typo such as `eu1` or `ap` is now reported at the prompt rather than surfacing as a
  validation error on the first tool call (#165).

## [0.9.0] - 2026-08-12

### Removed

- `get_workspace_notifications` and `update_workspace_notifications`, along with the
  `alpacon://workspace-settings/notifications/{region}/{workspace}` resource. The upstream
  `/api/workspaces/notifications/-/` endpoint no longer exists—the `NotificationSettings`
  model, serializer, viewset and route were deleted server-side (alpacax/alpacon-server#2832)
  because the two fields had no runtime consumer, so both tools returned 404. Server
  disconnection still raises an alert in the notification bell; that path is unaffected,
  as is the unrelated metrics `AlertRule` behind the alert rule tools, whose own payload
  correction is listed under Changed in 0.9.4.

## [0.8.0] - 2026-07-29

### Added

- `--toolsets` CLI argument (and `ALPACON_MCP_TOOLSETS` env var) for local
  stdio/SSE mode: selectively register toolsets; default remains `all`
  (#34). Remote mode is unaffected and always registers every tool.
- Workspace settings management tools under `/api/workspaces/`
  - Read tools: `get_workspace_access_control`, `get_workspace_security`, `list_workspace_mfa_methods`, `get_workspace_notifications`, `get_workspace_preferences`
  - Partial-update tools: `update_workspace_notifications`, `update_workspace_preferences`
  - Exposed the five read tools as `alpacon://workspace-settings/{access-control|security|mfa-methods|notifications|preferences}/{region}/{workspace}` resources
  - Security and access-control writes are intentionally omitted from the tool surface; on SaaS the server gates them behind a superuser session with fresh MFA (unsatisfiable by a static API token), and even where an on-premise admin token could write them, keeping governance-level settings human-only via the web console is the safer default
  - `get_workspace_security` and `list_workspace_mfa_methods` require JWT (OAuth/SSO) authentication and short-circuit a static API token before any request, and are SaaS-only (a clear not-available message on on-premise 404)
  - The list fields on the update tools (`notification_channels`, `enabled_extensions`) replace the whole array rather than appending; documented the read-merge-write pattern

## [0.6.2] - 2026-07-09

### Documentation

- Documented the hosted remote MCP server (`https://mcp.alpacon.io/mcp`, streamable-http transport)
  - Added a "Remote MCP server (hosted, no install)" section to `README.md` with per-client setup for Claude Code, Claude Desktop, Cursor, and VS Code
  - Explained browser-based OAuth authentication (no API token, no `token.json`) and prompt-driven workspace selection
  - Added a streamable-http transport mode entry to `docs/configuration.md`

## [0.4.3] - 2025-10-24

### Improved
- **Session Management**: Optimized Websh session creation by removing unnecessary 0.5s sleep
  - Session reuse logic now properly identifies MCP sessions via user_agent filtering
  - Faster session creation without compromising user_agent recording
- **Version Management**: Implemented dynamic version reading from `pyproject.toml`
  - Removed hardcoded version in `utils/common.py`
  - Version now automatically synchronized via `importlib.metadata`
  - Development fallback version for non-installed environments

### Technical details
- `websh_session_create`: Removed `asyncio.sleep(0.5)` after WebSocket connection
- `get_or_create_channel`: Already properly filters sessions by user_agent='alpacon-mcp'
- `MCP_VERSION`: Now reads from package metadata instead of hardcoded value

## [0.4.2] - 2025-10-24

### Fixed
- Removed missing `security_audit_tools` import that was causing import errors
- Cleaned up unused imports and references to non-existent modules

## [0.4.1] - 2025-10-24

### Fixed
- Added `__init__.py` to make alpacon-mcp a proper Python package
- Fixed package structure for proper installation and distribution

## [0.4.0] - 2025-10-24

### Added
- **Interactive Setup Wizard**: Simplified installation with guided configuration
  - Region selection with defaults
  - Workspace and API token input with validation
  - Automatic token file creation
  - Connection testing and verification
  - Claude Desktop configuration guidance

### Improved
- **MCP Tools Consolidation**: Cleaned up and reorganized MCP tool structure
  - Removed redundant tool definitions
  - Improved tool naming consistency
  - Better organization of tool modules

### Changed
- Streamlined installation process with `uvx alpacon-mcp setup` command
- Enhanced user experience with interactive prompts and validation

## [0.3.1] - 2025-10-01

### Documentation
- Updated CLAUDE.md with new `@mcp_tool_handler` decorator pattern examples
- Updated CONTRIBUTING.md with unified tool creation guide
- Added comprehensive CHANGELOG for v0.3.0 changes
- Fixed documentation examples to reflect current implementation

## [0.3.0] - 2025-10-01

### Changed
- **BREAKING**: Refactored all MCP tools to use unified `@mcp_tool_handler` decorator pattern
- Removed manual token management from tool implementations
- Replaced manual error handling with automatic decorator-based handling
- Updated all tools to use `success_response()` and `error_response()` helpers
- Standardized token injection via `**kwargs` pattern across all tools

### Improved
- Reduced code duplication by ~60% per tool function
- Centralized error handling and logging in decorator
- Consistent response formatting across all MCP tools
- Better maintainability and testability of tool implementations

### Fixed
- Enhanced error handling in `execute_command` for ACL permission errors
- Improved metric tools with human-readable formatting (GB/MB, Mbps/Kbps)
- Added statistical summaries for metric data (current, average, min, max)
- Fixed `get_server_metrics_summary` to return summary only (reduced from 75K to 2K tokens)

### Removed
- Removed non-existent IAM role and permission management endpoints
  - `list_iam_roles`
  - `assign_iam_user_role`
  - `list_iam_permissions`
  - `get_iam_user_permissions`
- Removed `websh_command_execute` (HTTP POST endpoint does not exist on server)

### Documentation
- Updated CLAUDE.md with new decorator pattern examples
- Updated CONTRIBUTING.md with unified tool creation guide
- Added decorator benefits and technical details to documentation

### Technical details
- All 22+ tool functions refactored across 8 tool modules:
  - command_tools.py
  - events_tools.py
  - iam_tools.py
  - metrics_tools.py
  - system_info_tools.py
  - webftp_tools.py
  - server_tools.py
  - workspace_tools.py

## [0.1.0] - 2024-09-25

### Added
- Initial release of Alpacon MCP Server
- Authentication tools for login/logout functionality
- Server management tools (list, get details, notes)
- Websh tools for secure shell session management
- WebFTP tools for file transfer operations
- System information tools for hardware and OS details
- Metrics tools for performance monitoring (CPU, memory, disk, network)
- Events tools for system event management
- Workspace management tools
- Comprehensive documentation structure
- Support for both stdio and SSE transport modes
- Multi-region and multi-workspace support
- Token management with environment variable configuration
- Command-line interface with entry points

### Features
- **Server Management**: List and monitor servers across regions
- **Real-Time Monitoring**: CPU, memory, disk, and network metrics
- **System Administration**: User management, package inventory, system information
- **Remote Operations**: Websh sessions and file transfers
- **Event Management**: Command tracking and execution history
- **Authentication**: Secure token-based authentication with multi-workspace support

### Documentation
- Complete installation guide with platform-specific instructions
- Configuration guide for authentication and MCP client setup
- API reference with detailed tool documentation
- Usage examples for common scenarios
- Troubleshooting guide for common issues
- Getting started guide for quick setup

### Technical
- Built on FastMCP framework
- Supports Python 3.12+
- MCP protocol compatible with Claude Desktop, Cursor, VS Code
- Environment variable-based configuration
- Comprehensive error handling and logging

## [0.2.0] - 2024-09-26

### Added
- **Comprehensive IAM Management System**: Complete identity and access management tools
  - User management (list, get, create, update, delete)
  - Group management with permission inheritance
  - Role-based access control (RBAC) system
  - Permission management and user effective permissions
  - Workspace-level isolation for multi-tenant environments
- **Comprehensive Test Suite**: 246+ test cases covering all MCP tools and scenarios
  - Unit tests for all tools and utilities
  - Integration tests for API workflows
  - Error handling and edge case validation
  - Mock server testing infrastructure
- **Enhanced Logging System**: Comprehensive logging and monitoring capabilities
  - Structured logging with configurable levels
  - Request/response tracking for debugging
  - Performance metrics and monitoring
  - Error tracking and reporting

### Fixed
- Corrected environment variable names and paths in README for better clarity
- Fixed Cursor IDE MCP configuration file name to use correct `mcp.json` format
- Updated URL patterns and documentation to reflect current architecture

### Documentation
- Improved token configuration guide with clearer examples and file paths
- Enhanced documentation structure with current architecture patterns
- Added comprehensive testing documentation
- Updated language guidelines for better consistency
- Improved API reference with detailed examples

### Technical
- Enhanced error handling across all tools
- Improved code organization and maintainability
- Added comprehensive type checking and validation
- Enhanced security practices and token management

## [0.1.1] - 2024-09-25

### Fixed
- Updated MCP client configuration to use config file instead of direct token exposure for improved security
- Enhanced token management documentation for better security practices

### Documentation
- Added comprehensive uvx support across all documentation
- Improved token configuration examples with security best practices
- Enhanced installation instructions with uvx integration

## [Unreleased]

### Planned
- Enhanced metrics visualization
- Additional monitoring capabilities
- Performance optimizations
- Extended API coverage
- More authentication methods

---
name: using-alpacon
description: Rules for operating servers through the Alpacon MCP tools—server UUIDs, Work Sessions, human-only approvals, sudo and refusal results, MFA, and never resending a write whose outcome is unknown. Use whenever a task calls an Alpacon tool such as list_servers, execute_command, execute_file, or work_session_create, whatever prefix the client gives it, or asks to inspect, run commands on, transfer files to, or change servers in an Alpacon workspace.
---

# Using Alpacon

Alpacon is reached only through its MCP tools. Clients name them differently (`list_servers` may appear behind a prefix such as `mcp__alpacon__` or `mcp__plugin_alpacon_alpacon__`); this skill uses the bare tool names. When a call fails on a read or a connection error, report the exact error, try another Alpacon tool that answers the same question, or ask the person for the missing sign-in or permission. A refusal or a `pending_approval` result is not such a failure: follow the sections below, and never move the same work to another tool to get past it. Never fall back to the `alpacon` CLI, `ssh`, or another shell route.

## Find the workspace and server

1. Call `list_workspaces` and use a workspace name exactly as it returns it. Pass `region` (`ap1` or `us1`) only when the same workspace appears in both.
2. Call `list_servers` and take the server's `id`. Every `server_id` and `servers` argument is a UUID; a server name is refused before the request is sent. The list is paginated, so follow `next` when `count` is larger than the page.

## Read every result before the next call

- Read the `status` field in the MCP tool result to decide what to do next. Common values are `success`, `error`, `pending_approval`, `purpose_required`, and `mfa_required`. For any other value, read `message` and `next_action`.
- When a result carries `next_action`, do what it says. `requires_human_approval: true` means a person decides; `approvable_by_agent: false` means no tool of yours can.
- A command result can say `success` and still carry `sudo_denial` or `sudo_hint`: the sudo inside it did not run. With `sudo_denial`, a person can resolve it; follow its `next_action`, which says when to rerun, knowing the whole line runs again. With `sudo_hint` alone, it is a hard denial: do not wait for it and do not rerun it unchanged. When `sudo_denial` says another sudo call was denied outright, `sudo_hint` names that call, and a rerun hits it again.
- A Work Session, approval or session analysis names only the servers you can reach. A result carrying `hidden_targets_note`, or any `*_hidden` count above 0, holds more than it names: never report the named list as the whole scope, and never guess the rest.
- A refusal carrying `rejection_cause`, `gate`, or `missing` is not cleared by resending it unchanged. Follow its hint: some ask you to fix the call, some to wait for a person's decision or MFA, after which the same call can succeed.

## Run commands inside a Work Session

Personal API tokens, MCP OAuth and browser callers use an active, approved Work Session for command execution and REST file-transfer creation. The Alpacon server enforces this requirement; personal-token enforcement requires a server release that supports it. This MCP server adds no local authorization check. Service tokens retain their endpoint-specific authorization rules.

1. Reuse a session of yours that covers the task (`work_session_list`; one with a `*_hidden` count above 0 is someone else's), or open one with `work_session_create`: the `scopes` (`command`; add `webftp` for transfers and for `execute_file` with `write_file` or `read_from_server`), every target server UUID, `expires_at`, and a `description` that tells the approver which servers, what action, and what will not be touched. To run as another OS account such as `root`, set `target_account_username` here and pass the same account as `username` on each command.
   If the task changes system files, packages or system services or reads protected files or logs, open the session with `scopes=["command","sudo"]`. You can request the scope before you know the exact commands. If you know them, name them in `sudo_commands`. Adding sudo later usually asks a person a second time. If your account can do the whole task itself, such as editing its own files or restarting its own user service, `scopes=["command"]` is enough.
   If you need sudo later, use `work_session_update` on the same active session. Pass the full commands in `sudo_commands`. Leave out `sudo` and its options. If the session lacks `sudo`, include every scope to keep plus `sudo`. A person approves the commands in the web console.
2. If it returns `status="pending_approval"`, tell the person the session waits for approval—or, when `admission_state` is `risk_band_pending`, that the server is rating its risk and has asked no approver yet—then follow `next_tool_call` with `work_session_get` and proceed only when `data.status` is `active`. Stop on `rejected`, `cancelled`, `expired`, `revoked`, or `completed`.
3. Pass its id as `work_session_id` on every command and transfer. When the task is done, close a session you opened for it with `work_session_close`; leave a session you reused open.

Give each non-routine command a `purpose` naming a fact about this host. A `status="purpose_required"` result is not an approval request: the command is already held under its `command_id`. Answer it with `state_command_purpose` within the deadline; if the deadline passes, read the command with `check_command_status` and do not resubmit it. Send a script or heredoc through `execute_file`, not `execute_command`. For container work, embed the program in a verified shell script and send it through stdin; see [files.md](references/files.md#multi-step-work-inside-a-container).

## Approvals belong to people

A person approves Work Sessions, held commands, sudo, and sudo policy requests in the Alpacon web console or Slack. Sessions with named sudo commands require approval in the web console. No tool approves these, and the agent must not try. When a result has `status="pending_approval"`, show the person what is waiting and where it is decided—or, for a session whose `admission_state` is `risk_band_pending`, that the server is rating its risk and has asked no approver yet—then act on its `category`.

Surface the request once. Call `next_tool_call.tool` with its `arguments` now unless `next_action` gives a delay. Repeat quietly with the same `wait_since` while offered, including inside `sudo_denial` or individual fleet submissions. At 15 minutes tell the person once what waits, for whom and where. Stop checking and say you can resume when they tell you it is ready. Stop on refusal, cancellation or expiry and give the reason.

- `COMMAND_AWAITING_APPROVAL`: the command runs on its own once approved and the Work Session is active. If paused, wait for Resume. If ended, stop. Read its result with `check_command_status` and the `command_id`. Do not submit it again, through `execute_command` or `execute_file`; a second submission may run it twice.
- `WORK_SESSION_PENDING`, `WORK_SESSION_MOD_PENDING`, `WORK_SESSION_EXTENSION_PENDING`: follow the session read, check the original change request when offered and verify the actual values. Do not send the create, update, or extension again.
- `SUDO_POLICY_REQUEST_PENDING`: after approval, verify the policy and the active session before rerunning the sudo command. Do not file the request again.
- `ACL_CHANGE_PENDING`: give the `approval_request_id` and `review_url`, if present, to a person to decide in the Alpacon web console. The old rule stays in force until the edit is approved. After approval, verify the result with the ACL list tool named in `next_action`. Do not resend the change.

When a refusal says the workspace does not allow this agent (`error_code="work_session_agent_not_allowed"`, `missing="allowed_agent"`, usually on `work_session_create`), stop and tell the person: only a workspace admin can change it, and retrying or another route will not succeed.

Certificate sign and revoke requests have their own approve and deny tools. Use them only when the person explicitly asks you to decide that specific request. Never approve a request you filed yourself, even though Alpacon would let you.

## Confirm before destructive calls

Before a call to a tool marked destructive, such as a delete, deny, cancellation, removal, revocation, or token rotation, restarting or upgrading a server's agent, unregistering a server, or a bulk ACL change, say what it will change and wait for the person to confirm, unless they already asked for that exact change. Closing a Work Session you opened for this task, once the task is done, needs no extra confirmation.

## A write whose outcome is unknown

An error carrying `outcome_unknown: true` means the request may have reached the server and may have run. Do not resend it. For a command, check `list_commands` for that server, and resubmit only if it is not there. `list_commands` returns the newest 20 by default, so set one `limit` (at most 100), start at page 1 and follow `next` with `page`, keeping that `limit`, until the oldest entry predates the call; a command missing after more than one page proves nothing, since rows move between page reads, so ask a person to check before resubmitting. For another write, read the object back first, for a Work Session with `work_session_list`. A command that timed out while waiting is different: it has a `command_id`, so read it with `check_command_status`.

## When to read the references

- [approvals.md](references/approvals.md): any `pending_approval`, sudo result, or question about why something waits.
- [refusals.md](references/refusals.md): an `error` with `rejection_cause`, `gate`, `missing`, a plan limit, or a credential refusal.
- [work-sessions.md](references/work-sessions.md): changing, extending, or closing a session, a Work Session gate `code`, or reporting which servers a session covers.
- [files.md](references/files.md): `execute_file`, WebFTP transfers, `file_exec_*` codes.
- [mfa.md](references/mfa.md): `status="mfa_required"` or `show_mfa`.
- [fleet.md](references/fleet.md): `execute_command_multi_server`, `wait=false`, timeouts.
- [reading-results.md](references/reading-results.md): paging through lists, or empty metrics.

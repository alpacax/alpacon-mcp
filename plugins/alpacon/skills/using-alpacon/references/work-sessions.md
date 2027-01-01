# Work Sessions

A Work Session is the approved window an agent works inside: which servers, which scopes, which OS account, until when. Personal API tokens, MCP OAuth and browser callers use an active, approved Work Session for command execution and REST file-transfer creation. The Alpacon server enforces this requirement; personal-token enforcement requires a server release that supports it. This MCP server adds no local authorization check. Service tokens retain their endpoint-specific authorization rules; ordinary reads and Work Session requests keep their existing permissions.

## Open one session per task

- Reuse the session that already covers the task. Find it with `work_session_list` and pass its id as `work_session_id` on every command and transfer.
- Never open a second session while one is pending; the result says so in `next_action`, and the second request only waits beside the first.
- Ask `work_session_create` for what the whole task needs: every target server, the `scopes`, an `expires_at` long enough for the work, and a `description` the approver can judge.
- State `kind="read"` if nothing will change, `kind="change"` for planned work such as a deployment, or `kind="emergency_change"` for an incident or urgent vulnerability. Include the ticket or incident ID in `reference` if you have one. For a planned change, explain in `recovery` how to undo it or restore service another way.
- If the result includes `advice` about a missing kind, keep following the approval wait for this session. If a `warning` says the approver missed the change information, tell the user.
- If the task changes system files, packages or system services or reads protected files or logs, open the session with `scopes=["command","sudo"]`. You can request the scope before you know the exact commands. If you know them, name them in `sudo_commands`. Adding sudo later usually asks a person a second time. If your account can do the whole task itself, such as editing its own files or restarting its own user service, `scopes=["command"]` is enough.
- If you need sudo later, use `work_session_update` on the same active session. Pass the full commands in `sudo_commands`. Leave out `sudo` and its options. If the session lacks `sudo`, include every scope to keep plus `sudo`. A person approves the commands in the web console.
- Scopes: `command` runs `execute_command` and `execute_file`, `webftp` moves files, `tunnel` forwards ports, and `sudo` elevates. `execute_file` with `write_file` or `read_from_server` also moves the file, so it needs `webftp` as well as `command`. Interactive Websh access is not available to an agent; asking for the `websh` scope is refused with `work_session_scope_not_allowed`.
- To run as another OS account such as `root`, set `target_account_username` at creation. The session approves that one account; pass the same account as `username` on each command. `work_session_update` cannot change the account, so a different account needs a new session, or a person who changes the session for you.

## Waiting for approval

A new session that needs approval or still waits for its risk rating comes back as `status="pending_approval"` with `category="WORK_SESSION_PENDING"`; otherwise it comes back as `success`, and `data.status` says whether it is active yet. Say nothing during risk rating. When a person first needs to decide, tell the user once what waits, who can decide, where and that you will continue automatically after approval. Follow the [approval wait](approvals.md) with `work_session_get` and read `data.status`.

- `active`: proceed.
- `pending` or `approved`: keep waiting; do not run commands yet.
- `rejected`, `cancelled`, `expired`, `revoked`, or `completed` before you closed it: stop and tell the person. A finished session cannot be revived; a new task needs a new session.

The top-level `status` of `work_session_get` is `success` on any good read; the session state is `data.status`.

When the server reports it, the top-level `admission_state` says what a session waits for or how it was decided:

- `risk_band_pending`: the server is rating the session's risk and has asked no approver yet. Follow the wait without a message.
- `approval_pending`: a person must approve it. Tell the person once and follow the wait.
- `opened_by_rule`: a workspace rule opened it and no person approved it.
- `approved_by_person`: a person approved it.
- `rejected_by_rule`: a workspace rule rejected it. Stop, and tell the person the gate in `data.rejection_gate`, or in the result's own `rejection_gate` when a refused command or transfer reports it.

Never close, recreate or reword a session to change its rating. `data.ai_suggestion.risk_level` carries the rating only once the server returns it, after the decision; do not guess one before that.

## Changing a session

- While pending, pass only the change information you want to edit to `work_session_update`. An edit can start approval over. When the server reports `data.approval_restarted: true`, use the new `data.approval_request_id`.
- Use `sudo_commands` to add commands or `sudo_policies` to replace the list. Choose one per call.
- `work_session_update` with `servers` replaces the whole list, and so do `scopes` and `sudo_policies`. Pass every server, scope and sudo policy the session keeps, not only the new one; keep a sudo policy by sending its `id` with the fields `work_session_get` shows, `session_authorized` included, since an omitted `session_authorized` turns it off.
- On an approved or active session, widening it may wait for approval (`category="WORK_SESSION_MOD_PENDING"`); narrowing can apply at once. What waits does not apply until it is decided. Follow `next_tool_call` for `pending_modification_request`, then check the session shows the change. For sudo commands, check `data.sudo_policies`. A refusal clears the pending request too.
- `expires_at` changes only while the session is still pending. To get more time on an approved or active session, call `work_session_extend` with a `reason` after the session has started and before `expires_at` passes. It may wait for approval (`category="WORK_SESSION_EXTENSION_PENDING"`); the session keeps its old `expires_at` meanwhile. Do not send the extension again, which files a second request. Once a session has expired, open a new one.

## Stopping an execution plan

Call `work_session_stop_plan` with the running plan's `revision_number` to stop its remaining steps. It needs no approval and cannot be undone: continuing needs a new plan, submitted and approved again. Steps not yet delivered are cancelled; a command already running is not killed. The session stays open, and commands outside the plan still follow the ordinary rules. Do not send the plan's remaining steps again; tell the user.

## Servers you cannot see

A session names only the servers and clusters you can reach and counts the rest, with no name or id: `servers_hidden` and `clusters_hidden` beside `servers` and `clusters`, `old_hidden` and `new_hidden` in `adjustments.servers`, and `servers_hidden` in `pending_modification_request.changes` and `account_flag`. When a count is above 0, the result also carries `hidden_targets_note`.

- Never report the named list as the session's whole scope. Say how many more servers it covers that you cannot see.
- Never guess the counted servers. No tool names them for you; the session's assignee, the owner of its token, the direct maintainer of its Application, or a superuser sees them all. A workspace admin who is none of these may see only part of it too.
- A count above 0 means the session is not yours: do not reuse it, and do not try to change, extend or close it. Open your own session for your task.
- `old` and `new` in `adjustments.servers` are cut to the same reach: a server named in `old` and missing from `new` was removed, but a change to a counted server cannot be seen, so the two lists do not show every server added or removed.

## Closing

Call `work_session_close` when the task's commands and transfers are done, on a session you opened for the task. Leave a session you reused open; whoever opened it closes it. Closing ends the window and starts the session's security analysis. It is final, so do it only when the work is finished.

## Gate refusals

A command or transfer the session does not cover fails before it runs with `status="error"`, a `code`, and a `next_action`. Follow `next_action`; none of these waits for a person on its own.

- `work_session_required`: no session attached. Create one and pass its id.
- `work_session_not_usable`: the session is finished. Create a new one.
- `work_session_expired`: the session ran out. Create a new one; its `next_action` may suggest extending, but an expired session cannot be extended.
- `work_session_scope_not_allowed`: the scope is missing. Add it with `work_session_update(session_id, workspace, scopes=[...])`, keeping the existing scopes; the addition is queued for approval, even for an admin, unless the workspace uses advisory execution control.
- `work_session_server_not_allowed`: the server is not in the session. Add it with `work_session_update(session_id, workspace, servers=[...])`, keeping the existing servers.
- `work_session_assignee_mismatch`: the session belongs to someone else. Use your own.

`work_session_not_active` is reported as `pending_approval` with `category="WORK_SESSION_PENDING"`, with the same `admission_state` when the server reports it: wait for the session as above. With `status="error"` instead, the session was decided right after the refusal: follow `next_action`.

## A paused session

A critical denial or hold can pause the session. The result that paused it carries `work_session_paused: true`; later attempts fail with `error_code="session_paused"`; a queued command the pause closed carries `denial_code="superseded_by_pause"`; and `work_session_get` reports `data.status` `paused`. A command's marker and denial code are historical and remain after Resume: use the result's current `work_session_status`, or check `work_session_get` if it is unavailable, rather than treating that history as a new pause. While the session is paused, stop: do not retry, resubmit, or open another session to get around it. Tell the person that only a person can resume or end the session in the Alpacon web console, then poll `work_session_get`. Continue only once `data.status` is `active` again; resend a superseded command only then, and only if it is still needed. Stop polling and tell the person if it is `completed`, `revoked`, `expired`, `rejected` or `cancelled`; that session cannot resume.

A pending command approval can still be decided during a pause, but recorded approval does not release the command. Delivery needs both approval and Resume. Resume does not approve a held command or replay a refused one.

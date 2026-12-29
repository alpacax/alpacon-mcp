# Approvals and sudo

## Who decides

A person decides every access approval: Work Sessions and changes to them, held commands, sudo, and sudo policy requests. They decide in the Alpacon web console or Slack. Sessions with named sudo commands require approval in the web console. No MCP tool approves or rejects these, and a `pending_approval` result carries `approvable_by_agent: false`. When a person first needs to decide, tell the user once what waits, who can decide, where and that you will continue automatically after approval. Say nothing while `admission_state` is `risk_band_pending`. If a person needs to decide after the rating, tell the user then. Follow `next_tool_call` and repeat quietly.

See [Approvals belong to people](../SKILL.md#approvals-belong-to-people) for the wait and when to stop.

## Next step by `category`

The `category` on a `pending_approval` result says what is waiting, and the right next step differs:

- `WORK_SESSION_PENDING`: the session is not active yet; `admission_state`, when the server reports it, says what it waits for. Follow `work_session_get` and go on only when `data.status` is `active`. Do not open another session. See [work-sessions.md](work-sessions.md).
- `WORK_SESSION_MOD_PENDING`: a modification request from `work_session_update` waits. The session keeps its old settings meanwhile. Follow `work_session_get` for `pending_modification_request`. Read the decision when it clears, then check that the servers, scopes and commands in `data.sudo_policies` match the request. A refusal clears it too. Do not send the update again.
- `WORK_SESSION_EXTENSION_PENDING`: a `work_session_extend` waits. The session keeps its old `expires_at`. Follow `work_session_get` for `pending_extension_request` and check the decision when it clears. Verify `expires_at` because the approver can adjust it. Do not send the extension again.
- `ACL_CHANGE_PENDING`: give the `approval_request_id` and `review_url`, if present, to a person to decide in the Alpacon web console. The old rule stays in force while an edit waits and if it is rejected. After approval, check the ACL list tool named in `next_action`. Do not resend the change.
- `COMMAND_AWAITING_APPROVAL`: the command is held, and it runs on its own once approved. Keep its `command_id` and read the result with `check_command_status`. Do not run the command again, through `execute_command` or `execute_file`: a second submission needs its own approval and may run the command twice. When the result also carries `approval_lane: "assignee"`, the person you work for confirms it themselves in the Alpacon web console: tell them so, and do not wait for an approver or point them to Slack.
- `SUDO_POLICY_REQUEST_PENDING`: a `request_sudo_policy` request waits for an admin. Once approved, verify the policy and the active Work Session before rerunning the sudo command. Do not file the request again, which only creates a duplicate.
- `APPROVAL_DECISION_HUMAN_ONLY`: `explain_approval_decision` returns this. It is a fixed explanation, not a live request; there is nothing to wait for.

A held command that a person rejects, or whose request expires, comes back from `check_command_status` as an error with `rejection_cause` (`approval_rejected`, `approval_expired`, `approval_cancelled`, `approval_rule_changed`). See [refusals.md](refusals.md).

An approval request names only the servers you can reach: its `work_session`, `metadata.adjustments`, `metadata.changes` and `overlapping_sessions` carry `*_hidden` counts for the rest, and `hidden_targets_note` says so. Do not describe a request's scope from the named servers alone; see [work-sessions.md](work-sessions.md#servers-you-cannot-see).

## Sudo

Before waiting or rerunning, check the command's Work Session, even after sudo approval. If paused, wait for a person to select Resume. If it ended, stop. If an earlier part of the command already ran and is unsafe to repeat, ask the user first.

Do not prefix a command with `sudo` unless it needs root and the Work Session has the `sudo` scope. A sudo the session does not cover is refused inside the command, and the command result can still have `status="success"`. Read these fields on every command result, successful or not:

- `sudo_denial`: a person can resolve it. It carries a `category` and a `next_action` like a `pending_approval` result, but the command result's own `status` does not change. The sudo did not run; follow `next_action`, which says when to rerun the command, since a person may also reject it. A rerun repeats the whole line, including any steps that succeeded.
- `sudo_hint` with no `sudo_denial`: a hard denial with no request behind it. Nobody can approve it, so do not wait and do not rerun it unchanged. Tell the person what the hint says.
- `sudo_denial` whose `next_action` says another sudo call was denied outright: one sudo call in the line was refused, and another waits on a person. Both calls ran. `sudo_hint` names the refused one, and a rerun is denied on it again, so tell the person both, and rerun after approval only if the line still does what is needed. Every `sudo_denial` comes with a `sudo_hint`, so the two together do not by themselves mean a second denial.
- `sudo_denial` with `held`: the server named the approval request. `held.expires_at` is the deadline for the decision (`null` when none is known), and `held.approval_request` is a reference to give the person, not a place to wait. Follow `next_tool_call` with `check_command_status` for the same `command_id`. Apply `wait_hint` to `data.sudo_grant_status`. On timely `authorized` with an active session, ask the user before rerunning the whole command if any earlier step already ran and is unsafe to repeat. Stop on `rejected`. On `expired`, ask the user whether to rerun it for a new approval; on `null` or `used`, another submission of the line took the approval, so stop and ask the user. Approval does not resume the command, and a command rerun before the decision never shows it. `expired` with `sudo_grant_reason` `approval_cancelled` means the request was cancelled or a newer request replaced it, and `held` turning `null` while `sudo_grant_status` still reads `pending_approval` on an older server means it was cancelled: stop and ask the user. Once `expires_at` has passed, an approval cannot be used, even one that reads `authorized` after it: do not rerun on your own, ask the user whether to rerun for a new one. `category`, `held` and `sudo_grant_status` follow the newest approval the line filed. When another sudo call in the line needs a different action from a person, such as an MFA step-up, `next_action` names it: a rerun before that is done is denied there again and uses up the approval. Once the grant settles, the `sudo_denial` that `check_command_status` returns says in `next_action` whether to rerun; act on it, since `status` stays `pending_approval`.

Categories inside `sudo_denial`:

- `SUDO_APPROVAL_REQUIRED`: an approval request was created. Rerun after a reviewer approves it, following `wait_hint` when `held` is present.
- `SUDO_INTENT_DEVIATION`: Alpacon found that the command falls outside the session's stated purpose, and a request was created. Wait for the reviewer. If the session description understated the work it was always meant to cover, you may restate that purpose in prose with `work_session_update(session_id, workspace, description=...)`; never put command text there. The change itself is queued for approval, even for an admin or group manager, unless the workspace uses advisory execution control, so a reworded purpose is not a way around the reviewer.
- `SUDO_PRESENCE_REQUIRED`: a person must complete a fresh MFA check. Rerun after they do.
- `SUDO_NO_WORKSESSION_POLICY`: use `work_session_update` with `sudo_commands` on this session. A person must approve the commands in the web console. When `pending_modification_request` clears, check `data.sudo_policies` with `work_session_get`. If the commands are missing, the change was refused or cancelled.
- `SUDO_POLICY_MFA_REQUIRED`: a policy covers the command but cannot be used without a person present. Request the full command with `work_session_update` and `sudo_commands`. A person must approve it in the web console. Check `data.sudo_policies` before retrying.
- `WORK_SESSION_SCOPE_NOT_ALLOWED`: the session lacks the `sudo` scope. Add it to this session with `work_session_update(session_id, workspace, scopes=[...])`, keeping the existing scopes. Wait for approval, even for an admin, unless the workspace uses advisory execution control. Name known commands in `sudo_commands` in the same call.

Hard denials (`sudo_hint` only) include `SUDO_RISK_DENIED`, `SUDO_COMMAND_NOT_AUTHORIZED`, `SUDO_SESSION_MISSING`, `SUDO_NO_AUTHORITY`, and `WORKSPACE_SUDO_WITH_MFA_DISABLED`.

## Explaining a wait or a refusal

- `get_approval_request` and `list_approval_requests` show the live state of approval requests: who asked, what, and whether it is decided.
- `explain_approval_decision` returns a fixed explanation that approval is a human decision. It makes no request, so it never tells you the current state.
- `check_command_status` shows where a held command stands.

## Certificate requests

`approve_sign_request`, `deny_sign_request`, `approve_revoke_request`, and `deny_revoke_request` decide certificate sign and revoke requests. These are ordinary admin actions, not access approvals: Alpacon lets whoever manages the CA's host and holds the needed permissions decide them, the requester included. This skill is stricter. Call one only when the person explicitly asks you to decide that specific request, and never approve a request you filed yourself.

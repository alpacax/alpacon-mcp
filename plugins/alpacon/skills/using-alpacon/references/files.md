# Scripts and files

## Run a script with `execute_file`

Send any script, heredoc, or `bash /path/to/file` line through `execute_file`, not `execute_command`. The reviewer judges the exact bytes, and the host runs the file only if its bytes still hash the same. An approver can mark a verified file as standing, so an unchanged rerun (same bytes, server, account, and args) clears without paging a person; a shell line never can.

- You have the script's text: pass `write_file=true` with the full text as `content`. One call writes it to `path` and submits it. An existing file is refused with `file_write_failed` unless you also pass `overwrite=true`.
- The script is already on the host: pass `read_from_server=true` and no `content`. The call reads the file's bytes as `username` and submits those.
- `write_file` and `read_from_server` move the file through WebFTP, so the Work Session needs both the `command` and `webftp` scopes for personal API tokens and OAuth/browser callers. Personal-token enforcement requires an Alpacon server release that supports it, as described in [Work Sessions](work-sessions.md). With `command` alone the transfer is refused with `code="work_session_scope_not_allowed"` and nothing runs.
- Both off: the file must already be at `path`, and `content` is only what the reviewer reads.
- Pass `content` byte for byte. Do not strip a trailing newline or change line endings; a mismatch fails at run time.
- `path` and `interpreter` are absolute (`/bin/bash`, not `bash`). Put pipes, redirection, and environment setup inside the script; nothing can be composed around the file.
- `reuse_days` (1 to 366) proposes how long the approver may let this exact file rerun without a new review. It is a proposal the approver may decline. A value above the workspace ceiling is refused with `file_exec_reuse_exceeds_max`.
- The write happens before review, so a run that is later denied leaves the new file on the host.
- `execute_file` always waits for the result; it has no `wait` option. Otherwise it follows the same rules as `execute_command`: a held run returns `pending_approval`, a purpose request returns `purpose_required`, neither is resubmitted, and sudo inside the script is approved or denied the same way.
- A held `execute_command` result with `script_body_suggestion` means the server found a script body on that line. Do not resubmit it: tell the user, who can cancel the held command in the Alpacon console. For the next run, or after the user cancels, move the body into a file with `write_file=true`; for code inside a container, follow the next section.

### Multi-step work inside a container

`execute_file` runs a verified file on the host; it cannot attach its content as stdin to a separate command. Keep the container command and the complete embedded program in one reviewed shell script. For example, use this as `content` with an absolute `path` in the run account's home directory (`"/root/container-work.sh"` only when it runs as root, `"/home/<account>/container-work.sh"` otherwise, never `/tmp` or `/var/tmp`), `interpreter="/bin/bash"`, `write_file=true`, `args=["--dry-run"]`, and `reuse_days=7`. Replace `POD` and `CONTAINER` and implement the operation before submission; this example only prints the mode.

```bash
#!/bin/bash
set -euo pipefail
case "${1:-}" in
  --dry-run|--apply) ;;
  *) exit 2 ;;
esac
kubectl exec -i POD -c CONTAINER -- python - "$1" <<'PYTHON'
import argparse

parser = argparse.ArgumentParser()
mode = parser.add_mutually_exclusive_group(required=True)
mode.add_argument("--dry-run", action="store_true")
mode.add_argument("--apply", action="store_true")
args = parser.parse_args()
# Put the complete multi-step operation here; change data only with args.apply.
print("Apply requested" if args.apply else "Dry run requested")
PYTHON
```

The quoted heredoc prevents shell expansion of the Python source. `kubectl exec -i` sends it to `python -` through stdin without a script file inside the container. The host needs `kubectl` access to the pod, and the container needs Python. The reviewer sees the whole shell script, including the Python code.

Read the dry-run result before submitting the same content with `args=["--apply"]`. With the file already written, omit `write_file` for that call. Different arguments need separate approvals. A standing approval can cover repeated runs only with the same bytes, server, account, group, interpreter, and arguments. `reuse_days=7` proposes a reuse period; only the approver can grant it, within the workspace ceiling. Changed code needs another review. Follow the held-command rules above rather than resubmitting a pending run.

Do not `kubectl cp` a script into a container and then run `python /tmp/script.py --apply`: the command lines expose the copy and path, not the code. A verified wrapper that merely runs that path does not verify the copied script. Embed the full code in the reviewed heredoc instead.

### Write a file at a path that needs root

Use `install_file` for a file under a path such as `/etc` or `/usr/local/bin`, not `sudo install`, `sudo cp` or `sudo tee`: the approver can read the file's exact content before deciding. An older Alpacon server shows only the SHA-256, so do not claim there that the approver read the content.

- Pass the full text as `content` with `source` (a path `username` can write), `target` (a different path) and `mode`. `owner` and `group` default to `root`. One call writes `source` and submits the install.
- A file already at `source` is left as it is, and the install goes ahead only if that file matches `content`; the result then has `install.existing_source_used`. If the refusal permits a retry, follow its guidance first. Stop if the agent is blocked. Correct any refused secret before sending the file again. Once `source` is written, leave out `overwrite`: somebody may have changed the file since. Follow a held or still running command with `check_command_status` instead. If the command refused SOURCE, the file there holds other content: check whose file it is before you pass `overwrite=true`, or choose another `source`.
- After an approved `sudo_denial`, call again with the same `content` and without `overwrite`. Expect one when the session's assignee, not an approver, confirmed the command: that confirmation does not cover its `sudo`.
- The Work Session needs the `command`, `webftp` and `sudo` scopes.
- `install_file_request_invalid`, `install_file_content_mismatch`, `install_file_content_too_large`, `install_file_content_not_text` and `install_file_unsupported_agent` have no request waiting. The message says what to change.

### Refusals that do not wait for anyone

These come back as `error_code`. Nothing waits behind them, so fix the call or switch lanes; do not wait or resend unchanged.

- `file_exec_unsupported_agent`: the server's agent cannot run verified files. Upgrade the agent if the message says so; otherwise use `execute_command`.
- `file_exec_assessor_disabled`: verified file runs are unavailable on this Alpacon deployment. Use `execute_command`.
- `file_exec_invalid_path`, `file_exec_invalid_options`, `file_exec_empty_content`, `file_exec_content_too_large` (over 64 KB), `file_exec_line_too_long`, `file_exec_invalid_reuse_days`, `file_exec_reuse_exceeds_max`: fix the argument the message names.
- `file_write_failed` or `file_read_failed`: nothing was submitted. Fix the cause (path, permissions, a file that already exists) and rerun. When `next_action` says the file may be on the host and it holds a secret, check whether that copy is yours before you replace or delete it. A Work Session refusal on the transfer keeps its own `code` instead.
- `file_write_timeout` or `file_read_timeout`: the host did not answer within about a minute, and nothing was submitted. A write may still land late. Rerun once the host is reachable; if `execute_file` then says that the file already exists, check it before you pass `overwrite=true`, or pass `read_from_server=true` if it is there as intended.

### Secrets

A command line that carries a credential is refused with `command_inline_credential`. On `execute_command`, move the secret into the `env` argument. On `execute_file`, have the script read it at run time from a file or the host's environment, as the message says. If that call wrote the file (`write_file=true`, or `content` on `install_file`), the copy with the secret is still on the host: pass the corrected content with `overwrite=true`, or delete it.

`denial_code` `command_credential_unmaskable` in `details` means that the server cannot safely hide a credential on the line or in the file. No approval can allow it as written, so do not ask for one: change what `result` names. For `install_file`, keep the secret in a separate file and refer to it. If the file contains just one PEM private key and `next_action` gives an install command, run it through `execute_command` as the same account. Tell the person the approver sees only the command and the file's SHA-256. Remind them to delete their uploaded copy once the key is installed.

When `execute_file` with `write_file` is refused for a secret, the copy it wrote is still on the host. If the script holds the secret, replace that copy with the corrected content and `overwrite=true`, or delete it. `next_action` says so when the call itself returns the refusal; after a timeout, check the command's status and do the same.

## Move files with WebFTP

For personal API tokens and OAuth/browser callers, REST file-transfer creation needs the `webftp` scope on an active, approved Work Session and its id as `work_session_id`. The Alpacon server enforces this requirement; personal-token enforcement requires a server release that supports it. Service tokens retain their endpoint-specific authorization rules.

- `webftp_upload_content` writes `file_content` to a path on the server. `file_content` must be base64-encoded; plain text is refused with `code="invalid_content"`. On the hosted server it accepts up to 3 MiB of decoded content; larger content is refused with `code="content_too_large"`.
- `webftp_download_file` fetches a file or folder. On the hosted server it waits for the host to send the file, then returns a `download_url` valid for 24 hours instead of writing to your disk; hand the person the link or fetch it before it expires. A failed transfer returns `code="download_failed"`. `code="download_timeout"` means the host had not finished in time; check it later with `webftp_check_status`.
- `webftp_upload_file`, `webftp_bulk_upload`, and `webftp_bulk_download` read or write a path on the machine running the MCP server. The hosted server cannot reach your disk, so they return `code="remote_mode_unsupported"`; use `webftp_upload_content` and `webftp_download_file` there.

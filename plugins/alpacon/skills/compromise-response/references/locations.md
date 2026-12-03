# Credential locations

Run this fixed script with `execute_file`, as the application's own service account. Fill only `files` and `units` in its first lines as data; leave the rest unchanged. Check every value against its pattern below before filling, and refuse the run rather than fill one that does not match: a value outside the pattern, such as one with a quote, would run as shell code before the script's own checks. Never put values in these inputs or run with shell tracing.

- `files`: absolute paths, one per line, matching `^/[A-Za-z0-9._/-]+$`. Read dotenv or systemd EnvironmentFile syntax only; other formats need their owner, not another command.
- `units`: systemd unit names, one per line, matching `^[A-Za-z0-9@._-]+$`. Read only `LoadState`, `User`, `EnvironmentFiles`, and `MainPID`. Zero or more EnvironmentFiles lines are allowed, each with one path; an empty one means no file. Strip the trailing ` (ignore_errors=...)` and any leading `-` from each path and apply the file path rule. systemd reports optional files without a `-` prefix, with `ignore_errors=yes`. An optional missing file still makes the scan incomplete.

## The scan

```sh
export LC_ALL=C
files='/etc/metabase/metabase.env'
units=''
exec 2>/dev/null
valid_path() {
  case $1 in (/*) case $1 in (*[!A-Za-z0-9._/-]*) return 1 ;; esac ;; (*) return 1 ;; esac
}
keys() {
  source=$1 mode=$2 awk '
    function value(s, fresh,    i,c) {
      escaped = 0
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (escaped) { escaped = 0; continue }
        if (fresh) {
          if (c ~ /[ \t]/) continue
          fresh = 0
          if (c == "\042" || c == "\047") { quote = c; continue }
        }
        if (c == "\\" && quote != "\047") { escaped = 1; continue }
        if (quote != "" && c == quote) quote = ""
      }
      continued = escaped
    }
    function record(s,    p,k,v) {
      if (ENVIRON["mode"] == "file") {
        if (quote != "" || continued) { value(s, 0); return }
        if (s ~ /^[ \t]*(#|$)/) return
        sub(/^[ \t]*(export[ \t]+)?/, "", s)
      }
      p = index(s, "=")
      k = p ? substr(s, 1, p-1) : ""
      if (ENVIRON["mode"] == "file") sub(/[ \t]+$/, "", k)
      if (k ~ /^[A-Za-z_][A-Za-z0-9_]*$/ && length(k) <= 64) {
        if (!(k in seen)) { seen[k] = 1; names[++n] = k }
      } else skipped++
      if (ENVIRON["mode"] == "file" && p) { v = substr(s, p+1); value(v, 1) }
    }
    BEGIN {
      src = ENVIRON["source"]
      if (ENVIRON["mode"] == "file") {
        while ((rc = (getline line < src)) > 0) { sub(/\r$/, "", line); record(line) }
        close(src)
        status = rc < 0 ? "read_failed" : quote != "" || continued ? "unfinished_value" : "ok"
        for (i = 1; i <= n; i++) print "key source=" src " name=" names[i]
        print "source kind=file path=" src " status=" status " keys=" n+0 " skipped=" skipped+0
        exit
      }
    }
    /^SCAN-READ-STATUS [0-9]+$/ { rc = $2; next }
    NF { record($0) }
    END {
      if (ENVIRON["mode"] != "process") exit
      for (i = 1; i <= n; i++) print "key source=" src " name=" names[i]
      print "source kind=process path=" src " status=" (rc == "0" ? "ok" : "read_failed") " keys=" n+0 " skipped=" skipped+0
    }'
}
file_source() {
  if ! valid_path "$1"; then echo 'problem reason=unsafe-path'; return; fi
  if [ ! -e "$1" ] && [ ! -L "$1" ]; then status=missing
  elif [ ! -f "$1" ]; then status=not_regular
  elif [ ! -r "$1" ]; then status=unreadable
  else keys "$1" file || echo 'problem reason=parser-failed'; return; fi
  echo "source kind=file path=$1 status=$status keys=0 skipped=0"
}
unit_source() {
  case $1 in (''|*[!A-Za-z0-9@._-]*) echo 'problem reason=unsafe-unit'; return ;; esac
  unit=$1
  props=$(systemctl show -p LoadState -p User -p EnvironmentFiles -p MainPID -- "$unit")
  rc=$?
  if [ "$rc" != 0 ]; then
    echo "unit name=$unit status=failed user=unknown main_pid=unknown"; return
  fi
  parsed=$(printf '%s\n' "$props" | awk '
    /^LoadState=/ { state = substr($0, 11); have_state++; next }
    /^User=/ { u = substr($0, 6); have_u++ ; next }
    /^MainPID=/ { p = substr($0, 9); have_p++; next }
    /^EnvironmentFiles=$/ { next }
    /^EnvironmentFiles=/ {
      s = substr($0, 18); sub(/ \(ignore_errors=(yes|no)\)$/, "", s)
      sub(/^-/, "", s)
      if (s !~ /^\/[A-Za-z0-9._\/-]+$/) bad = 1
      else paths[++count] = s
      next
    }
    { bad = 1 }
    END {
      if (have_state != 1 || have_u > 1 || have_p != 1 || u !~ /^[A-Za-z0-9_.-]*$/ || p !~ /^(0|[1-9][0-9]*)$/ || length(p) > 10 || bad) { print "invalid"; exit }
      if (state == "not-found") { print "not_found"; exit }
      if (state != "loaded") { print "invalid"; exit }
      print "unit " (u == "" ? "root" : u) " " p
      for (i = 1; i <= count; i++) print "file " paths[i]
    }')
  printf '%s\n' "$parsed" | while read -r kind a b; do
    case $kind in
      (unit)
        echo "unit name=$unit status=ok user=$a main_pid=$b"
        if [ "$b" -gt 0 ]; then
          if [ ! -r "/proc/$b/environ" ]; then
            echo "source kind=process path=pid:$b status=unreadable keys=0 skipped=0"
          else
            { tr '\n\000' '\001\n' < "/proc/$b/environ"; printf '\nSCAN-READ-STATUS %s\n' "$?"; } | keys "pid:$b" process || echo 'problem reason=parser-failed'
          fi
        else echo 'problem reason=no-main-pid'; fi ;;
      (file) file_source "$a" ;;
      (not_found) echo "unit name=$unit status=not_found user=unknown main_pid=unknown" ;;
      (*) echo "unit name=$unit status=failed user=unknown main_pid=unknown" ;;
    esac
  done
}
report() {
  [ -n "$(printf '%s' "$files$units" | tr -d ' \t\n')" ] || echo 'problem reason=empty-input'
  printf '%s\n' "$files" | while IFS= read -r path; do [ -z "$path" ] || file_source "$path"; done
  printf '%s\n' "$units" | while IFS= read -r name; do [ -z "$name" ] || unit_source "$name"; done
}
report | awk '
  { print }
  $1 == "source" || $1 == "unit" { if ($0 !~ / status=ok( |$)/) bad++ }
  $1 == "problem" { bad++ }
  END { print bad ? "scan=incomplete reason=source-errors" : "scan=complete" }'
```

## Output

Print only these structured lines. No file contents, environment values, command diagnostics, unit definitions, or endpoints leave the host. Key names are unique per source, in first-seen order, case-sensitive, and at most 64 ASCII characters.

- `key source=<path|pid:N> name=<NAME>`: a valid assignment name before the first `=`. Process records are NUL-separated; embedded newlines become a placeholder before extracting names. File parsing trims whitespace around a name and after `=`, opens a quoted value only at its first character, treats `#` inside a value as text, and tracks quotes and backslash continuation across lines, including rejected assignments and CRLF line endings, so a value's body never becomes a key.
- `source kind=<file|process> path=<path|pid:N> status=<status> keys=N skipped=N`: a source summary. `ok` means fully read; other statuses are `missing`, `not_regular`, `unreadable`, `read_failed`, and `unfinished_value`. `skipped` counts unrecognized records outside tracked values; blank and comment lines in files do not count. An unfinished value makes the scan incomplete even when some keys were found.
- `unit name=<unit> status=<ok|not_found|failed> user=<account|unknown> main_pid=<N|unknown>`: a summary of the requested properties, with a missing or empty systemd User reported as `root`. A zero-exit query with `LoadState=not-found` is `not_found`; any other LoadState except `loaded`, a nonzero exit code, or unparseable properties are `failed`. MainPID is required; property order does not matter. Zero or more EnvironmentFiles lines are allowed, each containing one path. MainPID 0 adds `problem reason=no-main-pid`, since no running environment was read. Never elevate or switch accounts to read it.
- `problem reason=<unsafe-path|unsafe-unit|parser-failed|no-main-pid|empty-input>`: no rejected input is echoed. An unsafe EnvironmentFiles entry makes its unit `failed` without echoing that entry.
- `scan=complete` or `scan=incomplete reason=source-errors`: any source or unit not fully read makes the scan incomplete. A lost or truncated output, missing final line, failed command, or unrecognized line is `unknown` in the report regardless of this marker. Completeness covers only these sources, never all credentials or sessions on the server.

## Metabase example

Re-read [Metabase's security update](https://www.metabase.com/blog/security-update) for CVE-2026-72898 before using its response guidance. Use its exact wording for items the host cannot enumerate, with the condition it attaches: where `/api/session/reset_password` was publicly accessible, "revoke all active user sessions by accessing the Metabase Application Database and deleting all rows in the `core_session` table", and "rotate credentials for any of the connected databases". Take action order only from the advisory.

With `/etc/metabase/metabase.env` as `files`, expected names may include `MB_DB_TYPE`, `MB_DB_HOST`, `MB_DB_PORT`, `MB_DB_DBNAME`, `MB_DB_USER`, `MB_DB_PASS`, `MB_DB_CONNECTION_URI`, and `MB_ENCRYPTION_SECRET_KEY`. Report the DB credential by path plus `MB_DB_PASS` or `MB_DB_CONNECTION_URI`, never by its value. The database and warehouse owners identify the reached systems from their records; do not read a hostname or URI value to fill the report. Keep an unknown destination `unknown` until the person identifies it.

List `core_session` under the application owner at "Metabase application database, table `core_session`". List connected database credentials under their database owners; the advisory does not ask to rotate the application database credential, so a host-found `MB_DB_PASS` or `MB_DB_CONNECTION_URI` is source `host`, for the database owner to decide; name a cloud account owner only when the advisory or person identifies cloud credentials. A host-found `MB_ENCRYPTION_SECRET_KEY` is source `host`, for the application owner to decide, not something the agent declares exposed. Non-secret settings such as `MB_DB_PORT` can support a location; do not call every key a credential.

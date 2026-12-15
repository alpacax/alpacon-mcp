# Post-quantum readiness check

The command the `pqc-check` skill runs. It changes no configuration and writes no file; fill the values in its first lines and leave the rest unchanged.

## The check

`tls_ports` is `all`, for every TCP port listening beyond loopback, or the ports to probe, separated by spaces. `names` holds one `<port> <name>` line per host name a site on that port is served under; a port without a line is probed once with no name, which reads the certificate of its default site. `ca_paths` lists the CA certificate files and directories to read, separated by spaces; leave it empty to read none.

```sh
export LC_ALL=C
tls_ports='all'
names=''
ca_paths=''
mlkem=no
to() { if command -v timeout >/dev/null 2>&1; then timeout 10 "$@"; else "$@"; fi; }
safe() { printf '%s' "$1" | tr -c 'A-Za-z0-9._/+:@=-' '?'; }
certs() {
  cn=$(printf '%s\n' "$2" | awk '/^-----BEGIN CERTIFICATE-----/ {n++} END {print n + 0}'); ci=1
  while [ "$ci" -le "$cn" ]; do
    info=$(printf '%s\n' "$2" | awk -v i="$ci" '/^-----BEGIN CERTIFICATE-----/ {c++} c == i {print} c == i && /^-----END CERTIFICATE-----/ {exit}' |
      openssl x509 -noout -text -nameopt RFC2253 -certopt no_extensions -ext basicConstraints 2>/dev/null | awk -v src="$3" -v i="$ci" '
      function month(m) { return (index("JanFebMarAprMayJunJulAugSepOctNovDec", m) + 2) / 3 }
      /^ *Public Key Algorithm:/ && k == "" { k = $NF }
      /^ *([A-Z]+ )?Public-Key: \(/ && b == "" { b = $0; sub(/.*\(/, "", b); sub(/ bit.*/, "", b) }
      /^ *ASN1 OID:/ && c == "" { c = $NF }
      /^ *NIST CURVE:/ { c = $NF }
      /^ *CA:TRUE/ { ca = 1 }
      /^ *Not After *:/ && t == "" { t = sprintf("%s-%02d-%02d", $7, month($4), $5) }
      /^ *Issuer:/ && is == "" { is = $0; sub(/^ *Issuer: */, "", is) }
      /^ *Subject:/ && s == "" { s = $0; sub(/^ *Subject: */, "", s) }
      END {
        if (k == "") { print "key=unreadable"; exit }
        if (k == "id-ecPublicKey") k = "EC"; else if (k == "rsaEncryption") k = "RSA"
        if (c == "prime256v1") c = "P-256"; else if (c == "secp384r1") c = "P-384"; else if (c == "secp521r1") c = "P-521"
        if (k == "ED25519") b = 256; else if (k == "ED448") b = 448
        if (src == "file") r = (ca || (s != "" && s == is)) ? "ca" : "leaf"; else r = (i == 1) ? "leaf" : "ca"
        f = ((k == "EC" && c != "P-384" && c != "P-521") || k == "ED25519" || k == "ED448") ? "yes" : "no"
        print "role=" r " key=" k " bits=" (b == "" ? "-" : b) " curve=" (c == "" ? "-" : c) " flag=" f " not_after=" (t == "" ? "-" : t) " subject=" (s == "" ? "-" : s) }')
    printf '%s\n' "cert $1 index=$((ci - 1)) $info"; ci=$((ci + 1))
  done
}
probe() {
  pa=$1 pp=$2 pn=$3 pr=$(safe "$4")
  set -- s_client -connect "$pa:$pp" -showcerts
  [ "$pn" = - ] || set -- "$@" -servername "$pn"
  [ "$mlkem" != yes ] || set -- "$@" -groups '?X25519MLKEM768:?X25519:?P-256:?P-384:?P-521'
  out=$(to openssl "$@" </dev/null 2>&1); rc=$?
  w="src=tls addr=$pa port=$pp name=$pn"
  if [ "$rc" -eq 124 ] || [ "$rc" -gt 128 ]; then
    printf '%s\n' "tls $w result=timeout process=$pr"
    case $out in (*'-----BEGIN CERTIFICATE-----'*) certs "$w" "$out" tls ;; esac
    return
  fi
  case $out in
    (*'-----BEGIN CERTIFICATE-----'*) ;;
    (*'SSL alert number'*) printf '%s\n' "tls $w result=refused process=$pr"; return ;;
    (*) printf '%s\n' "tls $w result=no_handshake listed=$listed process=$pr"; return ;;
  esac
  g=$(printf '%s\n' "$out" | awk '/^Negotiated TLS1.3 group: / {print $NF; exit}
    /^[A-Za-z]+ Temp Key: / {sub(/^[A-Za-z]+ Temp Key: (ECDH, )?/, ""); sub(/,.*/, ""); print; exit}')
  g=$(safe "$g")
  if [ "$mlkem" != yes ]; then h=untestable; else case $g in (*MLKEM*) h=yes ;; (*) h=no ;; esac; fi
  printf '%s\n' "tls $w result=handshake group=${g:--} hybrid=$h process=$pr"
  certs "$w" "$out" tls
}
mine() {
  case $1 in (127.0.0.1|'[::1]') return 0 ;; esac
  h=${1#\[}; h=${h%\]}
  case $h in (*%*) ;; (*) h=${h#::ffff:} ;; esac
  printf '%s\n' "$locals" | grep -qxF -e "$h"
}
tls() {
  command -v openssl >/dev/null 2>&1 || { echo "tls result=unknown reason=no-openssl"; return; }
  command -v ss >/dev/null 2>&1 || { echo "tls result=unknown reason=no-ss"; return; }
  sockets=$(ss -ltnp 2>/dev/null) || { echo "tls result=unknown reason=ss-failed"; return; }
  listeners=$(printf '%s\n' "$sockets" | awk '{a = $4; p = a; sub(/.*:/, "", p); if (p !~ /^[0-9]+$/) next
    sub(/:[0-9]+$/, "", a); gsub(/[][]/, "", a); z = ""; if (i = index(a, "%")) {z = substr(a, i + 1); a = substr(a, 1, i - 1)}
    if (a ~ /^127\./ || a == "::1" || a ~ /^::ffff:127\./) t = "-"; else if (a == "0.0.0.0" || a == "*") t = "127.0.0.1"
    else if (a == "::") t = "[::1]"; else if (a ~ /:/) t = "[" a (z == "" ? "" : "%" z) "]"; else t = a
    n = "-"; if (match($0, /users:\(\("[^"]*"/)) n = substr($0, RSTART + 9, RLENGTH - 10)
    print p, t, n}' | sort -u)
  locals=$(ip -o addr show 2>/dev/null | awk '{a = $4; sub(/\/.*/, "", a); i = $2; sub(/@.*/, "", i); print a; print a "%" i}')
  if [ "$tls_ports" = all ]; then listed=no; ports=$(printf '%s\n' "$listeners" | awk '$2 != "-" {print $1}' | sort -nu)
  else listed=yes; ports=$tls_ports; fi
  for port in $ports; do
    targets=$(printf '%s\n' "$listeners" | awk -v p="$port" '$1 == p && $2 != "-" && !seen[$2]++ {print $2, $3}')
    if [ -z "$targets" ]; then
      r=not_listening; printf '%s\n' "$listeners" | awk -v p="$port" '$1 == p {f = 1} END {exit !f}' && r=loopback_only
      echo "tls port=$port result=$r"; continue
    fi
    nms=$(printf '%s\n' "$names" | awk -v p="$port" '$1 == p {print $2}'); [ -n "$nms" ] || nms=-
    printf '%s\n' "$targets" | while read -r a proc; do
      if mine "$a"; then for nm in $nms; do probe "$a" "$port" "$nm" "$proc"; done
      else printf '%s\n' "tls addr=$a port=$port result=unverified_address process=$(safe "$proc")"; fi
    done
  done
}
sshkey() {
  command -v ssh-keygen >/dev/null 2>&1 || { echo "ssh_key use=$1 path=$(safe "$2") type=unknown reason=no-ssh-keygen"; return; }
  o=$(ssh-keygen -lf "${3:-$2}" 2>/dev/null) && [ -n "$o" ] || { echo "ssh_key use=$1 path=$(safe "$2") type=unreadable"; return; }
  printf '%s\n' "$o" | awk -v u="$1" -v p="$(safe "$2")" '{t = $NF; gsub(/[()]/, "", t)
    f = (t ~ /^ED(25519|448)/ || (t ~ /^ECDSA/ && $1 == 256)) ? "yes" : "no"
    print "ssh_key use=" u " path=" p " type=" t " bits=" $1 " flag=" f}'
}
sshcheck() {
  v=none; command -v ssh >/dev/null 2>&1 && v=$(ssh -V 2>&1 | awk '{sub(/,$/, "", $1); print $1; exit}')
  d=$(command -v sshd 2>/dev/null) || d=/usr/sbin/sshd
  [ -x "$d" ] || { echo "ssh version=$v sshd=none"; return; }
  if t=$("$d" -T 2>&1); then
    kex=$(printf '%s\n' "$t" | awk '$1 == "kexalgorithms" {print $2; exit}')
    pq=$(printf '%s\n' "$kex" | awk -F, '{for (i = 1; i <= NF; i++) if ($i ~ /^(mlkem768x25519-sha256|sntrup761x25519-sha512(@openssh\.com)?)$/) o = o (o == "" ? "" : ",") $i} END {print o}')
    if [ -n "$pq" ]; then h=yes; else h=no; fi
    echo "ssh version=$v sshd=read hybrid=$h pq=${pq:--} kexalgorithms=${kex:--}"
    keys=$(printf '%s\n' "$t" | awk '$1 == "hostkey" {print $2 ".pub"}')
    uca=$(printf '%s\n' "$t" | awk '$1 == "trustedusercakeys" && $2 != "none" {print $2}')
  else
    printf '%s\n' "ssh version=$v sshd=failed hybrid=unknown error=$(printf '%s\n' "$t" | awk 'NF {l = $0} END {print l}')"
    keys=$(for k in /etc/ssh/ssh_host_*_key.pub; do [ ! -e "$k" ] || echo "$k"; done); uca=
  fi
  printf '%s\n' "$keys" | while read -r k; do
    if [ -e "$k" ]; then sshkey host "$k"; elif [ -n "$k" ] && [ -e "${k%.pub}" ]; then sshkey host "$k" "${k%.pub}"; fi
  done
  [ -z "$uca" ] || sshkey user_ca "$uca"
}
cafile() {
  to grep -q -e '^-----BEGIN CERTIFICATE-----' "$1" 2>/dev/null || return 1
  certs "src=file path=$(safe "$1")" "$(to cat "$1")" file
}
cas() {
  for p in $ca_paths; do
    if [ -d "$p" ]; then
      if [ ! -r "$p" ] || [ ! -x "$p" ]; then echo "ca_dir path=$p result=unreadable"; continue; fi
      c=0; u=0
      for f in "$p"/* "$p"/.[!.]* "$p"/..?*; do
        [ -f "$f" ] || continue
        if [ ! -r "$f" ]; then u=$((u + 1)); elif cafile "$f"; then c=$((c + 1)); fi
      done
      echo "ca_dir path=$p result=read files=$c unreadable=$u"
    elif [ ! -e "$p" ]; then echo "ca_file path=$p result=missing"
    elif [ ! -r "$p" ]; then echo "ca_file path=$p result=unreadable"
    elif ! cafile "$p"; then echo "ca_file path=$p result=no_certificate"; fi
  done
}
report() {
  ol=$(command -v openssl >/dev/null 2>&1 && openssl version 2>/dev/null | awk '{print "openssl name=" $1 " version=" $2; exit}')
  if [ -n "$ol" ]; then
    openssl list -tls-groups 2>/dev/null | tr ':' '\n' | grep -qx X25519MLKEM768 && mlkem=yes
    ol="$ol mlkem=$mlkem"
  else ol='openssl name=none version=- mlkem=no'; fi
  echo "$ol"
  tls; sshcheck; cas
}
out=$(report)
printf '%s\n' "$out"
printf '%s\n' "$out" | awk '
  function val(k,  i) { for (i = 2; i <= NF; i++) if (index($i, k "=") == 1) return substr($i, length(k) + 2); return "" }
  function add(v, x) { return index("," v ",", "," x ",") ? v : v (v == "" ? "" : ",") x }
  function at() { return val("src") == "tls" ? "tls:" val("port") : "file:" val("path") }
  $1 == "cert" && val("flag") == "yes" && val("role") == "ca" { c = add(c, "ca_key:" at()) }
  $1 == "cert" && val("flag") == "yes" && val("role") == "leaf" { s = add(s, "server_key:" at()) }
  $1 == "cert" && val("key") == "unreadable" { u = add(u, "cert:" at()) }
  $1 == "tls" && val("hybrid") == "no" { k = add(k, "key_exchange:tls:" val("port")) }
  $1 == "tls" && val("hybrid") == "untestable" { u = add(u, "tls:" val("port") ":untestable") }
  $1 == "tls" && val("result") == "no_handshake" && val("listed") == "yes" { u = add(u, "tls:" val("port") ":no_handshake") }
  $1 == "tls" && val("result") ~ /^(refused|timeout|unverified_address)$/ { u = add(u, "tls:" val("port") ":" val("result")) }
  $1 == "tls" && val("result") == "unknown" { u = add(u, "tls:" val("reason")) }
  $1 == "ssh" && val("hybrid") == "no" { k = add(k, "key_exchange:ssh") }
  $1 == "ssh" && val("sshd") == "failed" { u = add(u, "ssh:sshd-T") }
  $1 == "ssh_key" && val("flag") == "yes" && val("use") == "user_ca" { c = add(c, "ca_key:ssh_user_ca") }
  $1 == "ssh_key" && val("flag") == "yes" && val("use") == "host" { s = add(s, "server_key:ssh:" val("type")) }
  $1 == "ssh_key" && val("type") ~ /^(unreadable|unknown)$/ { u = add(u, "ssh_key:" val("path")) }
  $1 == "ca_dir" && (val("result") == "unreadable" || val("files") == "0" || val("unreadable") + 0 > 0) { u = add(u, "ca_dir:" val("path")) }
  $1 == "ca_file" { u = add(u, "ca_file:" val("path")) }
  END { f = c; if (s != "") f = f (f == "" ? "" : ",") s; if (k != "") f = f (f == "" ? "" : ",") k
    print "verdict=" (c != "" ? "ca_key" : s != "" ? "server_key" : k != "" ? "key_exchange" : u != "" ? "unknown" : "not_flagged")
    print "findings=" f; print "unknowns=" u }'
```

It prints these lines:

- `openssl`: the host's `openssl` binary and its version, with `mlkem=yes` when `openssl list -tls-groups` names `X25519MLKEM768`, which OpenSSL offers from 3.5 on; `name=none` when there is none. A service linked to this OpenSSL can offer ML-KEM key exchange only from 3.5 on; a service built with its own TLS library does not depend on it.
- `tls`: one line per address a probed port listens on and per name, each a handshake from the host to itself: `127.0.0.1` for an IPv4 or dual-stack wildcard, `[::1]` for an IPv6 one, otherwise the bound address. `result=handshake` gives the `group` the handshake negotiated and `hybrid`: `yes` for an ML-KEM group, `no` for any other, a TLS 1.2 key exchange included, and `untestable` when the host's OpenSSL could not offer the hybrid, which says nothing about whether the service supports it. `refused` means the port answered with a TLS alert instead of a certificate, as a site that serves only the host names it knows does; it is an unknown. `no_handshake` means neither came back: the port does not speak TLS, or starts TLS only after a plain-text exchange (STARTTLS); it is an unknown only for a port listed in `tls_ports`. `timeout` means `openssl s_client` did not exit within 10 seconds; the group is not read and it is an unknown, but any certificate it printed is still read. `unverified_address` means the port listens on an address that `ip -o addr` does not list as the host's own, on the same interface for a scoped IPv6 address, or `ip` is missing; it gets no handshake and is an unknown. `not_listening` and `loopback_only` ports get no handshake. `result=unknown` with a `reason` when `openssl` or `ss` is missing or `ss` fails. `process` is the listening program, `-` when the account cannot see it; an ordinary account sees only its own.
- `cert`: one line per certificate, from a served chain (`src=tls`, where `index=0` is the server's own certificate and every later one a CA) or from a CA file (`src=file`, a CA when its basic constraints say `CA:TRUE` or its subject is its issuer). It gives `key` (`EC`, `RSA`, `ED25519`, or the name OpenSSL prints), `bits`, `curve`, `not_after` as a UTC date, and `subject`, last because it can hold spaces. Only the key and the basic constraints are read: the certificate's other extensions are left out, and names print with their control characters escaped, so text a certificate carries cannot pose as a field. `flag=yes` marks an elliptic curve other than P-384 and P-521, and EdDSA; a flagged CA is a `ca_key` finding, and any other flagged certificate, served or read from a file, a `server_key` finding. `key=unreadable` is an unknown.
- `ssh`: `version` is the `ssh` client's, from `ssh -V`. `sshd=read` gives `kexalgorithms` from `sshd -T`, the hybrids among them in `pq` (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, `sntrup761x25519-sha512`), and `hybrid=no` when there is none. `sshd=failed` gives sshd's last error line; run by an account other than root, `sshd -T` fails with `no hostkeys available`, because it loads the host's private keys. `sshd=none` when no `sshd` is installed, which leaves nothing to check.
- `ssh_key`: `use=host` for each host key `sshd -T` names whose file exists, read from the `.pub` file beside it, or from the key file itself when there is no `.pub` file, with `path` naming the `.pub` file either way, or for each `/etc/ssh/ssh_host_*_key.pub` when `sshd -T` failed; `use=user_ca` for each key in the `TrustedUserCAKeys` file, which signs the user certificates this server accepts. `type` and `bits` come from `ssh-keygen -lf`. `flag=yes` marks `ED25519` and 256-bit `ECDSA` (`nistp256`), security-key variants included. `type=unreadable`, or `type=unknown` without `ssh-keygen`, is an unknown.
- `ca_dir`: for each directory in `ca_paths`, the number of files directly in it, hidden ones included, that held a certificate, each printed as `cert` lines, and the number the account could not read. Subdirectories are not read. A directory the account cannot search, one with no certificate file, or one with a file the account could not read is an unknown.
- `ca_file`: a file in `ca_paths` that is `missing`, `unreadable`, or holds `no_certificate`; each is an unknown. A file behind a directory the account cannot search reads as `missing`.
- `verdict`: the first of `ca_key`, `server_key` and `key_exchange` with a finding, otherwise `unknown` when something is unknown, otherwise `not_flagged`; `findings` and `unknowns` name them, comma-separated.

The handshake offers `X25519MLKEM768` first, then X25519, P-256, P-384 and P-521, skipping any the host's OpenSSL lacks, so a server without the hybrid still completes it and its certificates can be read. Nothing is verified, because the question is which keys are served, not whether the chain is valid; a served chain usually stops below its root, so the root's key is not read. Each handshake and each CA file read is limited to 10 seconds with `timeout`; without `timeout`, a service that never answers holds the check until the command times out. Only certificate blocks are parsed from `ca_paths`, and nothing else from those files is printed.

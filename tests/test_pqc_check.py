import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificateIssuerPrivateKeyTypes,
)
from cryptography.x509.oid import NameOID, ObjectIdentifier

from tests.skill_scripts import doc_blocks, install_fakes, run_with_fakes

CHECKS = 'pqc-check/references/checks.md'
REAL_OPENSSL = shutil.which('openssl')
REAL_SSH_KEYGEN = shutil.which('ssh-keygen')


def _real_openssl_name() -> str:
    if REAL_OPENSSL is None:
        return ''
    version = subprocess.run(  # noqa: S603  # the host's own openssl, fixed arguments
        [REAL_OPENSSL, 'version'], capture_output=True, text=True, check=False
    )
    return version.stdout.split(' ', 1)[0]


pytestmark = [
    pytest.mark.skipif(
        _real_openssl_name() != 'OpenSSL',
        reason='parses certificates with the real OpenSSL x509',
    ),
    pytest.mark.skipif(REAL_SSH_KEYGEN is None, reason='reads keys with ssh-keygen'),
]

FAKES = {
    'ss': 'printf \'%s\\n\' "$SS_OUT"; exit "${SS_EXIT:-0}"',
    'timeout': 'shift; exec "$@"',
    'openssl': """case $1 in
(version) printf '%s\\n' "$OPENSSL_VERSION" ;;
(list) case $OPENSSL_VERSION in
  ('OpenSSL 3.'[5-9]*|'OpenSSL '[4-9]*) printf '%s\\n' "${OPENSSL_GROUPS-x25519:X25519MLKEM768}" ;;
  (*) echo 'list: Unknown option: -tls-groups' >&2; exit 1 ;;
  esac ;;
(x509) exec "$REAL_OPENSSL" "$@" ;;
(s_client) printf '%s\\n' "$*" >> "$OPENSSL_LOG"
  prev=; c=; n=-
  for a; do case $prev in (-connect) c=$a ;; (-servername) n=$a ;; esac; prev=$a; done
  f="$HANDSHAKES/$(printf '%s_%s' "$c" "$n" | tr -c 'A-Za-z0-9._-' '_')"
  if [ -f "$f" ]; then cat "$f"; exit "${S_CLIENT_EXIT:-0}"; else echo 'connect:errno=111'; exit 1; fi ;;
esac""",
    'ip': 'printf \'%s\\n\' "$IP_ADDR"',
    'ssh': '[ "$1" != -V ] || printf \'%s\\n\' "$SSH_V" >&2',
    'sshd': '[ -z "$SSHD_ERR" ] || { printf \'%s\\n\' "$SSHD_ERR" >&2; exit 1; }; printf \'%s\\n\' "$SSHD_OUT"',
}
SS_HEADER = 'State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process'
NGINX = 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1200,fd=6))'
SSHD = 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))'
HYBRID = 'Negotiated TLS1.3 group: X25519MLKEM768'
X25519 = 'Peer Temp Key: X25519, 253 bits'
GROUPS = '-groups ?X25519MLKEM768:?X25519:?P-256:?P-384:?P-521'
NOT_AFTER = datetime(2027, 3, 15, tzinfo=UTC)


@cache
def _key(kind: str) -> CertificateIssuerPrivateKeyTypes:
    if kind == 'RSA':
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == 'ED25519':
        return ed25519.Ed25519PrivateKey.generate()
    curve = {'P-256': ec.SECP256R1(), 'P-384': ec.SECP384R1()}[kind]
    return ec.generate_private_key(curve)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    cn: str, kind: str, issuer: str, issuer_kind: str, ca: bool, ext: bytes = b''
) -> str:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(issuer))
        .public_key(_key(kind).public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1, tzinfo=UTC))
        .not_valid_after(NOT_AFTER)
    )
    if ca:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
    if ext:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier('1.3.6.1.4.1.99999.1'), ext),
            critical=False,
        )
    signer = _key(issuer_kind)
    digest = None if isinstance(signer, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    pem = builder.sign(signer, digest).public_bytes(serialization.Encoding.PEM)
    return pem.decode()


def _chain(leaf: str, ca: str) -> list[str]:
    return [
        _cert('site.test', leaf, 'Test CA', ca, ca=False),
        _cert('Test CA', ca, 'Test Root', 'RSA', ca=True),
    ]


def _served(chain: list[str], group: str) -> str:
    """What `openssl s_client -showcerts` prints for a completed handshake."""
    blocks = ''.join(f' {i} s:CN=x\n   i:CN=y\n{pem}' for i, pem in enumerate(chain))
    return (
        f'CONNECTED(00000003)\n---\nCertificate chain\n{blocks}---\n'
        f'Server certificate\nsubject=CN=site.test\n---\n{group}\n---\n'
    )


def _ssh_pub(path: Path, kind: str) -> None:
    path.parent.mkdir(exist_ok=True)
    public = (
        _key(kind)
        .public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
    )
    path.write_text(public.decode() + '\n')


def _fill(script: str, **values: str) -> str:
    for name, value in values.items():
        script = re.sub(rf"^{name}='[^']*'$", f"{name}='{value}'", script, flags=re.M)
    return script


def _check(
    tmp_path: Path,
    shell: str,
    handshakes: dict[tuple[str, str], str] | None = None,
    tls_ports: str = 'all',
    names: str = '',
    ca_paths: str = '',
    **env: str,
) -> tuple[dict[str, str], list[str], list[str]]:
    """Run the documented check; returns its key=value lines, its other lines, and the s_client calls."""
    script = _fill(
        doc_blocks(CHECKS, 'sh')[0],
        tls_ports=tls_ports,
        names=names,
        ca_paths=ca_paths,
    )
    etc_ssh = tmp_path / 'etc-ssh'
    script = script.replace('/etc/ssh/', f'{etc_ssh}/')
    script = script.replace('/usr/sbin/sshd', str(tmp_path / 'no-sshd'))
    install_fakes(tmp_path / 'bin', FAKES)
    served = tmp_path / 'handshakes'
    served.mkdir(exist_ok=True)
    for (target, name), text in (handshakes or {}).items():
        (served / re.sub(r'[^A-Za-z0-9._-]', '_', f'{target}_{name}')).write_text(text)
    if not (etc_ssh / 'ssh_host_rsa_key.pub').exists():
        _ssh_pub(etc_ssh / 'ssh_host_rsa_key.pub', 'RSA')
    log = tmp_path / 'openssl.log'
    result = run_with_fakes(
        [shell, '-c', script],
        tmp_path / 'bin',
        **{
            'SS_OUT': SS_HEADER,
            'IP_ADDR': (
                '1: lo    inet 127.0.0.1/8 scope host lo\n'
                '2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n'
                '2: eth0    inet6 fe80::1/64 scope link'
            ),
            'OPENSSL_VERSION': 'OpenSSL 3.5.1 1 Jul 2025 (Library: OpenSSL 3.5.1)',
            'REAL_OPENSSL': str(REAL_OPENSSL),
            'HANDSHAKES': str(served),
            'OPENSSL_LOG': str(log),
            'SSH_V': 'OpenSSH_9.9p1, OpenSSL 3.5.1 1 Jul 2025',
            'SSHD_OUT': (
                'kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n'
                f'hostkey {etc_ssh}/ssh_host_rsa_key\n'
                'trustedusercakeys none'
            ),
            'SSHD_ERR': '',
        }
        | env,
    )
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    keys = dict(line.split('=', 1) for line in lines if ' ' not in line and '=' in line)
    calls = log.read_text().splitlines() if log.exists() else []
    return keys, [line for line in lines if ' ' in line], calls


def _ss(*rows: str) -> str:
    return '\n'.join([SS_HEADER, *rows])


def _row(rows: list[str], prefix: str) -> str:
    found = [row for row in rows if row.startswith(prefix)]
    assert len(found) == 1, (prefix, rows)
    return found[0]


@pytest.fixture
def locked(tmp_path: Path) -> Iterator[Path]:
    """A path whose mode the test sets to 0, restored so pytest can clean it up."""
    path = tmp_path / 'locked'
    yield path
    if path.exists():
        path.chmod(0o700)


@pytest.mark.parametrize('shell', ['bash', 'sh'])
class TestTls:
    def test_a_hybrid_handshake_with_a_p256_site_key_is_a_server_key_finding(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, calls = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): _served(_chain('P-256', 'P-384'), HYBRID)},
            SS_OUT=_ss(NGINX),
        )

        assert keys['verdict'] == 'server_key'
        assert keys['findings'] == 'server_key:tls:443'
        assert keys['unknowns'] == ''
        assert (
            'tls src=tls addr=127.0.0.1 port=443 name=- result=handshake '
            'group=X25519MLKEM768 hybrid=yes process=nginx'
        ) in rows
        assert (
            _row(rows, 'cert src=tls addr=127.0.0.1 port=443 name=- index=0 ')
            .split(' subject=')[0]
            .endswith(
                'role=leaf key=EC bits=256 curve=P-256 flag=yes not_after=2027-03-15'
            )
        )
        assert 'role=ca key=EC bits=384 curve=P-384 flag=no' in _row(
            rows, 'cert src=tls addr=127.0.0.1 port=443 name=- index=1 '
        )
        assert calls == [f's_client -connect 127.0.0.1:443 -showcerts {GROUPS}']

    def test_a_p256_ca_in_the_served_chain_comes_first(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, _ = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): _served(_chain('P-256', 'P-256'), HYBRID)},
            SS_OUT=_ss(NGINX),
        )

        assert keys['verdict'] == 'ca_key'
        assert keys['findings'] == 'ca_key:tls:443,server_key:tls:443'
        assert 'role=ca key=EC bits=256 curve=P-256 flag=yes' in _row(
            rows, 'cert src=tls addr=127.0.0.1 port=443 name=- index=1 '
        )

    def test_an_ed25519_site_key_is_flagged(self, tmp_path: Path, shell: str):
        keys, rows, _ = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): _served(_chain('ED25519', 'RSA'), HYBRID)},
            SS_OUT=_ss(NGINX),
        )

        assert keys['findings'] == 'server_key:tls:443'
        assert 'role=leaf key=ED25519 bits=256 curve=- flag=yes' in _row(
            rows, 'cert src=tls addr=127.0.0.1 port=443 name=- index=0 '
        )

    def test_rsa_keys_are_listed_but_not_flagged(self, tmp_path: Path, shell: str):
        keys, rows, _ = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): _served(_chain('RSA', 'RSA'), HYBRID)},
            SS_OUT=_ss(NGINX),
        )

        assert keys['verdict'] == 'not_flagged'
        assert keys['findings'] == ''
        assert keys['unknowns'] == ''
        assert 'role=leaf key=RSA bits=2048 curve=- flag=no' in _row(
            rows, 'cert src=tls addr=127.0.0.1 port=443 name=- index=0 '
        )

    def test_a_handshake_without_the_hybrid_is_a_key_exchange_finding(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, _ = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): _served(_chain('RSA', 'RSA'), X25519)},
            SS_OUT=_ss(NGINX),
        )

        assert keys['verdict'] == 'key_exchange'
        assert keys['findings'] == 'key_exchange:tls:443'
        assert 'result=handshake group=X25519 hybrid=no process=nginx' in _row(
            rows, 'tls src=tls addr=127.0.0.1 port=443 '
        )

    def test_reads_the_curve_of_a_classic_ecdh_key_exchange(
        self, tmp_path: Path, shell: str
    ):
        _, rows, _ = _check(
            tmp_path,
            shell,
            {
                ('127.0.0.1:443', '-'): _served(
                    _chain('RSA', 'RSA'), 'Peer Temp Key: ECDH, prime256v1, 256 bits'
                )
            },
            SS_OUT=_ss(NGINX),
        )

        assert 'group=prime256v1 hybrid=no' in _row(rows, 'tls src=tls ')

    def test_an_openssl_older_than_3_5_leaves_the_hybrid_untestable(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, calls = _check(
            tmp_path,
            shell,
            {
                ('127.0.0.1:443', '-'): _served(
                    _chain('RSA', 'RSA'), 'Server Temp Key: X25519, 253 bits'
                )
            },
            SS_OUT=_ss(NGINX),
            OPENSSL_VERSION='OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13)',
        )

        assert 'openssl name=OpenSSL version=3.0.13 mlkem=no' in rows
        assert keys['verdict'] == 'unknown'
        assert keys['findings'] == ''
        assert keys['unknowns'] == 'tls:443:untestable'
        assert 'group=X25519 hybrid=untestable' in _row(rows, 'tls src=tls ')
        assert calls == ['s_client -connect 127.0.0.1:443 -showcerts']

    def test_a_served_name_cannot_pose_as_the_negotiated_group(
        self, tmp_path: Path, shell: str
    ):
        served = _served(_chain('RSA', 'RSA'), 'Server Temp Key: X25519, 253 bits')

        keys, rows, _ = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): 'Peer Temp Key: x hybrid=yes\n' + served},
            SS_OUT=_ss(NGINX),
            OPENSSL_VERSION='OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13)',
        )

        assert keys['unknowns'] == 'tls:443:untestable'
        assert 'group=x?hybrid=yes hybrid=untestable' in _row(rows, 'tls src=tls ')

    def test_a_pem_marker_in_a_served_name_does_not_shift_the_chain(
        self, tmp_path: Path, shell: str
    ):
        served = _served(_chain('P-256', 'RSA'), HYBRID).replace(
            ' 0 s:CN=x', ' 0 s:CN=-----BEGIN CERTIFICATE-----'
        )

        keys, rows, _ = _check(
            tmp_path, shell, {('127.0.0.1:443', '-'): served}, SS_OUT=_ss(NGINX)
        )

        assert keys['findings'] == 'server_key:tls:443'
        assert 'role=leaf key=EC bits=256 curve=P-256 flag=yes' in _row(
            rows, 'cert src=tls addr=127.0.0.1 port=443 name=- index=0 '
        )
        assert not [row for row in rows if ' index=2 ' in row]

    @pytest.mark.parametrize(
        ('version', 'mlkem'),
        [
            ('OpenSSL 3.5.0 8 Apr 2025', 'yes'),
            ('OpenSSL 4.1.0 23 Oct 2026', 'yes'),
            ('OpenSSL 3.4.1 11 Feb 2025', 'no'),
            ('OpenSSL 1.1.1w  11 Sep 2023', 'no'),
            ('LibreSSL 4.1.0', 'no'),
        ],
    )
    def test_offers_the_hybrid_only_from_openssl_3_5(
        self, tmp_path: Path, shell: str, version: str, mlkem: str
    ):
        _, rows, _ = _check(tmp_path, shell, OPENSSL_VERSION=version)

        name, number = version.split()[:2]
        assert f'openssl name={name} version={number} mlkem={mlkem}' in rows

    def test_a_build_without_the_hybrid_group_leaves_it_untestable(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, calls = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): _served(_chain('RSA', 'RSA'), X25519)},
            SS_OUT=_ss(NGINX),
            OPENSSL_GROUPS='secp256r1:x25519',
        )

        assert 'openssl name=OpenSSL version=3.5.1 mlkem=no' in rows
        assert keys['verdict'] == 'unknown'
        assert keys['unknowns'] == 'tls:443:untestable'
        assert calls == ['s_client -connect 127.0.0.1:443 -showcerts']

    def test_probes_every_listener_beyond_loopback_once_per_address(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, calls = _check(
            tmp_path,
            shell,
            {
                ('127.0.0.1:443', '-'): _served(_chain('RSA', 'RSA'), HYBRID),
                ('[::1]:443', '-'): _served(_chain('RSA', 'RSA'), HYBRID),
                ('127.0.0.1:8443', '-'): _served(_chain('RSA', 'RSA'), HYBRID),
            },
            SS_OUT=_ss(
                SSHD,
                NGINX,
                'LISTEN 0 511 [::]:443 [::]:* users:(("nginx",pid=1200,fd=7))',
                'LISTEN 0 511 *:8443 *:*',
                'LISTEN 0 511 127.0.0.1:6379 0.0.0.0:*',
            ),
        )

        assert sorted(call.split()[2] for call in calls) == [
            '127.0.0.1:22',
            '127.0.0.1:443',
            '127.0.0.1:8443',
            '[::1]:443',
        ]
        assert (
            'tls src=tls addr=127.0.0.1 port=22 name=- result=no_handshake '
            'listed=no process=sshd'
        ) in rows
        assert keys['verdict'] == 'not_flagged'
        assert keys['unknowns'] == ''

    def test_probes_an_interface_address_where_it_is_bound(
        self, tmp_path: Path, shell: str
    ):
        _, _, calls = _check(
            tmp_path,
            shell,
            SS_OUT=_ss('LISTEN 0 511 10.0.0.5:443 0.0.0.0:*'),
        )

        assert [call.split()[2] for call in calls] == ['10.0.0.5:443']

    def test_an_address_ip_does_not_list_is_unknown(self, tmp_path: Path, shell: str):
        keys, rows, calls = _check(
            tmp_path,
            shell,
            SS_OUT=_ss(
                'LISTEN 0 511 10.0.0.9:443 0.0.0.0:* users:(("nginx",pid=1200,fd=6))',
                'LISTEN 0 511 [fe80::1%eth0]:8443 [::]:*',
            ),
        )

        assert [call.split()[2] for call in calls] == ['[fe80::1%eth0]:8443']
        assert (
            'tls addr=10.0.0.9 port=443 result=unverified_address process=nginx'
        ) in rows
        assert keys['verdict'] == 'unknown'
        assert keys['unknowns'] == 'tls:443:unverified_address'

    def test_a_scoped_address_needs_its_interface(self, tmp_path: Path, shell: str):
        keys, rows, calls = _check(
            tmp_path, shell, SS_OUT=_ss('LISTEN 0 511 [fe80::1%eth1]:8443 [::]:*')
        )

        assert calls == []
        assert (
            'tls addr=[fe80::1%eth1] port=8443 result=unverified_address process=-'
            in rows
        )
        assert keys['unknowns'] == 'tls:8443:unverified_address'

    def test_a_listed_port_without_a_handshake_is_unknown(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, calls = _check(
            tmp_path,
            shell,
            tls_ports='443 636 6379',
            SS_OUT=_ss(NGINX, 'LISTEN 0 511 127.0.0.1:6379 0.0.0.0:*'),
        )

        assert keys['verdict'] == 'unknown'
        assert keys['unknowns'] == 'tls:443:no_handshake'
        assert 'tls port=636 result=not_listening' in rows
        assert 'tls port=6379 result=loopback_only' in rows
        assert [call.split()[2] for call in calls] == ['127.0.0.1:443']

    def test_a_port_that_answers_with_a_tls_alert_is_unknown(
        self, tmp_path: Path, shell: str
    ):
        refused = (
            'error:0A000458:SSL routines:ssl3_read_bytes:tlsv1 unrecognized name:'
            'SSL alert number 112\nCONNECTED(00000003)\n---\n'
            'no peer certificate available\n---\n'
        )

        keys, rows, _ = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): refused},
            SS_OUT=_ss(
                'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("ngi\\cnx",pid=1200,fd=6))'
            ),
        )

        assert keys['verdict'] == 'unknown'
        assert keys['unknowns'] == 'tls:443:refused'
        assert (
            'tls src=tls addr=127.0.0.1 port=443 name=- result=refused process=ngi?cnx'
        ) in rows

    def test_a_handshake_that_times_out_is_unknown(self, tmp_path: Path, shell: str):
        keys, rows, _ = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): ''},
            SS_OUT=_ss(NGINX),
            S_CLIENT_EXIT='124',
        )

        assert keys['verdict'] == 'unknown'
        assert keys['unknowns'] == 'tls:443:timeout'
        assert (
            'tls src=tls addr=127.0.0.1 port=443 name=- result=timeout process=nginx'
        ) in rows

    def test_a_timeout_after_the_chain_is_unknown_and_reads_the_chain(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, _ = _check(
            tmp_path,
            shell,
            {('127.0.0.1:443', '-'): _served(_chain('P-256', 'RSA'), HYBRID)},
            SS_OUT=_ss(NGINX),
            S_CLIENT_EXIT='124',
        )

        assert keys['verdict'] == 'server_key'
        assert keys['findings'] == 'server_key:tls:443'
        assert keys['unknowns'] == 'tls:443:timeout'
        assert not [row for row in rows if 'result=handshake' in row]

    def test_probes_each_named_site_with_its_server_name(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, calls = _check(
            tmp_path,
            shell,
            {
                ('127.0.0.1:443', 'a.example'): _served(_chain('RSA', 'RSA'), HYBRID),
                ('127.0.0.1:443', 'b.example'): _served(_chain('P-256', 'RSA'), HYBRID),
            },
            names='443 a.example\n443 b.example',
            SS_OUT=_ss(NGINX),
        )

        assert calls == [
            f's_client -connect 127.0.0.1:443 -showcerts -servername a.example {GROUPS}',
            f's_client -connect 127.0.0.1:443 -showcerts -servername b.example {GROUPS}',
        ]
        assert keys['findings'] == 'server_key:tls:443'
        assert 'flag=yes' in _row(
            rows, 'cert src=tls addr=127.0.0.1 port=443 name=b.example index=0 '
        )

    def test_a_failing_ss_leaves_tls_unknown_and_still_reads_ssh(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, calls = _check(tmp_path, shell, SS_EXIT='1')

        assert 'tls result=unknown reason=ss-failed' in rows
        assert keys['unknowns'] == 'tls:ss-failed'
        assert _row(rows, 'ssh ').startswith('ssh version=OpenSSH_9.9p1 sshd=read ')
        assert calls == []


@pytest.mark.parametrize('shell', ['bash', 'sh'])
class TestSsh:
    def test_reads_the_key_exchange_and_host_keys_from_sshd(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, _ = _check(tmp_path, shell)

        assert (
            'ssh version=OpenSSH_9.9p1 sshd=read hybrid=yes pq=mlkem768x25519-sha256 '
            'kexalgorithms=mlkem768x25519-sha256,curve25519-sha256'
        ) in rows
        assert (
            f'ssh_key use=host path={tmp_path}/etc-ssh/ssh_host_rsa_key.pub '
            'type=RSA bits=2048 flag=no'
        ) in rows
        assert keys['verdict'] == 'not_flagged'

    @pytest.mark.parametrize(
        'hybrid',
        [
            'sntrup761x25519-sha512@openssh.com',
            'sntrup761x25519-sha512',
            'mlkem768x25519-sha256',
        ],
    )
    def test_counts_each_post_quantum_hybrid(
        self, tmp_path: Path, shell: str, hybrid: str
    ):
        keys, rows, _ = _check(
            tmp_path,
            shell,
            SSHD_OUT=f'kexalgorithms curve25519-sha256,{hybrid},ecdh-sha2-nistp256',
        )

        assert f'hybrid=yes pq={hybrid} ' in _row(rows, 'ssh ')
        assert keys['findings'] == ''

    def test_a_key_exchange_without_a_hybrid_is_a_finding(
        self, tmp_path: Path, shell: str
    ):
        keys, rows, _ = _check(
            tmp_path,
            shell,
            SSHD_OUT='kexalgorithms curve25519-sha256,ecdh-sha2-nistp256',
        )

        assert 'hybrid=no pq=- ' in _row(rows, 'ssh ')
        assert keys['verdict'] == 'key_exchange'
        assert keys['findings'] == 'key_exchange:ssh'

    def test_flags_ed25519_and_p256_host_keys_but_not_p384(
        self, tmp_path: Path, shell: str
    ):
        etc = tmp_path / 'etc-ssh'
        _ssh_pub(etc / 'ssh_host_ed25519_key.pub', 'ED25519')
        _ssh_pub(etc / 'ssh_host_ecdsa_key.pub', 'P-256')
        _ssh_pub(etc / 'ssh_host_ecdsa384_key.pub', 'P-384')

        keys, rows, _ = _check(
            tmp_path,
            shell,
            SSHD_OUT='\n'.join(
                [
                    'kexalgorithms mlkem768x25519-sha256',
                    f'hostkey {etc}/ssh_host_ed25519_key',
                    f'hostkey {etc}/ssh_host_ecdsa_key',
                    f'hostkey {etc}/ssh_host_ecdsa384_key',
                ]
            ),
        )

        assert keys['verdict'] == 'server_key'
        assert keys['findings'] == 'server_key:ssh:ED25519,server_key:ssh:ECDSA'
        assert 'type=ECDSA bits=384 flag=no' in _row(
            rows, f'ssh_key use=host path={etc}/ssh_host_ecdsa384_key.pub '
        )

    def test_skips_a_default_host_key_that_does_not_exist(
        self, tmp_path: Path, shell: str
    ):
        etc = tmp_path / 'etc-ssh'
        (etc / 'ssh_host_ed25519_key').parent.mkdir()
        (etc / 'ssh_host_ed25519_key').write_text('private')

        keys, rows, _ = _check(
            tmp_path,
            shell,
            SSHD_OUT='\n'.join(
                [
                    'kexalgorithms mlkem768x25519-sha256',
                    f'hostkey {etc}/ssh_host_ecdsa_key',
                    f'hostkey {etc}/ssh_host_ed25519_key',
                ]
            ),
        )

        assert not [row for row in rows if 'ssh_host_ecdsa_key' in row]
        assert keys['unknowns'] == f'ssh_key:{etc}/ssh_host_ed25519_key.pub'

    def test_reads_a_host_key_whose_pub_file_is_missing(
        self, tmp_path: Path, shell: str
    ):
        etc = tmp_path / 'etc-ssh'
        etc.mkdir()
        private = etc / 'ssh_host_ed25519_key'
        private.write_bytes(
            _key('ED25519').private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.OpenSSH,
                serialization.NoEncryption(),
            )
        )
        private.chmod(0o600)

        keys, rows, _ = _check(
            tmp_path,
            shell,
            SSHD_OUT=f'kexalgorithms mlkem768x25519-sha256\nhostkey {private}',
        )

        assert keys['findings'] == 'server_key:ssh:ED25519'
        assert keys['unknowns'] == ''
        assert 'type=ED25519 bits=256 flag=yes' in _row(
            rows, f'ssh_key use=host path={private}.pub '
        )

    def test_without_root_sshd_fails_and_host_keys_come_from_etc_ssh(
        self, tmp_path: Path, shell: str
    ):
        etc = tmp_path / 'etc-ssh'
        _ssh_pub(etc / 'ssh_host_ed25519_key.pub', 'ED25519')

        keys, rows, _ = _check(
            tmp_path, shell, SSHD_ERR='sshd: no hostkeys available -- exiting.'
        )

        assert (
            'ssh version=OpenSSH_9.9p1 sshd=failed hybrid=unknown '
            'error=sshd: no hostkeys available -- exiting.'
        ) in rows
        assert keys['verdict'] == 'server_key'
        assert keys['findings'] == 'server_key:ssh:ED25519'
        assert keys['unknowns'] == 'ssh:sshd-T'

    def test_an_ed25519_user_ca_is_a_ca_key_finding(self, tmp_path: Path, shell: str):
        ca = tmp_path / 'user-ca' / 'ca.pub'
        _ssh_pub(ca, 'ED25519')
        with ca.open('a') as keys_file:
            keys_file.write(
                _key('RSA')
                .public_key()
                .public_bytes(
                    serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
                )
                .decode()
                + '\n'
            )

        keys, rows, _ = _check(
            tmp_path,
            shell,
            SSHD_OUT=f'kexalgorithms mlkem768x25519-sha256\ntrustedusercakeys {ca}',
        )

        assert keys['verdict'] == 'ca_key'
        assert keys['findings'] == 'ca_key:ssh_user_ca'
        assert f'ssh_key use=user_ca path={ca} type=ED25519 bits=256 flag=yes' in rows
        assert f'ssh_key use=user_ca path={ca} type=RSA bits=2048 flag=no' in rows


@pytest.mark.parametrize('shell', ['bash', 'sh'])
class TestCaFiles:
    def test_reads_every_certificate_in_a_ca_directory(
        self, tmp_path: Path, shell: str
    ):
        ca = tmp_path / 'ca'
        ca.mkdir()
        (ca / 'root.pem').write_text(_cert('Root', 'P-256', 'Root', 'P-256', ca=True))
        (ca / 'bundle.crt').write_text(
            _cert('Old root', 'RSA', 'Old root', 'RSA', ca=True)
            + _cert('New root', 'P-384', 'New root', 'P-384', ca=True)
        )
        (ca / 'issued.pem').write_text(
            _cert('host', 'P-256', 'Root', 'P-256', ca=False)
        )
        (ca / 'root.key').write_text('-----BEGIN PRIVATE KEY-----\n')

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(ca))

        assert keys['verdict'] == 'ca_key'
        assert keys['findings'] == (
            f'ca_key:file:{ca}/root.pem,server_key:file:{ca}/issued.pem'
        )
        assert f'ca_dir path={ca} result=read files=3 unreadable=0' in rows
        assert 'role=ca key=RSA bits=2048 curve=- flag=no' in _row(
            rows, f'cert src=file path={ca}/bundle.crt index=0 '
        )
        assert 'role=ca key=EC bits=384 curve=P-384 flag=no' in _row(
            rows, f'cert src=file path={ca}/bundle.crt index=1 '
        )
        assert 'role=leaf key=EC bits=256 curve=P-256 flag=yes' in _row(
            rows, f'cert src=file path={ca}/issued.pem index=0 '
        )
        assert not [row for row in rows if 'root.key' in row]

    def test_reads_hidden_files_in_a_ca_directory(self, tmp_path: Path, shell: str):
        ca = tmp_path / 'ca'
        ca.mkdir()
        (ca / '.root.pem').write_text(_cert('Root', 'P-256', 'Root', 'P-256', ca=True))

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(ca))

        assert keys['findings'] == f'ca_key:file:{ca}/.root.pem'
        assert keys['unknowns'] == ''
        assert f'ca_dir path={ca} result=read files=1 unreadable=0' in rows

    def test_a_self_signed_root_without_basic_constraints_is_a_ca_key(
        self, tmp_path: Path, shell: str
    ):
        root = tmp_path / 'root.pem'
        root.write_text(_cert('Root', 'P-256', 'Root', 'P-256', ca=False))

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(root))

        assert keys['verdict'] == 'ca_key'
        assert keys['findings'] == f'ca_key:file:{root}'
        assert 'role=ca key=EC bits=256 curve=P-256 flag=yes' in _row(
            rows, f'cert src=file path={root} index=0 '
        )

    def test_certificate_names_cannot_pose_as_fields(self, tmp_path: Path, shell: str):
        ca = tmp_path / 'ca'
        ca.mkdir()
        (ca / 'a.pem').write_text(
            _cert('Root', 'P-256', 'Public Key Algorithm: rsaEncryption', 'P-256', True)
        )
        (ca / 'b.pem').write_text(_cert('CA:TRUE', 'P-256', 'Root', 'P-256', False))

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(ca))

        assert 'role=ca key=EC bits=256 curve=P-256 flag=yes' in _row(
            rows, f'cert src=file path={ca}/a.pem index=0 '
        )
        assert 'role=leaf key=EC bits=256 curve=P-256 flag=yes' in _row(
            rows, f'cert src=file path={ca}/b.pem index=0 '
        )
        assert keys['findings'] == f'ca_key:file:{ca}/a.pem,server_key:file:{ca}/b.pem'

    def test_extension_text_cannot_pose_as_fields(self, tmp_path: Path, shell: str):
        ca = tmp_path / 'ca'
        ca.mkdir()
        for name, text in (('a.pem', 'NIST CURVE: P-384'), ('b.pem', 'CA:TRUE')):
            ext = f'\n                {text}\n'.encode()
            (ca / name).write_text(_cert('host', 'P-256', 'Root', 'P-384', False, ext))

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(ca))

        for name in ('a.pem', 'b.pem'):
            assert 'role=leaf key=EC bits=256 curve=P-256 flag=yes' in _row(
                rows, f'cert src=file path={ca}/{name} index=0 '
            )
        assert keys['findings'] == (
            f'server_key:file:{ca}/a.pem,server_key:file:{ca}/b.pem'
        )

    def test_a_control_character_in_a_name_stays_escaped(
        self, tmp_path: Path, shell: str
    ):
        root = tmp_path / 'root.pem'
        cn = 'x\n        Public Key Algorithm: rsaEncryption'
        root.write_text(_cert(cn, 'P-256', 'Root', 'P-256', True))

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(root))

        row = _row(rows, f'cert src=file path={root} index=0 ')
        assert 'role=ca key=EC bits=256 curve=P-256 flag=yes' in row
        assert row.endswith(
            r'subject=CN=x\0A        Public Key Algorithm: rsaEncryption'
        )
        assert keys['findings'] == f'ca_key:file:{root}'

    def test_a_file_name_cannot_break_the_output_lines(
        self, tmp_path: Path, shell: str
    ):
        ca = tmp_path / 'ca'
        ca.mkdir()
        root = _cert('Root', 'P-256', 'Root', 'P-256', ca=True)
        for name in ('a\nb.pem', 'c\\c.pem', 'd e.pem'):
            (ca / name).write_text(root)

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(ca))

        assert keys['verdict'] == 'ca_key'
        assert keys['findings'] == (
            f'ca_key:file:{ca}/a?b.pem,ca_key:file:{ca}/c?c.pem,ca_key:file:{ca}/d?e.pem'
        )
        assert f'ca_dir path={ca} result=read files=3 unreadable=0' in rows

    def test_prints_no_private_key_kept_beside_a_certificate(
        self, tmp_path: Path, shell: str
    ):
        key = (
            _key('P-384')
            .private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            .decode()
        )
        root = _cert('Root', 'P-384', 'Root', 'P-384', ca=True)
        combined = tmp_path / 'combined.pem'
        combined.write_text(root + key)
        cut = tmp_path / 'cut.pem'
        cut.write_text(root.split('-----END')[0] + key)

        keys, rows, _ = _check(tmp_path, shell, ca_paths=f'{combined} {cut}')

        body = key.splitlines()[1]
        assert not [row for row in rows if 'PRIVATE KEY' in row or body in row]
        assert 'role=ca key=EC bits=384 curve=P-384 flag=no' in _row(
            rows, f'cert src=file path={combined} index=0 '
        )
        assert keys['unknowns'] == f'cert:file:{cut}'

    def test_a_named_file_that_is_missing_or_holds_no_certificate_is_unknown(
        self, tmp_path: Path, shell: str
    ):
        empty = tmp_path / 'empty'
        empty.mkdir()
        (tmp_path / 'notes.txt').write_text('no certificate here\n')
        paths = f'{tmp_path}/gone.pem {tmp_path}/notes.txt {empty}'

        keys, rows, _ = _check(tmp_path, shell, ca_paths=paths)

        assert keys['verdict'] == 'unknown'
        assert keys['unknowns'] == (
            f'ca_file:{tmp_path}/gone.pem,ca_file:{tmp_path}/notes.txt,ca_dir:{empty}'
        )
        assert f'ca_file path={tmp_path}/gone.pem result=missing' in rows
        assert f'ca_file path={tmp_path}/notes.txt result=no_certificate' in rows

    @pytest.mark.skipif(os.geteuid() == 0, reason='root reads a mode-000 file')
    def test_an_unreadable_ca_file_is_unknown(
        self, locked: Path, tmp_path: Path, shell: str
    ):
        locked.write_text(_cert('Root', 'P-256', 'Root', 'P-256', ca=True))
        locked.chmod(0)

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(locked))

        assert keys['unknowns'] == f'ca_file:{locked}'
        assert f'ca_file path={locked} result=unreadable' in rows

    @pytest.mark.skipif(os.geteuid() == 0, reason='root searches a mode-000 directory')
    def test_an_unsearchable_ca_directory_is_unknown(
        self, locked: Path, tmp_path: Path, shell: str
    ):
        locked.mkdir()
        locked.chmod(0)

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(locked))

        assert keys['unknowns'] == f'ca_dir:{locked}'
        assert f'ca_dir path={locked} result=unreadable' in rows

    @pytest.mark.skipif(os.geteuid() == 0, reason='root reads a mode-000 file')
    def test_a_ca_directory_with_an_unreadable_file_is_unknown(
        self, locked: Path, tmp_path: Path, shell: str
    ):
        locked.mkdir()
        (locked / 'a.pem').write_text(_cert('Root', 'RSA', 'Root', 'RSA', ca=True))
        hidden = locked / 'b.pem'
        hidden.write_text(_cert('Root', 'P-256', 'Root', 'P-256', ca=True))
        hidden.chmod(0)

        keys, rows, _ = _check(tmp_path, shell, ca_paths=str(locked))

        assert keys['verdict'] == 'unknown'
        assert keys['unknowns'] == f'ca_dir:{locked}'
        assert f'ca_dir path={locked} result=read files=1 unreadable=1' in rows

    def test_ranks_ca_keys_before_server_keys_before_key_exchange(
        self, tmp_path: Path, shell: str
    ):
        (tmp_path / 'root.pem').write_text(
            _cert('Root', 'ED25519', 'Root', 'ED25519', ca=True)
        )
        etc = tmp_path / 'etc-ssh'
        _ssh_pub(etc / 'ssh_host_ed25519_key.pub', 'ED25519')

        keys, _, _ = _check(
            tmp_path,
            shell,
            ca_paths=f'{tmp_path}/root.pem',
            SSHD_OUT=f'kexalgorithms curve25519-sha256\nhostkey {etc}/ssh_host_ed25519_key',
        )

        assert keys['verdict'] == 'ca_key'
        assert keys['findings'] == (
            f'ca_key:file:{tmp_path}/root.pem,server_key:ssh:ED25519,key_exchange:ssh'
        )

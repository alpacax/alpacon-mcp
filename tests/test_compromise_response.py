import os
import re
import subprocess
from pathlib import Path
from tempfile import NamedTemporaryFile

import pytest

from tests.skill_scripts import doc_blocks, install_fakes, run_with_fakes

REFERENCE = 'compromise-response/references/locations.md'
pytestmark = pytest.mark.parametrize('shell', ['sh', 'bash'])


def scan(
    shell: str,
    bin_dir: Path,
    files: list[Path],
    secrets: list[str],
    units: str = '',
) -> list[str]:
    script = doc_blocks(REFERENCE, 'sh')[0]
    for name, value in {'files': '\n'.join(map(str, files)), 'units': units}.items():
        match = re.search(rf"^{name}='[^']*'$", script, re.M)
        assert match
        script = script.replace(match[0], f"{name}='{value}'", 1)
    with NamedTemporaryFile('w', suffix='.sh') as file:
        file.write(script)
        file.flush()
        result = run_with_fakes([shell, file.name], bin_dir)
    assert result.returncode == 0
    for secret in secrets:
        assert secret not in result.stdout + result.stderr
    assert result.stderr == ''
    return result.stdout.splitlines()


def fake_systemctl(
    bin_dir: Path, properties: str, unit: str = 'metabase.service', rc: int = 0
):
    install_fakes(
        bin_dir,
        {
            'systemctl': f"""[ "$#" = 11 ] || exit 9
[ "$*" = 'show -p LoadState -p User -p EnvironmentFiles -p MainPID -- {unit}' ] || exit 9
printf '%s\\n' '{properties}'
exit {rc}"""
        },
    )


def key_names(lines: list[str]) -> list[str]:
    return [line.split(' name=')[1] for line in lines if line.startswith('key ')]


def test_scan_returns_only_names_from_dotenv_values(shell: str, tmp_path: Path):
    config = tmp_path / 'app.env'
    secrets = ['plain-password', 'quoted=secret#text', 'uri-password']
    config.write_text(
        '# comment\n\nexport MB_DB_PASS=plain-password\n'
        'QUOTED="quoted=secret#text"\n'
        'MB_DB_CONNECTION_URI=postgres://user:uri-password@database/app\n'
    )

    out = scan(shell, tmp_path, [config], secrets)

    assert key_names(out) == ['MB_DB_PASS', 'QUOTED', 'MB_DB_CONNECTION_URI']
    assert f'source kind=file path={config} status=ok keys=3 skipped=0' in out
    assert out[-1] == 'scan=complete'


def test_scan_keeps_multiline_value_bodies_out_of_keys(shell: str, tmp_path: Path):
    config = tmp_path / 'app.env'
    secrets = ['U0VDUkVU=', 'BODY=private-fragment', 'hidden-value']
    config.write_text(
        'PEM="-----BEGIN PRIVATE KEY-----\nU0VDUkVU=\n'
        '-----END PRIVATE KEY-----"\n'
        "SINGLE='first\nBODY=private-fragment\nlast'\n"
        'AFTER=hidden-value\n'
    )

    out = scan(shell, tmp_path, [config], secrets)

    assert key_names(out) == ['PEM', 'SINGLE', 'AFTER']
    assert out[-1] == 'scan=complete'


def test_scan_skips_invalid_names_and_tracks_their_values(shell: str, tmp_path: Path):
    config = tmp_path / 'app.env'
    config.write_text(
        f'{"K" * 65}="start\nSECRET=private-body\nend"\n'
        'BAD-NAME=private-other\n'
        f'{"B" * 64}=private-boundary\n'
        'not an assignment\nGOOD=private-good\n'
    )

    out = scan(
        shell,
        tmp_path,
        [config],
        ['private-body', 'private-other', 'private-good', 'private-boundary'],
    )

    assert key_names(out) == ['B' * 64, 'GOOD']
    assert f'source kind=file path={config} status=ok keys=2 skipped=3' in out
    assert out[-1] == 'scan=complete'


def test_scan_reads_names_with_surrounding_whitespace(shell: str, tmp_path: Path):
    config = tmp_path / 'app.env'
    config.write_text('  MB_DB_PASS=space-secret\nMB_DB_USER = spaced-user\nOK=1\n')

    out = scan(shell, tmp_path, [config], ['space-secret', 'spaced-user'])

    assert key_names(out) == ['MB_DB_PASS', 'MB_DB_USER', 'OK']
    assert f'source kind=file path={config} status=ok keys=3 skipped=0' in out
    assert out[-1] == 'scan=complete'


def test_scan_opens_quotes_only_at_the_start_of_a_value(shell: str, tmp_path: Path):
    config = tmp_path / 'app.env'
    config.write_text(
        "NOTE=it's\nMB_DB_PASS=quote-secret\nOTHER=don't\nLEAD= 'a\nBODY=lead-secret'\n"
    )

    out = scan(shell, tmp_path, [config], ['quote-secret', 'lead-secret'])

    assert key_names(out) == ['NOTE', 'MB_DB_PASS', 'OTHER', 'LEAD']
    assert f'source kind=file path={config} status=ok keys=4 skipped=0' in out
    assert out[-1] == 'scan=complete'


@pytest.mark.parametrize(
    'content',
    [
        'A=foo # note\\\nMB_DB_PASS=continued-secret\n',
        'CONT=first\\\nTAIL=continued-secret\n',
        "A='it\\'s\n  U0VDUkVU=continued-secret'\n",
    ],
)
def test_scan_hides_lines_the_two_syntaxes_read_differently(
    shell: str, tmp_path: Path, content: str
):
    config = tmp_path / 'app.env'
    config.write_text(content + 'LAST=1\n')

    out = scan(shell, tmp_path, [config], ['continued-secret', 'U0VDUkVU'])

    assert key_names(out)[-1] == 'LAST'
    assert len(key_names(out)) == 2
    assert 'status=ambiguous' in out[-2]
    assert out[-1] == 'scan=incomplete reason=source-errors'


@pytest.mark.parametrize(
    'gap', [' \f', '\v', '\x1c', '\u00a0', '\u2003', '\u2028', '\u3000']
)
def test_scan_tracks_dotenv_values_after_any_whitespace_before_the_equals_sign(
    shell: str, tmp_path: Path, gap: str
):
    config = tmp_path / 'app.env'
    config.write_text(
        f"# note \\\nPEM{gap}= 'line\nU0VDUkVU=body-secret'\nLAST=1\n", encoding='utf-8'
    )

    out = scan(shell, tmp_path, [config], ['U0VDUkVU', 'body-secret'])

    assert key_names(out) == ['PEM', 'LAST']
    assert 'status=ambiguous' in out[-2]
    assert out[-1] == 'scan=incomplete reason=source-errors'


@pytest.mark.parametrize(
    ('syntax', 'names'),
    [('dotenv', ['A', 'MB_DB_PASS', 'LAST']), ('systemd', ['A', 'LAST'])],
)
def test_scan_reads_a_file_of_confirmed_format_by_its_rules_alone(
    shell: str, tmp_path: Path, syntax: str, names: list[str]
):
    config = tmp_path / 'app.env'
    config.write_text('A=foo # note\\\nMB_DB_PASS=continued-secret\nLAST=1\n')

    out = scan(shell, tmp_path, [Path(f'{syntax}:{config}')], ['continued-secret'])

    assert key_names(out) == names
    assert (
        f'source kind=file path={config} status=ok keys={len(names)} skipped=0' in out
    )
    assert out[-1] == 'scan=complete'


@pytest.mark.parametrize('entry', ['yaml:/etc/app.env', 'dotenv:etc/app.env'])
def test_scan_refuses_an_unknown_format_prefix_without_echoing_it(
    shell: str, tmp_path: Path, entry: str
):
    out = scan(shell, tmp_path, [Path(entry)], [])

    assert out == ['problem reason=unsafe-path', 'scan=incomplete reason=source-errors']


def test_scan_reads_unit_environment_files_by_systemd_rules(shell: str, tmp_path: Path):
    config = tmp_path / 'unit.env'
    config.write_text(
        "A=foo #note\\\nU0VDUkVU=\nB=x\nC='it\\'\nD=1\n# comment\\\nNOT_A_KEY=1\n"
    )
    fake_systemctl(
        tmp_path,
        f'MainPID=0\nEnvironmentFiles={config} (ignore_errors=no)\nLoadState=loaded',
    )

    out = scan(shell, tmp_path, [], ['U0VDUkVU'], 'metabase.service')

    assert key_names(out) == ['A', 'B', 'C', 'D']
    assert f'source kind=file path={config} status=ok keys=4 skipped=0' in out


@pytest.mark.parametrize('content', ['KEY="unclosed-secret\n', 'KEY=value-secret\\'])
def test_scan_reports_unfinished_values_as_incomplete(
    shell: str, tmp_path: Path, content: str
):
    config = tmp_path / 'app.env'
    config.write_text(content)

    out = scan(shell, tmp_path, [config], ['unclosed-secret', 'value-secret'])

    assert key_names(out) == ['KEY']
    assert 'status=unfinished_value' in out[-2]
    assert out[-1] == 'scan=incomplete reason=source-errors'


def test_scan_reports_blank_input_as_incomplete(shell: str, tmp_path: Path):
    out = scan(shell, tmp_path, [Path('\n')], [])

    assert out == ['problem reason=empty-input', 'scan=incomplete reason=source-errors']


def test_scan_reports_missing_files_as_incomplete(shell: str, tmp_path: Path):
    config = tmp_path / 'missing.env'

    out = scan(shell, tmp_path, [config], ['missing-secret'])

    assert key_names(out) == []
    assert f'source kind=file path={config} status=missing keys=0 skipped=0' in out
    assert out[-1] == 'scan=incomplete reason=source-errors'


def test_scan_reports_unreadable_files_as_incomplete(shell: str, tmp_path: Path):
    if os.geteuid() == 0:
        pytest.skip('root can read a file with no permission bits')
    config = tmp_path / 'locked.env'
    config.write_text('KEY=locked-secret\n')
    config.chmod(0)
    try:
        out = scan(shell, tmp_path, [config], ['locked-secret'])
    finally:
        config.chmod(0o600)

    assert key_names(out) == []
    assert f'source kind=file path={config} status=unreadable keys=0 skipped=0' in out
    assert out[-1] == 'scan=incomplete reason=source-errors'


def test_scan_refuses_unsafe_paths_without_echoing_them(shell: str, tmp_path: Path):
    config = tmp_path / 'unsafe secret.env'
    config.write_text('KEY=unsafe-value\n')

    out = scan(shell, tmp_path, [config], ['unsafe-value', 'unsafe secret.env'])

    assert key_names(out) == []
    assert out == ['problem reason=unsafe-path', 'scan=incomplete reason=source-errors']


def test_scan_reports_directories_without_reading_them(shell: str, tmp_path: Path):
    out = scan(shell, tmp_path, [tmp_path], ['directory-secret'])

    assert key_names(out) == []
    assert (
        f'source kind=file path={tmp_path} status=not_regular keys=0 skipped=0' in out
    )
    assert out[-1] == 'scan=incomplete reason=source-errors'


def test_scan_reads_optional_systemd_environment_files(shell: str, tmp_path: Path):
    config = tmp_path / 'unit.env'
    config.write_text('UNIT_KEY=unit-secret\n')
    fake_systemctl(
        tmp_path,
        f'MainPID=0\nEnvironmentFiles={config} (ignore_errors=yes)\nUser=metabase\nLoadState=loaded',
    )

    out = scan(shell, tmp_path, [], ['unit-secret'], 'metabase.service')

    assert key_names(out) == ['UNIT_KEY']
    assert f'source kind=file path={config} status=ok keys=1 skipped=0' in out
    assert 'unit name=metabase.service status=ok user=metabase main_pid=0' in out
    assert out[-1] == 'scan=incomplete reason=source-errors'


def test_scan_reads_a_unit_with_an_empty_environment_files_property(
    shell: str, tmp_path: Path
):
    fake_systemctl(tmp_path, 'MainPID=0\nEnvironmentFiles=\nUser=app\nLoadState=loaded')

    out = scan(shell, tmp_path, [], [], 'metabase.service')

    assert 'unit name=metabase.service status=ok user=app main_pid=0' in out
    assert 'problem reason=no-main-pid' in out


def test_scan_reports_a_missing_unit_as_incomplete(shell: str, tmp_path: Path):
    fake_systemctl(tmp_path, 'MainPID=0\nUser=\nLoadState=not-found', 'missing.service')

    out = scan(shell, tmp_path, [], ['private-error'], 'missing.service')

    assert key_names(out) == []
    assert (
        'unit name=missing.service status=not_found user=unknown main_pid=unknown'
        in out
    )
    assert out[-1] == 'scan=incomplete reason=source-errors'


@pytest.mark.parametrize('user', ['User=metabase\n', 'User=\n', ''])
def test_scan_without_environment_files_reads_only_process_names(
    shell: str, tmp_path: Path, user: str
):
    if not Path('/proc/self/environ').exists():
        pytest.skip('process environment requires Linux procfs')
    secrets = ['process-secret', 'line-secret', 'password-in-uri']
    environment = {
        'PASSWORD': secrets[0],
        'MULTILINE': 'first\nBODY=line-secret',
        'URI': 'postgres://user:password-in-uri@host/db',
    }
    with subprocess.Popen(  # noqa: S603  # isolated child with a known environment
        ['/bin/sleep', '20'], env=environment
    ) as child:
        fake_systemctl(tmp_path, f'MainPID={child.pid}\n{user}LoadState=loaded')
        try:
            out = scan(shell, tmp_path, [], secrets, 'metabase.service')
        finally:
            child.terminate()
            child.wait()

    assert key_names(out) == list(environment)
    account = 'metabase' if user == 'User=metabase\n' else 'root'
    assert (
        f'unit name=metabase.service status=ok user={account} main_pid={child.pid}'
        in out
    )
    assert f'source kind=process path=pid:{child.pid} status=ok keys=3 skipped=0' in out
    assert not any(line.startswith('source kind=file ') for line in out)
    assert out[-1] == 'scan=complete'


def test_scan_reads_each_systemd_environment_file(shell: str, tmp_path: Path):
    first, second = tmp_path / 'first.env', tmp_path / 'second.env'
    fixtures = {first: {'FIRST': 'first-secret'}, second: {'SECOND': 'second-secret'}}
    for path, assignments in fixtures.items():
        path.write_text(
            ''.join(f'{key}={value}\n' for key, value in assignments.items())
        )
    fake_systemctl(
        tmp_path,
        f'MainPID=0\nEnvironmentFiles={first} (ignore_errors=no)\nEnvironmentFiles={second} (ignore_errors=yes)\nUser=metabase\nLoadState=loaded',
    )

    out = scan(
        shell,
        tmp_path,
        [],
        [value for assignments in fixtures.values() for value in assignments.values()],
        'metabase.service',
    )

    assert key_names(out) == [
        key for assignments in fixtures.values() for key in assignments
    ]

    assert f'source kind=file path={first} status=ok keys=1 skipped=0' in out
    assert f'source kind=file path={second} status=ok keys=1 skipped=0' in out
    assert out[-1] == 'scan=incomplete reason=source-errors'


@pytest.mark.parametrize('unit', ['bad unit', 'bad;name'])
def test_scan_refuses_unsafe_units_without_running_systemctl(
    shell: str, tmp_path: Path, unit: str
):
    marker = tmp_path / 'called'
    install_fakes(tmp_path, {'systemctl': f'touch "{marker}"'})

    out = scan(shell, tmp_path, [], ['unit-secret', unit], unit)

    assert not marker.exists()
    assert key_names(out) == []
    assert out == ['problem reason=unsafe-unit', 'scan=incomplete reason=source-errors']


@pytest.mark.parametrize(
    'properties',
    [
        'MainPID=0\nEnvironmentFiles=/unsafe secret.env (ignore_errors=no)\nUser=metabase\nLoadState=loaded',
        'MainPID=bad-secret\nUser=metabase\nLoadState=loaded',
        'MainPID=0\nUser=metabase\nLoadState=loaded\nEnvironment=unexpected-secret',
        'MainPID=0\nUser=metabase',
        'User=metabase\nLoadState=loaded',
        'MainPID=0\nMainPID=1\nLoadState=loaded',
        'MainPID=0\nUser=metabase\nUser=other\nLoadState=loaded',
    ],
)
def test_scan_rejects_malformed_properties_without_printing_them(
    shell: str, tmp_path: Path, properties: str
):
    fake_systemctl(tmp_path, properties)

    out = scan(
        shell,
        tmp_path,
        [],
        ['unsafe secret.env', 'bad-secret', 'unexpected-secret'],
        'metabase.service',
    )

    assert key_names(out) == []
    assert out == [
        'unit name=metabase.service status=failed user=unknown main_pid=unknown',
        'scan=incomplete reason=source-errors',
    ]


def test_scan_does_not_treat_a_unit_name_as_a_systemctl_option(
    shell: str, tmp_path: Path
):
    fake_systemctl(tmp_path, 'MainPID=0\nUser=metabase\nLoadState=loaded', '--version')

    out = scan(shell, tmp_path, [], ['option-secret'], '--version')

    assert 'unit name=--version status=ok user=metabase main_pid=0' in out
    assert key_names(out) == []
    assert out[-1] == 'scan=incomplete reason=source-errors'


@pytest.mark.parametrize('rc', [1, 2, 3, 4, 5])
def test_scan_reports_failed_systemctl_queries_as_incomplete(
    shell: str, tmp_path: Path, rc: int
):
    fake_systemctl(tmp_path, '', rc=rc)

    out = scan(shell, tmp_path, [], ['query-secret'], 'metabase.service')

    assert key_names(out) == []
    assert out == [
        'unit name=metabase.service status=failed user=unknown main_pid=unknown',
        'scan=incomplete reason=source-errors',
    ]


def test_scan_ends_a_crlf_backslash_line_at_the_line_feed(shell: str, tmp_path: Path):
    config = tmp_path / 'windows-lines.env'
    config.write_bytes(
        b'CONT=first-secret\\\r\nBODY_KEY=body-secret\r\nAFTER=last-secret\r\n'
    )

    out = scan(
        shell,
        tmp_path,
        [config],
        ['first-secret', 'body-secret', 'last-secret'],
    )

    assert key_names(out) == ['CONT', 'BODY_KEY', 'AFTER']
    assert out[-1] == 'scan=complete'


@pytest.mark.parametrize('state', ['masked', 'error', ''])
def test_scan_reports_unloaded_units_as_failed(shell: str, tmp_path: Path, state: str):
    fake_systemctl(tmp_path, f'MainPID=0\nUser=\nLoadState={state}')

    out = scan(shell, tmp_path, [], ['state-secret'], 'metabase.service')

    assert out == [
        'unit name=metabase.service status=failed user=unknown main_pid=unknown',
        'scan=incomplete reason=source-errors',
    ]

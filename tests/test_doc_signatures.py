import ast
import json
import re
import subprocess
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path
from textwrap import dedent

import pytest

from server import ALL_TOOL_MODULES, ALWAYS_ON_MODULES, TOOLS_PACKAGE, mcp

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = 'docs/api-reference.md'
EXAMPLES = 'docs/examples.md'
# Inline calls here name tools or prompts; contributor docs also name helpers.
USER_DOCS = ('README.md', 'docs/', 'plugins/')
NAME = r'[a-z_][a-z_0-9]*'
CODE_NAME = rf'`({NAME})`'
HEADING = re.compile(r'^(#{1,6})\s+(.+)')
TOOL_NAMES = rf'`{NAME}`(?:\s*/\s*`{NAME}`)*'
TOOL_HEADING = re.compile(rf'{TOOL_NAMES}$')
TOOL_BULLET = re.compile(rf'^-\s+(?P<names>{TOOL_NAMES})(?::\s*(?P<fields>.*)|$)')
PARAMETER = re.compile(CODE_NAME)
OPTIONAL = re.compile(r'\boptional\b|\bdefault\b', re.IGNORECASE)
CONVENTION = re.compile(
    r'^- \*\*`(workspace|region)` is (always required|required|optional)\.\*\*'
)
CONVENTION_EXCEPTIONS = {
    'health_check': {'workspace', 'region'},
    'list_workspaces': {'workspace'},
}
FENCE = re.compile(r'^\s*(`{3,}|~{3,})\s*(.*)$')
INLINE_CODE = re.compile(r'`([^`]+)`')
CALL_START = re.compile(rf'\b({NAME})\s*\(')
MCP_TOOL_PREFIX = re.compile(r'^mcp__(?:alpacon|plugin_alpacon_alpacon)__')
RPC_CALL = re.compile(r'"method"\s*:\s*"tools/call"')

Signature = dict[str, bool]  # True means required in the published schema.


@dataclass
class ToolEntry:
    line: int
    parameters: dict[str, tuple[bool, int]] = field(default_factory=dict)
    same_as: tuple[str, int] | None = None


def markdown_parts(markdown: str) -> Iterator[tuple[int, str | None, str]]:
    """Yield prose lines and fenced blocks with their first content line."""
    lines = iter(enumerate(markdown.splitlines(), 1))
    for number, line in lines:
        opening = FENCE.match(line)
        if not opening:
            yield number, None, line
            continue
        marker, info = opening.groups()
        code = []
        for _, content in lines:
            closing = FENCE.match(content)
            if closing and closing[1].startswith(marker) and not closing[2]:
                break
            code.append(content)
        yield number + 1, info.partition(' ')[0].lower(), dedent('\n'.join(code))


def parameter_fields(
    text: str, line: int, *, preamble: bool = False
) -> Iterator[tuple[str, tuple[bool, int]]]:
    """Read leading code-formatted fields and their parenthesized qualifiers."""
    while text:
        optional_prefix = preamble and text.startswith(('an optional ', 'optional '))
        if optional_prefix:
            text = text.removeprefix('an ').removeprefix('optional ')
        match = PARAMETER.match(text)
        if not match:
            break
        name = match[1]
        text = text[match.end() :].lstrip()
        qualifier = ''
        if text.startswith('('):
            depth = 0
            for token in re.finditer(r'`[^`]*`|[()]', text):
                if token[0] == '(':
                    depth += 1
                elif token[0] == ')':
                    depth -= 1
                    if depth == 0:
                        qualifier = text[1 : token.start()]
                        text = text[token.end() :].lstrip()
                        break
        # Prose after a semicolon or colon explains the qualifier.
        label = re.split(r'[;:]\s*', qualifier, maxsplit=1)[0]
        yield name, (not (optional_prefix or OPTIONAL.search(label)), line)
        if not text.startswith(','):
            break
        text = text[1:].lstrip().removeprefix('and ')


def reference_findings(markdown: str, signatures: dict[str, Signature]) -> list[str]:
    conventions: dict[str, tuple[bool, int]] = {}
    shared: dict[int, dict[str, tuple[bool, int]]] = {}
    entries: dict[str, ToolEntry] = {}
    findings: list[str] = []
    level = 0
    in_conventions = False
    in_parameters = False
    current: list[ToolEntry] = []

    def add_entry(name: str, line: int) -> ToolEntry:
        if name in entries:
            findings.append(f'{REFERENCE}:{line}: {name}: duplicate reference entry')
        entry = ToolEntry(line)
        for parameters in shared.values():
            entry.parameters.update(parameters)
        entries[name] = entry
        return entry

    for number, language, line in markdown_parts(markdown):
        if language is not None:
            continue
        if heading := HEADING.match(line):
            level = len(heading[1])
            title = heading[2]
            shared = {
                depth: fields for depth, fields in shared.items() if depth < level
            }
            in_conventions = title.endswith('Conventions')
            in_parameters = False
            current = []
            if TOOL_HEADING.fullmatch(title):
                current = [add_entry(name, number) for name in PARAMETER.findall(title)]
            continue
        if in_conventions and (convention := CONVENTION.match(line)):
            conventions[convention[1]] = (convention[2] != 'optional', number)
        if line.startswith('Each takes ') and not current:
            shared[level] = dict(
                parameter_fields(
                    line.removeprefix('Each takes '), number, preamble=True
                )
            )
            continue
        if '**Parameters:**' in line and current:
            fields = line.partition('**Parameters:**')[2].strip()
            in_parameters = not fields
            same_as = re.fullmatch(rf'Same as {CODE_NAME}\.?', fields)
            for entry in current:
                if same_as:
                    entry.same_as = (same_as[1], number)
                else:
                    entry.parameters.update(parameter_fields(fields, number))
            continue
        if in_parameters:
            if line.startswith('- '):
                for entry in current:
                    entry.parameters.update(parameter_fields(line[2:], number))
                continue
            in_parameters = not line.strip() or line.startswith(('  ', '\t'))
            if in_parameters:
                continue
        if not current and (bullet := TOOL_BULLET.match(line)):
            for name in PARAMETER.findall(bullet['names']):
                entry = add_entry(name, number)
                entry.parameters.update(
                    parameter_fields(bullet['fields'] or '', number)
                )

    for name, entry in entries.items():
        if name not in signatures:
            findings.append(f'{REFERENCE}:{entry.line}: {name}: tool is not registered')
            continue
        documented = {
            key: value
            for key, value in conventions.items()
            if key not in CONVENTION_EXCEPTIONS.get(name, ())
        }
        if entry.same_as:
            source, line_number = entry.same_as
            if source not in entries or entries[source].same_as:
                findings.append(
                    f'{REFERENCE}:{line_number}: {name}: invalid parameter reference to {source}'
                )
            else:
                documented.update(
                    {
                        key: (required, line_number)
                        for key, (required, _) in entries[source].parameters.items()
                    }
                )
        documented.update(entry.parameters)
        signature = signatures[name]
        for parameter, (required, line_number) in documented.items():
            prefix = f'{REFERENCE}:{line_number}: {name}.{parameter}'
            if parameter not in signature:
                findings.append(f'{prefix}: documented parameter is not in the schema')
            elif required != signature[parameter]:
                doc_label, schema_label = (
                    ('required', 'optional') if required else ('optional', 'required')
                )
                findings.append(
                    f'{prefix}: documented as {doc_label}, schema says {schema_label}'
                )
        for parameter in sorted(signature.keys() - documented.keys()):
            findings.append(
                f'{REFERENCE}:{entry.line}: {name}.{parameter}: missing from the reference'
            )
    for name in sorted(signatures.keys() - entries.keys()):
        findings.append(
            f'{REFERENCE}:1: {name}: registered tool has no reference entry'
        )
    return findings


def call_findings(
    path: str,
    markdown: str,
    signatures: dict[str, Signature],
    prompts: Collection[str] = (),
) -> list[str]:
    findings: list[str] = []
    tool_heading = ''
    parameter_example = False

    def check(line: int, name: str, parameters: set[str]) -> None:
        prefix = f'{path}:{line}: {name}'
        if name not in signatures:
            findings.append(f'{prefix}: example tool is not registered')
            return
        signature = signatures[name]
        for parameter in sorted(parameters - signature.keys()):
            findings.append(
                f'{prefix}.{parameter}: example names a parameter outside the schema'
            )
        for parameter, required in signature.items():
            if required and parameter not in parameters:
                findings.append(
                    f'{prefix}.{parameter}: required parameter missing from example'
                )

    def check_python(
        text: str, line: int, *, standalone: bool = False, tools_only: bool = False
    ) -> None:
        try:
            tree = ast.parse(text)
        except SyntaxError as error:
            for match in CALL_START.finditer(text):
                name = MCP_TOOL_PREFIX.sub('', match[1])
                if (
                    name in signatures
                    or name != match[1]
                    or (tools_only and name not in prompts)
                ):
                    number = line + text.count('\n', 0, match.start())
                    findings.append(
                        f'{path}:{number}: {name}: cannot parse tool call ({error.msg})'
                    )
                    break
            return
        bare_calls = {
            stmt.value
            for stmt in tree.body
            if isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Name)
        }
        call_only_block = standalone and len(bare_calls) == len(tree.body)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(
                node.func, (ast.Name, ast.Attribute)
            ):
                continue
            raw_name = (
                node.func.id if isinstance(node.func, ast.Name) else node.func.attr
            )
            name = MCP_TOOL_PREFIX.sub('', raw_name)
            if not (
                name in signatures
                or name != raw_name
                or (call_only_block and node in bare_calls and '_' in name)
                or (tools_only and node in bare_calls and name not in prompts)
            ):
                continue
            number = line + node.lineno - 1
            parameters = {
                keyword.arg for keyword in node.keywords if keyword.arg is not None
            }
            parameters.update(arg.id for arg in node.args if isinstance(arg, ast.Name))
            if any(not isinstance(arg, ast.Name) for arg in node.args) or any(
                keyword.arg is None for keyword in node.keywords
            ):
                findings.append(
                    f'{path}:{number}: {name}: use named arguments or parameter-name placeholders'
                )
            check(number, name, parameters)

    for number, language, content in markdown_parts(markdown):
        if language is None:
            if heading := HEADING.match(content):
                title = heading[2]
                tool_heading = title.strip('`') if PARAMETER.fullmatch(title) else ''
                parameter_example = False
            if path == REFERENCE and content.strip() == '**Example:**':
                parameter_example = True
            for inline in INLINE_CODE.findall(content):
                if CALL_START.match(inline):
                    check_python(inline, number, tools_only=path.startswith(USER_DOCS))
        elif language == 'json' or RPC_CALL.search(content):
            context = tool_heading if parameter_example else ''
            looks_like_rpc = bool(RPC_CALL.search(content))
            if context or looks_like_rpc:
                try:
                    payload = json.loads(content)
                except json.JSONDecodeError as error:
                    findings.append(
                        f'{path}:{number + error.lineno - 1}: {context or "tools/call"}: invalid example JSON'
                    )
                else:
                    if looks_like_rpc and isinstance(payload, dict):
                        params = payload.get('params')
                        if isinstance(params, dict) and isinstance(
                            params.get('name'), str
                        ):
                            context = params['name']
                            payload = params.get('arguments', {})
                        else:
                            payload = None
                    if context and isinstance(payload, dict):
                        check(number, context, set(payload))
                    else:
                        findings.append(
                            f'{path}:{number}: {context or "tools/call"}: expected a tool name and argument object'
                        )
            parameter_example = False
        elif CALL_START.search(content):
            check_python(
                content,
                number,
                standalone=language in ('', 'python', 'py', 'text', 'plaintext'),
            )
    return findings


@pytest.fixture(scope='module')
async def signatures() -> dict[str, Signature]:
    for module in sorted(ALL_TOOL_MODULES | ALWAYS_ON_MODULES):
        import_module(f'{TOOLS_PACKAGE}.{module}')
    tools = await mcp.list_tools()
    return {
        tool.name: {
            name: name in tool.input_schema.get('required', [])
            for name in tool.input_schema.get('properties', {})
        }
        for tool in tools
    }


@pytest.mark.asyncio
async def test_reference_documents_registered_tool_parameters(signatures):
    markdown = (ROOT / REFERENCE).read_text(encoding='utf-8')

    findings = reference_findings(markdown, signatures)

    assert not findings, '\n' + '\n'.join(findings)


@pytest.mark.asyncio
async def test_markdown_tool_calls_match_published_parameters(signatures):
    paths = subprocess.check_output(  # noqa: S603
        [  # noqa: S607
            'git',
            'ls-files',
            '-z',
            '--cached',
            '--others',
            '--exclude-standard',
            '--',
            '*.md',
        ],
        cwd=ROOT,
        text=True,
    ).split('\0')

    prompts = {prompt.name for prompt in await mcp.list_prompts()}
    findings = [
        finding
        for path in sorted(set(paths) - {''})
        if (ROOT / path).is_file()
        for finding in call_findings(
            path, (ROOT / path).read_text(encoding='utf-8'), signatures, prompts
        )
    ]

    assert not findings, '\n' + '\n'.join(findings)


def test_reference_reports_missing_unknown_and_mislabeled_parameters():
    markdown = dedent("""\
        ### `inspect_host`
        **Parameters:**
        - `host` (string, optional): Host to inspect
        - `limit` (integer): Record count
        - `retired` (optional): Old parameter

        ### `unregistered_tool`
        """)
    schema = {
        'inspect_host': {'host': True, 'limit': False, 'query': False},
        'new_tool': {},
    }

    findings = reference_findings(markdown, schema)

    assert findings == [
        'docs/api-reference.md:3: inspect_host.host: documented as optional, schema says required',
        'docs/api-reference.md:4: inspect_host.limit: documented as required, schema says optional',
        'docs/api-reference.md:5: inspect_host.retired: documented parameter is not in the schema',
        'docs/api-reference.md:1: inspect_host.query: missing from the reference',
        'docs/api-reference.md:7: unregistered_tool: tool is not registered',
        'docs/api-reference.md:1: new_tool: registered tool has no reference entry',
    ]


def test_group_preamble_applies_to_all_entries_until_the_next_group():
    markdown = dedent("""\
        ### Read tools
        Each takes `server_id`, `workspace`, and an optional `region` (`ap1` or `us1`).
        - `scan_host`: `limit` (integer, default: 4)
        #### `inspect_host`
        **Parameters:** `query` (optional, with a literal `foo(bar)`)
        ### Other tools
        - `other_tool`
        """)
    shared = {'server_id': True, 'workspace': True, 'region': False}
    schema = {
        'scan_host': shared | {'limit': False},
        'inspect_host': shared | {'query': False},
        'other_tool': {},
    }

    findings = reference_findings(markdown, schema)

    assert findings == []


def test_reference_inherits_workspace_and_region_conventions_for_tools_that_take_them():
    markdown = dedent("""\
        ## Conventions
        - **`workspace` is always required.** Scope the request to a workspace.
        - **`region` is optional.** It can be inferred from the workspace.
        ## Tools
        - `list_workspaces`
        - `health_check`
        - `inspect_host`
        """)
    schema = {
        'list_workspaces': {'region': False},
        'health_check': {},
        'inspect_host': {'workspace': False, 'region': False},
    }

    findings = reference_findings(markdown, schema)

    assert findings == [
        'docs/api-reference.md:2: inspect_host.workspace: documented as required, schema says optional',
    ]


def test_parameter_cross_reference_inherits_documented_fields():
    markdown = dedent("""\
        ### `inspect_host`
        **Parameters:** `server_id`, `query` (optional)
        ### `inspect_peer`
        **Parameters:** Same as `inspect_host`
        """)
    schema = {
        'inspect_host': {'server_id': True, 'query': False},
        'inspect_peer': {'server_id': True},
    }

    findings = reference_findings(markdown, schema)

    assert findings == [
        'docs/api-reference.md:4: inspect_peer.query: documented parameter is not in the schema',
    ]


def test_brace_alternation_in_resource_uris_is_outside_the_tool_contract():
    markdown = dedent("""\
        ## Resources and prompts
        - `alpacon://metrics/{region}/{workspace}/{server_id}/{cpu|memory}`
        - `incident_response(server_id, workspace)`: A workflow prompt
        """)
    schema = {'inspect_host': {'server_id': True}}

    findings = call_findings(REFERENCE, markdown, schema, {'incident_response'})

    assert findings == []


def test_inline_and_fenced_calls_in_numbered_workflow_steps_are_checked():
    markdown = dedent("""\
        1. `inspect_host(workspace, renamed=True)`: sketch
        2. Inspect the next host.

            ~~~python
            inspect_host(
                query={"nested_key": "text with punctuation: (, foo=3)"},
                retired=True,
            )
            ~~~
        """)
    schema = {'inspect_host': {'workspace': True, 'query': False}}

    findings = call_findings(EXAMPLES, markdown, schema)

    assert findings == [
        'docs/examples.md:1: inspect_host.renamed: example names a parameter outside the schema',
        'docs/examples.md:5: inspect_host.retired: example names a parameter outside the schema',
        'docs/examples.md:5: inspect_host.workspace: required parameter missing from example',
    ]


@pytest.mark.parametrize(
    'call, problem',
    [
        ('inspect_hots(workspace)', 'example tool is not registered'),
        (
            'inspect_hots(name="ci", workspace)',
            'cannot parse tool call (positional argument follows keyword argument)',
        ),
    ],
)
def test_inline_call_to_an_unregistered_name_fails_in_user_docs(call, problem):
    schema = {'inspect_host': {'workspace': True}}

    findings = call_findings(EXAMPLES, f'1. `{call}`', schema)

    assert findings == [f'docs/examples.md:1: inspect_hots: {problem}']


def test_inline_call_to_a_helper_in_contributor_docs_is_not_a_tool_example():
    schema = {'inspect_host': {'workspace': True}}

    findings = call_findings('AGENTS.md', 'Call `validate_file_path()`.', schema)

    assert findings == []


def test_inline_tool_call_in_numbered_plugin_instructions_is_checked():
    path = 'plugins/example/SKILL.md'
    markdown = '1. Run `inspect_host(workspace, old_name=True)`.'
    schema = {'inspect_host': {'workspace': True, 'region': False}}

    findings = call_findings(path, markdown, schema)

    assert findings == [
        'plugins/example/SKILL.md:1: inspect_host.old_name: example names a parameter outside the schema',
    ]


def test_plugin_client_prefix_is_resolved_to_the_published_tool_name():
    markdown = 'Call `mcp__plugin_alpacon_alpacon__inspect_host(unknown=True)`.'
    schema = {'inspect_host': {'workspace': True}}

    findings = call_findings('plugins/example/SKILL.md', markdown, schema)

    assert findings == [
        'plugins/example/SKILL.md:1: inspect_host.unknown: example names a parameter outside the schema',
        'plugins/example/SKILL.md:1: inspect_host.workspace: required parameter missing from example',
    ]


@pytest.mark.parametrize('language', ['python', 'text'])
def test_call_only_fences_report_removed_tools_and_missing_arguments(language):
    markdown = (
        f'```{language}\nawaited_tool(workspace="production")\ninspect_host()\n```'
    )
    schema = {'inspect_host': {'workspace': True}}

    findings = call_findings('README.md', markdown, schema)

    assert findings == [
        'README.md:2: awaited_tool: example tool is not registered',
        'README.md:3: inspect_host.workspace: required parameter missing from example',
    ]


@pytest.mark.parametrize(
    ('path', 'markdown', 'line'),
    [
        (
            REFERENCE,
            '### `inspect_host`\n**Example:**\n```json\n{"old_name": true}\n```',
            4,
        ),
        (
            'README.md',
            '```json\n{"method":"tools/call","params":{"name":"inspect_host","arguments":{"old_name":true}}}\n```',
            2,
        ),
    ],
)
def test_json_tool_arguments_are_checked(path, markdown, line):
    schema = {'inspect_host': {'workspace': True}}

    findings = call_findings(path, markdown, schema)

    assert findings == [
        f'{path}:{line}: inspect_host.old_name: example names a parameter outside the schema',
        f'{path}:{line}: inspect_host.workspace: required parameter missing from example',
    ]

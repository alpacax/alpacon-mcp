"""Generate the tenant request contract from an alpacon-server checkout."""

import argparse
import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import yaml  # type: ignore[import-untyped]

SNAPSHOT = (
    Path(__file__).resolve().parents[1] / 'tests/contract/alpacon_openapi_snapshot.json'
)
ENVIRONMENT = {
    'ACCOUNT_CONNECTED': 'true',
    'ALPACON_ENV': 'local',
    'ALPACON_SECRET_KEY': 'schema-gen',
    'ALPACON_SKIP_INDEX_INIT': 'true',
    'AUTH0_ENABLED': 'true',
    'DEPLOYMENT': 'cloud',
    'EGRESS': 'open',
    'IDP': 'auth0',
}
PROCESS_ENV_KEYS = {
    'HOME',
    'PATH',
    'SYSTEMROOT',
    'TEMP',
    'TMP',
    'TMPDIR',
    'USERPROFILE',
    'UV_CACHE_DIR',
    'XDG_CACHE_HOME',
}
HTTP_METHODS = {'delete', 'get', 'head', 'options', 'patch', 'post', 'put', 'trace'}

type Document = dict[str, Any]
type Fields = dict[str, list[str]]
type Operation = dict[str, Fields | list[Fields]]
type Selection = set[tuple[str, str]]


def resolve(document: Document, node: Document) -> Document:
    seen = set()
    while '$ref' in node:
        ref = node['$ref']
        if not ref.startswith('#/') or ref in seen:
            raise ValueError(f'Unsupported OpenAPI reference: {ref}')
        seen.add(ref)
        node = document
        for key in ref[2:].split('/'):
            node = node[key.replace('~1', '/').replace('~0', '~')]
    return node


def body_fields(document: Document, members: tuple[Document, ...]) -> Fields:
    fields: set[str] = set()
    read_only: set[str] = set()
    required: set[str] = set()
    for member in members:
        for name, value in member.get('properties', {}).items():
            fields.add(name)
            if resolve(document, value).get('readOnly', False):
                read_only.add(name)
        required.update(member.get('required', ()))
    writable = fields - read_only
    return {'properties': sorted(writable), 'required': sorted(required & writable)}


def body_members(
    document: Document, schema: Document
) -> Iterator[tuple[Document, ...]]:
    schema = resolve(document, schema)
    groups = [
        list(body_members(document, member)) for member in schema.get('allOf', ())
    ]
    for keyword in ('oneOf', 'anyOf'):
        if alternatives := schema.get(keyword):
            groups.append(
                [
                    option
                    for member in alternatives
                    for option in body_members(document, member)
                ]
            )
    for combination in product(*groups):
        yield (schema, *(member for members in combination for member in members))


def body_options(document: Document, schema: Document) -> list[Fields]:
    return [
        body_fields(document, members) for members in body_members(document, schema)
    ]


def snapshot_operations(snapshot: Document) -> Selection:
    return {
        (method, path)
        for path, operations in snapshot['paths'].items()
        for method in operations
    }


def added_operation(value: str) -> tuple[str, str]:
    method, _, path = value.partition(' ')
    if method.lower() not in HTTP_METHODS or not path.startswith('/'):
        raise argparse.ArgumentTypeError(
            f'expected "METHOD /path/template/", got {value!r}'
        )
    return method.upper(), path


def reduce_paths(
    document: Document, selection: Selection
) -> dict[str, dict[str, Operation]]:
    paths: dict[str, dict[str, Operation]] = {}
    for path, item in sorted(document['paths'].items()):
        item = resolve(document, item)
        operations = {}
        for method in sorted(item.keys() & HTTP_METHODS):
            if (method.upper(), path) not in selection:
                continue
            operation = item[method]
            # An operation parameter overrides the path item's parameter of the same name.
            query = {
                parameter['name']: parameter.get('required', False)
                for parameter in (
                    resolve(document, node)
                    for node in [
                        *item.get('parameters', ()),
                        *operation.get('parameters', ()),
                    ]
                )
                if parameter['in'] == 'query'
            }
            entry: Operation = {
                'query': {
                    'properties': sorted(query),
                    'required': sorted(name for name in query if query[name]),
                },
            }
            body = resolve(document, operation.get('requestBody', {}))
            if content := body.get('content'):
                # Tools send JSON only, so other media types are not recorded.
                media = content.get('application/json', content.get('*/*'))
                entry['body'] = (
                    body_options(document, media.get('schema', {})) if media else []
                )
            operations[method.upper()] = entry
        if operations:
            paths[path] = operations
    return paths


def snapshot_text(commit: str, paths: dict[str, dict[str, Operation]]) -> str:
    metadata = json.dumps(
        {
            'document': 'tenant (alpacon.urls)',
            'environment': ENVIRONMENT,
            'server_commit': commit,
        },
        indent=2,
        sort_keys=True,
    )
    entries = []
    for path, operations in paths.items():
        methods = ',\n'.join(
            f'      {json.dumps(method)}: {json.dumps(contract, sort_keys=True)}'
            for method, contract in operations.items()
        )
        entries.append(f'    {json.dumps(path)}: {{\n{methods}\n    }}')
    return metadata[:-2] + ',\n  "paths": {\n' + ',\n'.join(entries) + '\n  }\n}\n'


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('server_checkout', type=Path)
    parser.add_argument('--commit', help='Full server commit SHA for a source export')
    parser.add_argument(
        '--add',
        action='append',
        default=[],
        type=added_operation,
        metavar='"METHOD /path/{id}/"',
        help='Operation a tool newly calls; repeat for more than one',
    )
    args = parser.parse_args()
    checkout = args.server_checkout.resolve()
    if not (checkout / 'manage.py').is_file():
        parser.error('server_checkout must contain manage.py')
    commit = (
        args.commit
        or subprocess.check_output(  # noqa: S603
            [shutil.which('git') or 'git', '-C', str(checkout), 'rev-parse', 'HEAD'],
            text=True,
        ).strip()
    )
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        parser.error('--commit must be a full lowercase Git SHA')

    process_env = {
        key: os.environ[key] for key in PROCESS_ENV_KEYS if key in os.environ
    }
    with TemporaryDirectory() as directory:
        schema_file = Path(directory) / 'openapi.yaml'
        subprocess.run(  # noqa: S603
            [
                shutil.which('uv') or 'uv',
                'run',
                'python',
                'manage.py',
                'spectacular',
                '--file',
                str(schema_file),
            ],
            cwd=checkout,
            env=process_env | ENVIRONMENT,
            check=True,
        )
        document = yaml.safe_load(schema_file.read_text(encoding='utf-8'))

    selection = snapshot_operations(json.loads(SNAPSHOT.read_text(encoding='utf-8')))
    selection.update(args.add)
    paths = reduce_paths(document, selection)
    if not paths:
        # Writing it would also erase the operation list the next refresh starts from.
        parser.error('The server schema has none of the snapshot operations')
    missing = selection - snapshot_operations({'paths': paths})
    if unknown := missing & set(args.add):
        parser.error(f'Operations not in the server schema: {sorted(unknown)}')
    for method, path in sorted(missing):
        print(f'Removed by the server: {method} {path}')
    SNAPSHOT.write_text(snapshot_text(commit, paths), encoding='utf-8')


if __name__ == '__main__':
    main()

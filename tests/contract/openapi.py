import re
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from typing import TypedDict
from urllib.parse import parse_qsl, urlsplit


class Fields(TypedDict):
    properties: list[str]
    required: list[str]


class Operation(TypedDict, total=False):
    query: Fields
    body: list[Fields]


type Paths = dict[str, dict[str, Operation]]
type Mismatch = tuple[str, str, str, str, str]

NO_FIELDS: Fields = {'properties': [], 'required': []}


@dataclass(frozen=True)
class Request:
    method: str
    url: str
    params: dict[str, object] | None
    json_data: object


class Contract:
    def __init__(self, paths: Paths, path_values: Collection[str]):
        self.paths = paths
        self.unused = {
            (method, path)
            for path, operations in paths.items()
            for method in operations
        }
        # Any other text in an {id} segment is a literal route the snapshot lacks.
        value = f'(?:{"|".join(map(re.escape, path_values))})'
        self.templates = [
            (
                path,
                re.compile(value.join(map(re.escape, re.split(r'\{[^{}]+\}', path)))),
            )
            for path in sorted(paths, key=lambda path: path.count('{'))
            if '{' in path
        ]

    def compare(self, tool: str, request: Request) -> Iterator[Mismatch]:
        url = urlsplit(request.url)
        path = url.path
        if path not in self.paths:
            path = next(
                (name for name, pattern in self.templates if pattern.fullmatch(path)),
                path,
            )
        operation = self.paths.get(path, {}).get(request.method)
        if operation is None:
            yield tool, request.method, path, 'operation', ''
            return
        self.unused.discard((request.method, path))

        options = operation.get('body', [])
        data = request.json_data
        if data is not None and 'body' in operation and not options:
            yield tool, request.method, path, 'media_type', 'application/json'
        if data is not None and not isinstance(data, dict):
            yield tool, request.method, path, 'body_shape', type(data).__name__
        keys = set(data) if isinstance(data, dict) else set()
        differences = [
            {('body', field) for field in keys - set(fields['properties'])}
            | {('required', field) for field in set(fields['required']) - keys}
            for fields in options or [NO_FIELDS]
        ]
        for kind, field in min(differences, key=len):
            yield tool, request.method, path, kind, field
        query = {key for key, _ in parse_qsl(url.query, keep_blank_values=True)}
        query.update(request.params or {})
        declared = operation.get('query', NO_FIELDS)
        for key in query - set(declared['properties']):
            yield tool, request.method, path, 'query', key
        for key in set(declared['required']) - query:
            yield tool, request.method, path, 'required_query', key

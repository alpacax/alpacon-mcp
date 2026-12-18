import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TypedDict
from urllib.parse import parse_qsl, urlsplit


class BodyFields(TypedDict):
    properties: list[str]
    required: list[str]


class Operation(TypedDict, total=False):
    query: list[str]
    body: dict[str, list[BodyFields]]


type Paths = dict[str, dict[str, Operation]]
type Mismatch = tuple[str, str, str, str, str]


@dataclass(frozen=True)
class Request:
    method: str
    url: str
    params: dict[str, object] | None
    json_data: object


class Contract:
    def __init__(self, paths: Paths):
        self.paths = paths
        self.templates = [
            (path, re.compile(re.sub(r'\\\{[^{}]+\\\}', '[^/]+', re.escape(path))))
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

        content = operation.get('body', {})
        options = content.get('application/json', content.get('*/*', []))
        data = request.json_data
        if data is not None and not options and content:
            yield tool, request.method, path, 'media_type', 'application/json'
        if data is not None and not isinstance(data, dict):
            yield tool, request.method, path, 'body_shape', type(data).__name__
        keys = set(data) if isinstance(data, dict) else set()
        differences = [
            {('body', field) for field in keys - set(fields['properties'])}
            | {('required', field) for field in set(fields['required']) - keys}
            for fields in options or [{'properties': [], 'required': []}]
        ]
        for kind, field in min(differences, key=len):
            yield tool, request.method, path, kind, field
        query = {key for key, _ in parse_qsl(url.query, keep_blank_values=True)}
        query.update(request.params or {})
        for key in query - set(operation.get('query', ())):
            yield tool, request.method, path, 'query', key

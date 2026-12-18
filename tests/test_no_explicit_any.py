"""Keep explicit Any out of the checked Python sources."""

import ast
from pathlib import Path
from typing import TypeGuard

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_TYPING_MODULES = {'typing', 'typing_extensions'}
_VALUE_QUALIFIERS = {'Annotated', 'Literal'}
_ALLOWED: dict[Path, str] = {}


def _is_qualified_any(node: ast.AST, aliases: set[str]) -> TypeGuard[ast.Attribute]:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == 'Any'
        and isinstance(node.value, ast.Name)
        and node.value.id in aliases
    )


def _type_expression_uses_any(
    node: ast.AST, aliases: set[str], qualifiers: dict[str, str]
) -> bool:
    if _is_qualified_any(node, aliases):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            expression = ast.parse(node.value, mode='eval')
        except SyntaxError:
            return False
        return _type_expression_uses_any(expression, aliases, qualifiers)
    if isinstance(node, ast.Subscript):
        qualifier = qualifiers.get(ast.unparse(node.value))
        if qualifier == 'Literal':
            return False
        if (
            qualifier == 'Annotated'
            and isinstance(node.slice, ast.Tuple)
            and node.slice.elts
        ):
            return _type_expression_uses_any(node.slice.elts[0], aliases, qualifiers)
    return any(
        _type_expression_uses_any(child, aliases, qualifiers)
        for child in ast.iter_child_nodes(node)
    )


def _alias_value(node: ast.AST) -> ast.expr | None:
    """The aliased type of `X: TypeAlias = ...` or an implicit `X = list[...]` alias."""
    if isinstance(node, ast.AnnAssign) and node.value is not None:
        name = node.annotation
        if (
            isinstance(name, ast.Attribute | ast.Name)
            and (getattr(name, 'attr', None) or getattr(name, 'id', None))
            == 'TypeAlias'
        ):
            return node.value
    if isinstance(node, ast.Assign) and isinstance(
        node.value, ast.Subscript | ast.BinOp
    ):
        return node.value
    return None


def _explicit_any_lines(tree: ast.AST) -> set[int]:
    lines: set[int] = set()
    aliases: set[str] = set()
    qualifiers: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases.update(
                name.asname or name.name
                for name in node.names
                if name.name in _TYPING_MODULES
            )
        elif (
            isinstance(node, ast.ImportFrom)
            and node.level == 0
            and node.module in _TYPING_MODULES
        ):
            for name in node.names:
                if name.name in {'Any', '*'}:
                    lines.add(node.lineno)
                elif name.name in _VALUE_QUALIFIERS:
                    qualifiers[name.asname or name.name] = name.name

    if not aliases:
        return lines
    qualifiers.update(
        (f'{alias}.{name}', name) for alias in aliases for name in _VALUE_QUALIFIERS
    )
    for node in ast.walk(tree):
        if _is_qualified_any(node, aliases):
            lines.add(node.lineno)
        annotation = None
        if isinstance(node, (ast.arg, ast.AnnAssign)):
            annotation = node.annotation
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            annotation = node.returns
        elif isinstance(node, ast.TypeAlias):
            annotation = node.value
        alias = _alias_value(node)
        if alias is not None and _type_expression_uses_any(alias, aliases, qualifiers):
            lines.add(alias.lineno)
        if annotation is not None and _type_expression_uses_any(
            annotation, aliases, qualifiers
        ):
            lines.add(annotation.lineno)
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.type_comment
        ):
            expression = ast.parse(node.type_comment, mode='func_type')
        elif (
            isinstance(
                node,
                (ast.Assign, ast.For, ast.AsyncFor, ast.With, ast.AsyncWith, ast.arg),
            )
            and node.type_comment
        ):
            expression = ast.parse(node.type_comment, mode='eval')
        else:
            continue
        if _type_expression_uses_any(expression, aliases, qualifiers):
            lines.add(node.lineno)
    return lines


@pytest.mark.parametrize(
    ('source', 'expected_lines'),
    [
        ('from typing import Any as Dynamic', {1}),
        ('from typing_extensions import Any', {1}),
        ('import typing\nx: typing.Any', {2}),
        ('import typing_extensions as te\nx: list["te.Any"]', {2}),
        ('import typing as t\nx = 1  # type: t.Any', {2}),
        ('import typing as t\ndef f(x):  # type: (t.Any) -> object\n    return x', {2}),
        ('import typing as t\nValues: t.TypeAlias = list["t.Any"]', {2}),
        (
            'import typing as t\nfrom typing import TypeAlias\nV: TypeAlias = "t.Any"',
            {3},
        ),
        ('import typing as t\nValues = list["t.Any"]', {2}),
        ('import typing as t\nValues = dict[str, "t.Any"] | None', {2}),
        ('import typing as t\nlabel = "t.Any"', set()),
        ('import typing as t\nx: t.Literal["t.Any"]', set()),
        (
            (
                'import typing as t\nfrom typing_extensions import Annotated as Meta\n'
                'x: Meta[str, "t.Any"]'
            ),
            set(),
        ),
    ],
)
def test_explicit_any_detection_follows_typing_imports(source, expected_lines):
    tree = ast.parse(source, type_comments=True)

    lines = _explicit_any_lines(tree)

    assert lines == expected_lines


def test_checked_sources_do_not_use_unexempted_explicit_any():
    sources = [Path(name) for name in ('main.py', 'main_http.py', 'server.py')]
    for name in ('tools', 'utils', 'tests'):
        sources.extend(
            path.relative_to(_ROOT)
            for extension in ('*.py', '*.pyi')
            for path in (_ROOT / name).rglob(extension)
        )

    violations = {
        path: lines
        for path in sources
        if (
            lines := _explicit_any_lines(
                ast.parse((_ROOT / path).read_bytes(), type_comments=True)
            )
        )
    }

    unexpected = [
        f'{path}:{line}'
        for path in sorted(violations.keys() - _ALLOWED.keys())
        for line in sorted(violations[path])
    ]
    stale = [
        f'Stale Any allowance: {path}'
        for path in sorted(_ALLOWED.keys() - violations.keys())
    ]
    assert not (unexpected or stale), '\n'.join([*unexpected, *stale])

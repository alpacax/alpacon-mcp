"""Check the JSON shapes that tool response assertions rely on."""

from utils.types import JsonValue, is_json_value


def json_object(value: object) -> dict[str, JsonValue]:
    if not is_json_value(value) or not isinstance(value, dict):
        raise AssertionError(f'Expected a JSON object, got {type(value).__name__}')
    return value


def json_array(value: object) -> list[JsonValue]:
    if not is_json_value(value) or not isinstance(value, list):
        raise AssertionError(f'Expected a JSON array, got {type(value).__name__}')
    return value


def json_string(value: object) -> str:
    if not isinstance(value, str):
        raise AssertionError(f'Expected a JSON string, got {type(value).__name__}')
    return value


def json_container(value: object) -> dict[str, JsonValue] | list[JsonValue] | str:
    if not is_json_value(value) or not isinstance(value, (dict, list, str)):
        raise AssertionError(f'Expected a JSON container, got {type(value).__name__}')
    return value

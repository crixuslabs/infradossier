from __future__ import annotations

from typing import Any


def is_expression(value: Any) -> bool:
    return isinstance(value, str) and "${" in value


def literal(value: Any) -> Any:
    """Return the value unless it is an unresolved Terraform expression."""
    return None if is_expression(value) else value


def as_bool(value: Any) -> bool | None:
    value = literal(value)
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None


def as_int(value: Any) -> int | None:
    value = literal(value)
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return None


def as_text(value: Any) -> str | None:
    value = literal(value)
    if value is None or isinstance(value, (dict, list)):
        return None
    return str(value)


def as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def blocks(attributes: dict, name: str) -> list[dict]:
    return [item for item in as_list(attributes.get(name)) if isinstance(item, dict)]


def first_block(attributes: dict, name: str) -> dict:
    found = blocks(attributes, name)
    return found[0] if found else {}


def nested(data: Any, *path: str) -> Any:
    current = data
    for key in path:
        if isinstance(current, list):
            current = current[0] if current else None
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def references(value: Any, resource_type: str, name: str) -> bool:
    return isinstance(value, str) and f"{resource_type}.{name}." in value + "."


def strip_markers(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: strip_markers(item)
            for key, item in value.items()
            if key != "__is_block__"
        }
    if isinstance(value, list):
        return [strip_markers(item) for item in value]
    return value

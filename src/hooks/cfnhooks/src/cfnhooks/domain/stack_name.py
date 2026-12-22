"""Removes the random ending that nested stacks and StackSet instances add to a name."""

import re

_STACK_SET = re.compile(r"(StackSet-.+)-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_NESTED = re.compile(r"(.+-[A-Za-z0-9]+)-[A-Z0-9]{8,14}")


def without_stack_set_id(name: str) -> str:
    match = _STACK_SET.fullmatch(name)
    return match.group(1) if match else name


def looks_nested(name: str) -> bool:
    """True when only the parent of the stack can tell whether the ending is random."""
    return without_stack_set_id(name) == name and _NESTED.fullmatch(name) is not None


def without_nested_ending(name: str, parent_name: str, normalized_parent: str) -> str:
    """Normalize the name of a stack that is known to be nested in the given parent."""
    match = _NESTED.fullmatch(name)
    base = match.group(1) if match else name
    if base.startswith(f"{parent_name}-"):
        return normalized_parent + base[len(parent_name) :]
    return base


def name_from_id(stack_id: str) -> str:
    """Return the stack name inside a stack ARN, or an empty string."""
    parts = stack_id.split("/")
    return parts[1] if len(parts) > 1 else ""

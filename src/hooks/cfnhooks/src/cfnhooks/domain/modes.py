"""Environments, modes and the four hooks."""

from dataclasses import dataclass
from enum import StrEnum


class Env(StrEnum):
    DEV = "dev"
    PROD = "prod"


class Mode(StrEnum):
    WARN = "WARN"
    FAIL = "FAIL"


class Target(StrEnum):
    RESOURCE = "RESOURCE"
    STACK = "STACK"


class HookRole(StrEnum):
    WARN = "Warn"
    BLOCK = "Block"


@dataclass(frozen=True)
class Hook:
    target: Target
    role: HookRole


_HOOKS = {f"{target.title()}{role}": Hook(target, role) for target in Target for role in HookRole}


def parse_hook(type_name: object) -> Hook | None:
    """Return the hook named by the last part of a hook type name, or None."""
    if not isinstance(type_name, str):
        return None
    return _HOOKS.get(type_name.rsplit("::", 1)[-1])

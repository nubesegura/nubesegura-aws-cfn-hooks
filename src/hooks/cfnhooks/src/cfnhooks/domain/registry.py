"""Finds the controls, so that adding one does not touch any other file."""

import importlib
import pkgutil
from collections.abc import Sequence
from types import ModuleType

from cfnhooks.domain import controls as package
from cfnhooks.domain.control import AnyControl
from cfnhooks.domain.modes import Env, Target


def discover(controls: ModuleType = package) -> tuple[AnyControl, ...]:
    """Load every module of the package; names that start with "_" are shared helpers."""
    found: dict[str, AnyControl] = {}
    for name in sorted(module.name for module in pkgutil.iter_modules(controls.__path__)):
        if name.startswith("_"):
            continue
        control = importlib.import_module(f"{controls.__name__}.{name}").CONTROL
        if control.spec.control_id in found:
            raise ValueError(f"two control modules have the ID {control.spec.control_id}")
        found[control.spec.control_id] = control
    return tuple(found.values())


def controls_for(
    controls: Sequence[AnyControl], target: Target, resource_type: str, env: Env
) -> list[AnyControl]:
    return [
        control
        for control in controls
        if control.spec.target is target
        and resource_type in control.spec.resource_types
        and env in control.spec.environments
    ]

"""Inputs of a deployment. None means the value was missing or not valid."""

from collections.abc import Mapping
from dataclasses import dataclass

from cfnhooks.domain.modes import Env, Mode


@dataclass(frozen=True)
class Settings:
    env: Env | None
    modes: Mapping[str, Mode] | None
    portal_url: str = ""

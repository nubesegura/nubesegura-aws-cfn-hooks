"""One evaluation asked by CloudFormation, and the key of an exception."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from cfnhooks.domain.modes import Hook


@dataclass(frozen=True)
class Request:
    account_id: str
    region: str
    identity_ok: bool
    hook: Hook | None
    stack_id: str
    stack_name: str
    logical_id: str | None
    resource_type: str
    properties: Mapping[str, Any] | None = field(repr=False)
    attempt: int = 1
    # Presigned address of the templates, only for the stack hooks.
    template_url: str = field(default="", repr=False)


@dataclass(frozen=True)
class ExceptionKey:
    """A logical ID of None is an exception of a complete stack."""

    control_id: str
    account_id: str
    region: str
    stack_name: str
    logical_id: str | None

    @property
    def sort_key(self) -> str:
        """Sort key in the table. "-" is never a logical ID and marks a complete stack."""
        last = "-" if self.logical_id is None else self.logical_id
        return "#".join((self.region, self.stack_name, self.control_id, last))

"""One evaluation asked by CloudFormation, and the key of an exception."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any

from cfnhooks.domain.modes import Hook

# The furthest an exception may expire from the day it is read. The loader writes no further.
MAX_EXCEPTION_DAYS = 180


def beyond_limit(expires: date, today: date) -> bool:
    """Whether a record expires too far ahead to be in force. Both days are in UTC."""
    return expires > today + timedelta(days=MAX_EXCEPTION_DAYS)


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

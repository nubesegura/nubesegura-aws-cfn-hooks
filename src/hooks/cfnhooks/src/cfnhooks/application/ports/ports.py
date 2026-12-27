"""Everything outside the use cases."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any, Protocol

from cfnhooks.application.messages import Email
from cfnhooks.domain.request import ExceptionKey
from cfnhooks.domain.result import LogEntry
from cfnhooks.domain.tags import Parameter


class Clock(Protocol):
    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...

    def now(self) -> datetime:
        """Current time in UTC."""
        ...


class ExceptionStore(Protocol):
    def find(self, key: ExceptionKey) -> date | None:
        """Return the expiry day of the record with exactly this key, expired or not.

        Raise when the store does not answer or the record cannot be read.
        """
        ...


class Notifier(Protocol):
    def publish(self, email: Email) -> None: ...


class EventLog(Protocol):
    def write(self, entry: LogEntry) -> None: ...


@dataclass(frozen=True)
class StackFacts:
    """What one description of a stack says. Values are never shown."""

    tags: Mapping[str, str] = field(repr=False)
    parameters: Mapping[str, Parameter] = field(repr=False)
    parent_id: str | None


class TemplateReader(Protocol):
    def read(self, stack_id: str, url: str) -> Mapping[str, Any]:
        """Return the template of the operation. Failures raise EvaluationError."""
        ...


class StackReader(Protocol):
    def describe(self, stack_id: str) -> StackFacts:
        """Failures raise EvaluationError."""
        ...

    def parent_id(self, stack_id: str) -> str | None:
        """Return the ID of the parent stack. Failures raise EvaluationError."""
        ...

"""Everything outside the use cases."""

from datetime import date, datetime
from typing import Protocol

from cfnhooks.application.messages import Email
from cfnhooks.domain.request import ExceptionKey
from cfnhooks.domain.result import LogEntry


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


class StackReader(Protocol):
    def parent_id(self, stack_id: str) -> str | None:
        """Return the ID of the parent stack. Failures raise EvaluationError."""
        ...

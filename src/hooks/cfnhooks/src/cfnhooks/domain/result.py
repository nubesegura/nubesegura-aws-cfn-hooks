"""Typed results. Nothing here can carry a resource property except one checked evidence."""

from dataclasses import dataclass
from datetime import date
from enum import StrEnum

from cfnhooks.domain import safe


class Reason(StrEnum):
    """Why a control could not be evaluated."""

    ACCESS_DENIED = "ACCESS_DENIED"
    THROTTLED = "THROTTLED"
    AWS_ERROR = "AWS_ERROR"
    TEMPLATE = "TEMPLATE"
    EXCEPTIONS_TABLE = "EXCEPTIONS_TABLE"
    DEADLINE = "DEADLINE"
    INTERNAL = "INTERNAL"
    CONFIG = "CONFIG"


@dataclass(frozen=True)
class Compliant:
    pass


@dataclass(frozen=True)
class Finding:
    evidence: str


@dataclass(frozen=True)
class NotEvaluated:
    reason: Reason
    aws_code: str = ""


Verdict = Compliant | Finding | NotEvaluated


class EvaluationError(Exception):
    """A read failed. It carries codes only, never the text of the original error."""

    def __init__(self, reason: Reason, aws_code: str = "") -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.aws_code = safe.shown(aws_code, safe.AWS_CODE) if aws_code else ""


class Event(StrEnum):
    COMPLIANT = "compliant"
    FINDING = "finding"
    EXCEPTED = "excepted"
    EXCEPTION_BEYOND_LIMIT = "exception_beyond_limit"
    NOT_EVALUATED = "could_not_evaluate"
    PARENT_UNKNOWN = "parent_unknown"
    JUDGED_AT_ROOT = "judged_at_root"
    VALUE_NOT_RESOLVED = "value_not_resolved"
    EMAIL_SENT = "email_sent"
    EMAIL_SUPPRESSED = "email_suppressed"
    EMAIL_FAILED = "email_failed"
    DONE = "done"


@dataclass(frozen=True)
class Subject:
    """What was evaluated, already checked against the allowed characters."""

    account_id: str
    region: str
    stack: str
    logical_id: str
    resource_type: str


@dataclass(frozen=True)
class LogEntry:
    event: Event
    subject: Subject
    control_id: str = ""
    reason: Reason | None = None
    aws_code: str = ""
    error_class: str = ""
    evidence: str = ""
    expires_on: date | None = None
    attempt: int = 1
    duration_ms: int = 0
    suppressed: int = 0
    # Logical IDs of a stack check, already checked against the allowed characters.
    resources: tuple[str, ...] = ()

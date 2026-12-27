"""In-memory ports, a simulated clock and fake controls."""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

from cfnhooks.application.budget import Budget
from cfnhooks.application.error_limit import ErrorEmailLimiter
from cfnhooks.application.messages import Email
from cfnhooks.application.ports.ports import StackFacts
from cfnhooks.application.settings import Settings
from cfnhooks.application.use_cases.evaluate import Answer, Engine
from cfnhooks.domain.control import AccountReads, Control, ControlSpec
from cfnhooks.domain.modes import Env, Hook, HookRole, Mode, Target
from cfnhooks.domain.request import ExceptionKey, Request
from cfnhooks.domain.result import Finding, LogEntry, Verdict

ACCOUNT = "000000000000"
STACK = "example-stack"
STACK_ID = f"arn:aws:cloudformation:us-west-2:{ACCOUNT}:stack/{STACK}/1a2b"
LAMBDA = "AWS::Lambda::Function"
TABLE = "tb-example-exceptions"
TABLE_ARN = f"arn:aws:dynamodb:us-east-2:{ACCOUNT}:table/{TABLE}"
RESOURCE_WARN = Hook(Target.RESOURCE, HookRole.WARN)
RESOURCE_BLOCK = Hook(Target.RESOURCE, HookRole.BLOCK)


def create_exceptions_table(client: Any) -> None:
    keys = ("account_id", "exception_key")
    client.create_table(
        TableName=TABLE,
        KeySchema=[
            {"AttributeName": n, "KeyType": t} for n, t in zip(keys, ("HASH", "RANGE"), strict=True)
        ],
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in keys],
        BillingMode="PAY_PER_REQUEST",
    )


def put_exception(client: Any, key: ExceptionKey, expires_on: str) -> None:
    values = {
        "account_id": key.account_id,
        "exception_key": key.sort_key,
        "expires_on": expires_on,
    }
    client.put_item(TableName=TABLE, Item={name: {"S": value} for name, value in values.items()})


class FakeClock:
    def __init__(self) -> None:
        self.seconds = 0.0
        self.start = datetime(2026, 1, 15, 12, tzinfo=UTC)

    def monotonic(self) -> float:
        return self.seconds

    def sleep(self, seconds: float) -> None:
        self.seconds += seconds

    def now(self) -> datetime:
        return self.start + timedelta(seconds=self.seconds)


class FakeNotifier:
    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.sent: list[Email] = []
        self.error: Exception | None = None
        self.seconds = 0.0

    def publish(self, email: Email) -> None:
        self.clock.sleep(self.seconds)
        if self.error:
            raise self.error
        self.sent.append(email)


class FakeLog:
    def __init__(self) -> None:
        self.entries: list[LogEntry] = []

    def write(self, entry: LogEntry) -> None:
        self.entries.append(entry)

    def events(self) -> list[str]:
        return [entry.event.value for entry in self.entries]


@dataclass
class FakeExceptions:
    found: dict[ExceptionKey, date] = field(default_factory=dict)
    error: Exception | None = None
    keys: list[ExceptionKey] = field(default_factory=list)

    def find(self, key: ExceptionKey) -> date | None:
        self.keys.append(key)
        if self.error:
            raise self.error
        return self.found.get(key)


@dataclass
class FakeTemplates:
    template: Mapping[str, Any] = field(default_factory=dict)
    error: Exception | None = None
    calls: int = 0

    def read(self, stack_id: str, url: str) -> Mapping[str, Any]:
        self.calls += 1
        if self.error:
            raise self.error
        return self.template


@dataclass
class FakeStacks:
    facts: StackFacts = field(default_factory=lambda: StackFacts({}, {}, None))
    parents: dict[str, str] = field(default_factory=dict)
    error: Exception | None = None
    calls: list[str] = field(default_factory=list)

    def describe(self, stack_id: str) -> StackFacts:
        self.calls.append(stack_id)
        if self.error:
            raise self.error
        return self.facts

    def parent_id(self, stack_id: str) -> str | None:
        self.calls.append(stack_id)
        if self.error:
            raise self.error
        return self.parents.get(stack_id)


class NoReads:
    def subnet_zones(self, subnet_ids: Sequence[str]) -> Mapping[str, str]:
        raise AssertionError("no read expected")


def fake_control(
    control_id: str = "SC-AWS-TEST-001",
    verdict: Verdict | Callable[[], Verdict] | None = None,
    environments: tuple[Env, ...] = (Env.DEV, Env.PROD),
    target: Target = Target.RESOURCE,
) -> Control:
    result = verdict if verdict is not None else Finding("evidence-1")

    def evaluate(properties: Mapping[str, Any], reads: AccountReads) -> Verdict:
        return result() if callable(result) else result

    spec = ControlSpec(
        control_id=control_id,
        title=f"Title of {control_id}",
        severity="MEDIUM",
        environments=frozenset(environments),
        target=target,
        resource_types=frozenset({LAMBDA}),
        finding_reason=f"Reason of {control_id}",
        remediation=f"Remediation of {control_id}",
        evidence_pattern=re.compile(r"evidence-[0-9]+"),
    )
    return Control(spec, evaluate)


def request(**changes: Any) -> Request:
    values: dict[str, Any] = {
        "account_id": ACCOUNT,
        "region": "us-west-2",
        "identity_ok": True,
        "hook": RESOURCE_WARN,
        "stack_id": STACK_ID,
        "stack_name": STACK,
        "logical_id": "ExampleFunction",
        "resource_type": LAMBDA,
        "properties": {},
        "attempt": 1,
    }
    return Request(**(values | changes))


class Rig:
    """An engine with every port in memory."""

    def __init__(
        self,
        *controls: Control,
        env: Env | None = Env.DEV,
        modes: Mapping[str, Mode] | None = None,
        portal_url: str = "",
        reads: AccountReads | None = None,
    ) -> None:
        self.clock = FakeClock()
        self.notifier = FakeNotifier(self.clock)
        self.log = FakeLog()
        self.exceptions = FakeExceptions()
        self.stacks = FakeStacks()
        self.templates = FakeTemplates()
        if modes is None:
            modes = {control.spec.control_id: Mode.WARN for control in controls}
        self.engine = Engine(
            settings=Settings(env=env, modes=modes, portal_url=portal_url),
            controls=controls,
            reads=reads or NoReads(),
            exceptions=self.exceptions,
            stacks=self.stacks,
            templates=self.templates,
            notifier=self.notifier,
            log=self.log,
            budget=Budget(self.clock),
            limiter=ErrorEmailLimiter(self.clock),
            clock=self.clock,
        )

    def run(self, **changes: Any) -> Answer:
        return self.engine.evaluate(request(**changes))

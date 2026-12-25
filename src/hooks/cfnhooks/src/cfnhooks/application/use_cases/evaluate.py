"""Decision order: applies, evaluate, exception, finding emails, error email, answer."""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import date

from cfnhooks.application.budget import Budget
from cfnhooks.application.error_limit import ErrorEmailLimiter
from cfnhooks.application.messages import (
    Email,
    Failure,
    FindingResult,
    answer_message,
    error_email,
    finding_email,
)
from cfnhooks.application.ports.ports import (
    Clock,
    EventLog,
    ExceptionStore,
    Notifier,
    StackReader,
)
from cfnhooks.application.settings import Settings
from cfnhooks.domain import safe, stack_name
from cfnhooks.domain.control import AccountReads, Control
from cfnhooks.domain.modes import Env, HookRole, Mode
from cfnhooks.domain.registry import controls_for
from cfnhooks.domain.request import ExceptionKey, Request
from cfnhooks.domain.result import (
    Compliant,
    EvaluationError,
    Event,
    Finding,
    LogEntry,
    NotEvaluated,
    Reason,
    Subject,
    Verdict,
)

_MAX_NESTING = 5


@dataclass(frozen=True)
class Answer:
    success: bool
    message: str


def subject_of(request: Request | None) -> Subject:
    """Check every value that will be shown; a stack target is named by its stack."""
    if request is None:
        return Subject(*[safe.NOT_SHOWN] * 5)
    logical_id = (
        safe.shown(request.logical_id, safe.LOGICAL_ID, 255)
        if request.logical_id is not None
        else safe.shown(request.stack_name, safe.STACK_NAME)
    )
    return Subject(
        account_id=safe.shown(request.account_id, safe.ACCOUNT_ID),
        region=safe.shown(request.region, safe.REGION),
        stack=safe.shown(request.stack_name, safe.STACK_NAME),
        logical_id=logical_id,
        resource_type=safe.shown(request.resource_type, safe.RESOURCE_TYPE),
    )


class Engine:
    def __init__(
        self,
        *,
        settings: Settings,
        controls: Sequence[Control],
        reads: AccountReads,
        exceptions: ExceptionStore,
        stacks: StackReader,
        notifier: Notifier,
        log: EventLog,
        budget: Budget,
        limiter: ErrorEmailLimiter,
        clock: Clock,
    ) -> None:
        self._settings = settings
        self._controls = controls
        self._reads = reads
        self._exceptions = exceptions
        self._stacks = stacks
        self._notifier = notifier
        self._log = log
        self._budget = budget
        self._limiter = limiter
        self._clock = clock
        self._parents: dict[str, str | None] = {}
        # Error class and AWS code of the failed table lookup of the current invocation.
        self._table_failure: tuple[str, str] | None = None

    def evaluate(self, request: Request) -> Answer:
        self._budget.start()
        self._table_failure = None
        subject = subject_of(request)
        judged, failures = self._select(request)
        findings: list[FindingResult] = []
        for control in judged:
            self._judge(request, subject, control, findings, failures)
        return self._finish(request, subject, findings, failures)

    def internal_error(self, request: Request | None, error_class: str) -> Answer:
        """Answer and report a crash. Only the class of the error is kept."""
        if request is None:
            self._budget.start()
        subject = subject_of(request)
        failure = Failure(Reason.INTERNAL)
        self._write(Event.NOT_EVALUATED, subject, reason=Reason.INTERNAL, error_class=error_class)
        return self._finish(request, subject, [], [failure])

    def _select(self, request: Request) -> tuple[list[Control], list[Failure]]:
        """Return the controls this hook judges, or why it cannot tell."""
        env, modes, hook = self._settings.env, self._settings.modes, request.hook
        if env is None or modes is None or hook is None or not request.identity_ok:
            return [], [self._engine_failure(request, Reason.CONFIG)]
        candidates = controls_for(self._controls, hook.target, request.resource_type, env)
        failures = []
        for control in candidates:
            control_id = control.spec.control_id
            # Only the warning hook reports it: an unknown mode must not block prod.
            if control_id not in modes and hook.role is HookRole.WARN:
                failures.append(Failure(Reason.CONFIG, control_id))
                self._write(
                    Event.NOT_EVALUATED,
                    subject_of(request),
                    control_id=control_id,
                    reason=Reason.CONFIG,
                )
        candidates = [c for c in candidates if c.spec.control_id in modes]
        if env is Env.DEV:
            # Dev never stops: the warning hook judges everything and the blocking one nothing.
            judged = candidates if hook.role is HookRole.WARN else []
        else:
            wanted = Mode.FAIL if hook.role is HookRole.BLOCK else Mode.WARN
            judged = [c for c in candidates if modes[c.spec.control_id] is wanted]
            if hook.role is HookRole.BLOCK and not judged:
                failures = [self._engine_failure(request, Reason.CONFIG)]
        if judged and request.properties is None:
            return [], [self._engine_failure(request, Reason.TEMPLATE)]
        return judged, failures

    def _engine_failure(self, request: Request, reason: Reason) -> Failure:
        self._write(Event.NOT_EVALUATED, subject_of(request), reason=reason)
        return Failure(reason)

    def _run(self, request: Request, subject: Subject, control: Control) -> Verdict:
        try:
            return control.evaluate(request.properties or {}, self._reads)
        except EvaluationError as error:
            return NotEvaluated(error.reason, error.aws_code)
        except Exception as error:
            self._write(
                Event.NOT_EVALUATED,
                subject,
                control_id=control.spec.control_id,
                reason=Reason.INTERNAL,
                error_class=type(error).__name__,
            )
            return NotEvaluated(Reason.INTERNAL)

    def _judge(
        self,
        request: Request,
        subject: Subject,
        control: Control,
        findings: list[FindingResult],
        failures: list[Failure],
    ) -> None:
        control_id = control.spec.control_id
        verdict = self._run(request, subject, control)
        if isinstance(verdict, Compliant):
            self._write(Event.COMPLIANT, subject, control_id=control_id)
        elif isinstance(verdict, NotEvaluated):
            failures.append(Failure(verdict.reason, control_id, verdict.aws_code))
            self._write(
                Event.NOT_EVALUATED,
                subject,
                control_id=control_id,
                reason=verdict.reason,
                aws_code=verdict.aws_code,
            )
        elif isinstance(verdict, Finding):
            self._report(request, subject, control, verdict, findings, failures)

    def _report(
        self,
        request: Request,
        subject: Subject,
        control: Control,
        verdict: Finding,
        findings: list[FindingResult],
        failures: list[Failure],
    ) -> None:
        control_id = control.spec.control_id
        name, parent_unknown = self._exception_name(request, subject)
        key = ExceptionKey(control_id, request.account_id, request.region, name, request.logical_id)
        expires = self._find_exception(key, subject, failures)
        if expires and expires >= self._clock.now().date():
            self._write(Event.EXCEPTED, subject, control_id=control_id, expires_on=expires)
            return
        evidence = safe.shown(verdict.evidence, control.spec.evidence_pattern)
        findings.append(FindingResult(control.spec, evidence, parent_unknown))
        self._write(Event.FINDING, subject, control_id=control_id, evidence=evidence)

    def _find_exception(
        self, key: ExceptionKey, subject: Subject, failures: list[Failure]
    ) -> date | None:
        """Return the expiry day. After one failure the table is left alone: retries cost emails."""
        if self._table_failure is None:
            try:
                return self._exceptions.find(key)
            except Exception as error:
                code = error.aws_code if isinstance(error, EvaluationError) else ""
                self._table_failure = (type(error).__name__, code)
        error_class, code = self._table_failure
        failures.append(Failure(Reason.EXCEPTIONS_TABLE, key.control_id, code))
        self._write(
            Event.NOT_EVALUATED,
            subject,
            control_id=key.control_id,
            reason=Reason.EXCEPTIONS_TABLE,
            aws_code=code,
            error_class=error_class,
        )
        return None

    def _exception_name(self, request: Request, subject: Subject) -> tuple[str, bool]:
        """Return the stack name used in exception keys and whether the parent is unknown."""
        try:
            return self._normalize(request.stack_name, request.stack_id, _MAX_NESTING), False
        except EvaluationError as error:
            self._write(Event.PARENT_UNKNOWN, subject, reason=error.reason, aws_code=error.aws_code)
        except Exception as error:
            self._write(Event.PARENT_UNKNOWN, subject, error_class=type(error).__name__)
        return request.stack_name, True

    def _normalize(self, name: str, stack_id: str, depth: int) -> str:
        if depth == 0 or not stack_name.looks_nested(name):
            return stack_name.without_stack_set_id(name)
        if stack_id not in self._parents:
            self._parents[stack_id] = self._stacks.parent_id(stack_id)
        parent_id = self._parents[stack_id]
        if not parent_id:
            return name
        parent = stack_name.name_from_id(parent_id)
        normalized = self._normalize(parent, parent_id, depth - 1)
        return stack_name.without_nested_ending(name, parent, normalized)

    def _finish(
        self,
        request: Request | None,
        subject: Subject,
        findings: list[FindingResult],
        failures: list[Failure],
    ) -> Answer:
        env, hook = self._settings.env, request.hook if request else None
        blocking = hook is not None and hook.role is HookRole.BLOCK
        stopped = blocking and env is Env.PROD
        attempt = request.attempt if request else 1
        for finding in findings:
            email = finding_email(subject, finding, stopped, self._settings.portal_url)
            self._send(email, subject, attempt, control_id=finding.spec.control_id)
        if failures:
            self._send_error(subject, failures, attempt)
        unevaluated = [f for f in failures if f.reason is not Reason.EXCEPTIONS_TABLE]
        success = (env is Env.DEV and blocking) or not (findings or unevaluated)
        self._write(
            Event.DONE,
            subject,
            attempt=attempt,
            duration_ms=int(self._budget.elapsed() * 1000),
        )
        return Answer(success, answer_message(findings, unevaluated))

    def _send(self, email: Email, subject: Subject, attempt: int, control_id: str = "") -> bool:
        if attempt > 1:
            self._write(Event.EMAIL_SUPPRESSED, subject, control_id=control_id, attempt=attempt)
            return False
        if not self._budget.may_email():
            self._write(Event.EMAIL_FAILED, subject, control_id=control_id, reason=Reason.DEADLINE)
            return False
        try:
            self._notifier.publish(email)
        except Exception as error:
            self._write(
                Event.EMAIL_FAILED,
                subject,
                control_id=control_id,
                error_class=type(error).__name__,
            )
            return False
        self._write(Event.EMAIL_SENT, subject, control_id=control_id)
        return True

    def _send_error(self, subject: Subject, failures: list[Failure], attempt: int) -> None:
        reasons = {failure.reason for failure in failures}
        if attempt == 1 and not self._limiter.allows(reasons):
            self._limiter.suppress(reasons)
            self._write(
                Event.EMAIL_SUPPRESSED, subject, suppressed=self._limiter.suppressed(reasons)
            )
            return
        email = error_email(subject, failures, self._limiter.suppressed(reasons))
        if self._send(email, subject, attempt):
            self._limiter.sent(reasons)

    def _write(self, event: Event, subject: Subject, **values: object) -> None:
        self._log.write(replace(LogEntry(event, subject), **values))  # type: ignore[arg-type]

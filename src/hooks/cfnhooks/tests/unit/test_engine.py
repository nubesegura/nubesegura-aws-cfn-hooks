from datetime import date

import pytest
from fakes import (
    ACCOUNT,
    RESOURCE_BLOCK,
    RESOURCE_WARN,
    STACK,
    STACK_ID,
    Rig,
    fake_control,
)

from cfnhooks.domain.modes import Env, Hook, HookRole, Mode, Target
from cfnhooks.domain.request import ExceptionKey
from cfnhooks.domain.result import Compliant, EvaluationError, Finding, NotEvaluated, Reason

IDS = [f"SC-AWS-TEST-00{number}" for number in range(1, 10)]


@pytest.mark.parametrize("failing", [None, *IDS])
@pytest.mark.parametrize("role", list(HookRole))
def test_nine_controls_and_two_modes_on_both_hooks_of_prod(
    role: HookRole, failing: str | None
) -> None:
    modes = {i: Mode.FAIL if i == failing else Mode.WARN for i in IDS}
    rig = Rig(*(fake_control(i) for i in IDS), env=Env.PROD, modes=modes)

    answer = rig.run(hook=Hook(Target.RESOURCE, role))

    mode = Mode.FAIL if role is HookRole.BLOCK else Mode.WARN
    judged = [i for i in IDS if modes[i] is mode]
    assert [i for i in IDS if i in answer.message] == judged
    if role is HookRole.BLOCK and not judged:
        assert answer.message.startswith("COULD NOT EVALUATE")
    else:
        assert len(rig.notifier.sent) == len(judged)


@pytest.mark.parametrize("mode", list(Mode))
def test_dev_never_stops(mode: Mode) -> None:
    control = fake_control()
    rig = Rig(control, modes={control.spec.control_id: mode})

    assert rig.run(hook=RESOURCE_BLOCK).success
    assert not rig.notifier.sent
    assert not rig.run(hook=RESOURCE_WARN).success
    assert "Operation stopped: no" in rig.notifier.sent[0].body


def test_finding_in_fail_says_how_to_correct_and_that_it_stopped() -> None:
    control = fake_control()
    rig = Rig(control, env=Env.PROD, modes={control.spec.control_id: Mode.FAIL})

    answer = rig.run(hook=RESOURCE_BLOCK)

    assert not answer.success
    assert "Remediation of SC-AWS-TEST-001" in answer.message
    assert "Operation stopped: yes" in rig.notifier.sent[0].body


def test_several_findings_on_one_resource_give_one_email_each() -> None:
    rig = Rig(fake_control("SC-AWS-TEST-001"), fake_control("SC-AWS-TEST-002"))

    answer = rig.run()

    assert "SC-AWS-TEST-001" in answer.message and "SC-AWS-TEST-002" in answer.message
    assert len(rig.notifier.sent) == 2


@pytest.mark.parametrize(
    ("hook", "resource_type"),
    [(RESOURCE_WARN, "AWS::SQS::Queue"), (Hook(Target.STACK, HookRole.WARN), "STACK")],
)
def test_type_or_hook_without_control_is_silent(hook: Hook, resource_type: str) -> None:
    rig = Rig(fake_control(), env=Env.PROD)

    answer = rig.run(hook=hook, resource_type=resource_type)

    assert answer.success and not rig.notifier.sent


def test_blocking_hook_without_control_for_the_type_could_not_evaluate() -> None:
    rig = Rig(fake_control(), env=Env.PROD)

    answer = rig.run(hook=RESOURCE_BLOCK, resource_type="AWS::SQS::Queue")

    assert answer.message.startswith("COULD NOT EVALUATE")
    assert "CONFIG" in rig.notifier.sent[0].body


def test_control_outside_the_environment_is_not_evaluated() -> None:
    rig = Rig(fake_control(environments=(Env.PROD,)))

    assert rig.run().success and not rig.notifier.sent


@pytest.mark.parametrize("changes", [{"identity_ok": False}, {"hook": None}, {"properties": None}])
def test_bad_event_could_not_evaluate(changes: dict[str, object]) -> None:
    rig = Rig(fake_control())

    answer = rig.run(**changes)

    assert not answer.success and answer.message.startswith("COULD NOT EVALUATE")
    assert len(rig.notifier.sent) == 1


def test_unknown_environment_could_not_evaluate_any_type() -> None:
    rig = Rig(fake_control(), env=None)

    assert not rig.run(resource_type="AWS::SQS::Queue").success


def test_control_without_a_mode_could_not_evaluate() -> None:
    rig = Rig(fake_control(), modes={})

    assert "CONFIG" in rig.run().message


def raising(error: Exception):  # type: ignore[no-untyped-def]
    def evaluate():  # type: ignore[no-untyped-def]
        raise error

    return evaluate


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (EvaluationError(Reason.ACCESS_DENIED, "AccessDenied"), "ACCESS_DENIED"),
        (RuntimeError("secret text"), "INTERNAL"),
    ],
)
def test_control_that_cannot_be_evaluated(error: Exception, reason: str) -> None:
    rig = Rig(fake_control(verdict=raising(error)))

    answer = rig.run()

    assert not answer.success and reason in answer.message
    assert reason in rig.notifier.sent[0].body
    assert "secret text" not in answer.message + rig.notifier.sent[0].body + repr(rig.log.entries)


def test_two_failed_controls_give_one_error_email() -> None:
    bad = NotEvaluated(Reason.TEMPLATE)
    rig = Rig(fake_control("SC-AWS-TEST-001", bad), fake_control("SC-AWS-TEST-002", bad))

    rig.run()

    (email,) = rig.notifier.sent
    assert "SC-AWS-TEST-001" in email.body and "SC-AWS-TEST-002" in email.body


def test_a_finding_and_a_failed_control_give_one_email_of_each() -> None:
    rig = Rig(
        fake_control("SC-AWS-TEST-001"),
        fake_control("SC-AWS-TEST-002", NotEvaluated(Reason.THROTTLED)),
    )

    answer = rig.run()

    assert answer.message.startswith("COULD NOT EVALUATE")
    assert "SC-AWS-TEST-001" in answer.message
    assert ["finding" in e.subject for e in rig.notifier.sent] == [True, False]


def test_compliant_is_silent_and_logged() -> None:
    rig = Rig(fake_control(verdict=Compliant()))

    assert rig.run().success and not rig.notifier.sent
    assert "compliant" in rig.log.events()


def test_retry_of_the_same_operation_sends_no_email() -> None:
    rig = Rig(
        fake_control("SC-AWS-TEST-001"),
        fake_control("SC-AWS-TEST-002", NotEvaluated(Reason.THROTTLED)),
    )

    rig.run(attempt=2)

    assert not rig.notifier.sent
    assert rig.log.events().count("email_suppressed") == 2


def test_a_later_operation_sends_again() -> None:
    rig = Rig(fake_control())

    for _ in range(5):
        rig.run()

    assert len(rig.notifier.sent) == 5


def test_error_emails_are_limited_per_reason_and_hour() -> None:
    rig = Rig(fake_control(verdict=NotEvaluated(Reason.THROTTLED)))

    for _ in range(3):
        rig.run()
    assert len(rig.notifier.sent) == 1
    assert rig.log.events().count("email_suppressed") == 2

    rig.clock.sleep(3600)
    rig.run()

    assert "Suppressed since the last email: 2" in rig.notifier.sent[1].body


def test_failed_send_keeps_the_answer_and_does_not_start_the_hour() -> None:
    rig = Rig(fake_control(verdict=NotEvaluated(Reason.THROTTLED)))
    rig.notifier.error = TimeoutError("secret text")
    first = rig.run()
    rig.notifier.error = None

    assert rig.run() == first
    assert len(rig.notifier.sent) == 1
    assert "email_failed" in rig.log.events()


def test_no_email_starts_after_second_18() -> None:
    rig = Rig(fake_control("SC-AWS-TEST-001"), fake_control("SC-AWS-TEST-002"))
    rig.notifier.seconds = 18

    rig.run()

    assert len(rig.notifier.sent) == 1
    assert "email_failed" in rig.log.events()


def key(**changes: str | None) -> ExceptionKey:
    values: dict[str, str | None] = {
        "control_id": "SC-AWS-TEST-001",
        "account_id": ACCOUNT,
        "region": "us-west-2",
        "stack_name": STACK,
        "logical_id": "ExampleFunction",
    }
    return ExceptionKey(**(values | changes))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("expires", "excepted"), [(date(2026, 1, 15), True), (date(2026, 1, 14), False)]
)
def test_exception_is_valid_through_its_expiry_day(expires: date, excepted: bool) -> None:
    rig = Rig(fake_control())
    rig.exceptions.found[key()] = expires

    answer = rig.run()

    assert answer.success is excepted
    assert bool(rig.notifier.sent) is not excepted
    assert ("excepted" in rig.log.events()) is excepted


def test_exception_table_not_answering_judges_without_exceptions() -> None:
    rig = Rig(fake_control())
    rig.exceptions.error = TimeoutError()

    answer = rig.run()

    assert not answer.success and not answer.message.startswith("COULD NOT EVALUATE")
    finding, error = rig.notifier.sent
    assert "EXCEPTIONS_TABLE" in error.body and "EXCEPTIONS_TABLE" not in finding.body


@pytest.mark.parametrize(
    ("name", "normalized"),
    [
        ("StackSet-example-0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f", "StackSet-example"),
        (STACK, STACK),
        ("example-stack-name", "example-stack-name"),
    ],
)
def test_names_that_need_no_call(name: str, normalized: str) -> None:
    rig = Rig(fake_control())

    rig.run(stack_name=name)

    assert rig.exceptions.keys[0].stack_name == normalized and not rig.stacks.calls


def test_nested_stack_name_is_normalized_and_the_parent_asked_once() -> None:
    rig = Rig(fake_control())
    rig.stacks.parents[STACK_ID] = STACK_ID.replace(STACK, "root")

    for _ in range(2):
        rig.run(stack_name="root-Child-1ABCDEFGHIJK")

    assert {k.stack_name for k in rig.exceptions.keys} == {"root-Child"}
    assert rig.stacks.calls == [STACK_ID]


def test_name_that_looks_nested_without_parent_stays() -> None:
    rig = Rig(fake_control())

    rig.run(stack_name="root-Child-1ABCDEFGHIJK")

    assert rig.exceptions.keys[0].stack_name == "root-Child-1ABCDEFGHIJK"


def test_parent_unknown_is_said_in_the_message() -> None:
    rig = Rig(fake_control())
    rig.stacks.error = EvaluationError(Reason.THROTTLED, "Throttling")

    answer = rig.run(stack_name="root-Child-1ABCDEFGHIJK")

    assert "parent stack unknown" in answer.message
    assert "parent stack unknown" in rig.notifier.sent[0].body
    assert len(rig.notifier.sent) == 1


@pytest.mark.parametrize(("url", "linked"), [("https://portal.example.com/", True), ("", False)])
def test_email_fields_and_portal_link(url: str, linked: bool) -> None:
    rig = Rig(fake_control(), portal_url=url)

    rig.run()

    body = rig.notifier.sent[0].body
    for text in (
        "SC-AWS-TEST-001", "Title of SC-AWS-TEST-001", "MEDIUM", ACCOUNT, "us-west-2", STACK,
        "ExampleFunction", "AWS::Lambda::Function", "Reason of SC-AWS-TEST-001", "evidence-1",
        "Operation stopped: no", "Remediation of SC-AWS-TEST-001",
    ):  # fmt: skip
        assert text in body
    assert ("https://portal.example.com/controls/SC-AWS-TEST-001" in body) is linked


def test_untrusted_values_are_checked_before_they_are_shown() -> None:
    rig = Rig(fake_control(verdict=Finding("not evidence\nMARKER")))

    answer = rig.run(stack_name="bad\nMARKER", logical_id="bad MARKER")

    text = answer.message + rig.notifier.sent[0].body + rig.notifier.sent[0].subject
    assert "MARKER" not in text and "not shown" in text
    assert "MARKER" not in repr(rig.log.entries)


def test_internal_error_answers_and_emails_the_class_only() -> None:
    rig = Rig(fake_control(), env=Env.PROD)

    answer = rig.engine.internal_error(None, "KeyError")

    assert answer.message.startswith("COULD NOT EVALUATE")
    assert "INTERNAL" in rig.notifier.sent[0].body


@pytest.mark.parametrize(("env", "stops"), [(Env.DEV, False), (Env.PROD, True)])
def test_a_hook_error_stops_only_prod(env: Env, stops: bool) -> None:
    control = fake_control(verdict=NotEvaluated(Reason.AWS_ERROR))
    rig = Rig(control, env=env, modes={control.spec.control_id: Mode.FAIL})

    assert rig.run(hook=RESOURCE_BLOCK).success is not stops


@pytest.mark.parametrize("reason", list(Reason))
def test_each_reason_code_sends_one_error_email(reason: Reason) -> None:
    rig = Rig(fake_control(verdict=NotEvaluated(reason)))

    rig.run()

    (email,) = rig.notifier.sent
    assert reason.value in email.body


def test_blocking_hook_failure_is_logged_once() -> None:
    rig = Rig(fake_control(), env=Env.PROD)

    rig.run(hook=RESOURCE_BLOCK)

    assert rig.log.events().count("could_not_evaluate") == 1


def test_missing_mode_is_reported_by_the_warning_hook_only() -> None:
    controls = (fake_control("SC-AWS-TEST-001"), fake_control("SC-AWS-TEST-002"))
    rig = Rig(*controls, env=Env.PROD, modes={"SC-AWS-TEST-001": Mode.FAIL})

    blocking = rig.run(hook=RESOURCE_BLOCK)
    warning = rig.run(hook=RESOURCE_WARN)

    assert "SC-AWS-TEST-002" not in blocking.message
    assert warning.message.startswith("COULD NOT EVALUATE SC-AWS-TEST-002: CONFIG")


def test_unexpected_parent_lookup_error_keeps_the_finding() -> None:
    rig = Rig(fake_control())
    rig.stacks.error = KeyError("Stacks")

    answer = rig.run(stack_name="root-Child-1ABCDEFGHIJK")

    assert "SC-AWS-TEST-001" in answer.message and "parent stack unknown" in answer.message
    assert not answer.message.startswith("COULD NOT EVALUATE")


def test_one_suppressed_email_with_two_reasons_counts_once() -> None:
    rig = Rig(
        fake_control("SC-AWS-TEST-001", NotEvaluated(Reason.THROTTLED)),
        fake_control("SC-AWS-TEST-002", NotEvaluated(Reason.TEMPLATE)),
    )
    rig.run()
    rig.run()
    rig.clock.sleep(3600)

    rig.run()

    assert "Suppressed since the last email: 1" in rig.notifier.sent[1].body

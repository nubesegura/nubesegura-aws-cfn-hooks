"""The whole function, with fake AWS clients and a simulated clock."""

import importlib
import json
import logging
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError
from fakes import ACCOUNT, STACK, STACK_ID, FakeClock, fake_control

from cfnhooks.application.use_cases import evaluate
from cfnhooks.application.use_cases.evaluate import Engine
from cfnhooks.config import container
from cfnhooks.config.container import Clients, build_handler
from cfnhooks.domain.control import AccountReads
from cfnhooks.domain.result import Verdict

ARN = f"arn:aws:lambda:us-west-2:{ACCOUNT}:function:fnc-example"
TOPIC = f"arn:aws:sns:us-east-2:{ACCOUNT}:example-topic"
MARKER = "SENTINEL-7f3a"
SUBNET_A, SUBNET_B = "subnet-0aaaaaaa", "subnet-0bbbbbbb"


class Fakes:
    """EC2, CloudFormation and SNS; every call costs `seconds` of the simulated clock."""

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.seconds = 0.0
        self.zones = {SUBNET_A: "usw2-az1", SUBNET_B: "usw2-az2"}
        self.errors: dict[str, Exception] = {}
        self.stack: dict[str, Any] = {"StackName": STACK}
        self.calls: list[str] = []
        self.emails: list[dict[str, Any]] = []

    def _call(self, name: str) -> None:
        self.calls.append(name)
        # The email client has shorter timeouts: 1 s to connect and 1 s to read.
        self.clock.sleep(min(self.seconds, 2.0) if name == "sns" else self.seconds)
        if name in self.errors:
            raise self.errors[name]

    def describe_subnets(self, SubnetIds: list[str]) -> dict[str, Any]:  # noqa: N803
        self._call("ec2")
        return {
            "Subnets": [{"SubnetId": i, "AvailabilityZoneId": self.zones[i]} for i in SubnetIds]
        }

    def describe_stacks(self, StackName: str) -> dict[str, Any]:  # noqa: N803
        self._call("cloudformation")
        return {"Stacks": [self.stack]}

    def publish(self, **message: Any) -> None:
        self._call("sns")
        self.emails.append(message)


def environment(**changes: str) -> dict[str, str]:
    modes = {"SC-AWS-LAMBDA-002": "WARN"}
    return {
        "ENV_TYPE": "dev",
        "MODES": json.dumps(modes),
        "FINDINGS_TOPIC_ARN": TOPIC,
        "EXCEPTIONS_TABLE_ARN": "",
        "PORTAL_URL": "",
        "AWS_REGION": "us-west-2",
    } | changes


def event(
    subnets: object = (SUBNET_A,), hook: str = "ResourceWarn", stack_id: str = STACK_ID, **data: Any
) -> dict[str, Any]:
    vpc = {"SubnetIds": list(subnets) if isinstance(subnets, tuple) else subnets}
    return {
        "awsAccountId": ACCOUNT,
        "stackId": stack_id,
        "hookTypeName": f"NubeSegura::CfnHooksDev::{hook}",
        "requestContext": {"invocation": 1},
        "clientRequestToken": "token-1",
        "requestData": {
            "targetName": "AWS::Lambda::Function",
            "targetType": "AWS::Lambda::Function",
            "targetLogicalId": "ExampleFunction",
            "targetModel": {"resourceProperties": {"VpcConfig": vpc}},
        }
        | data,
    }


def run(
    fakes: Fakes, payload: Any, env: dict[str, str] | None = None, arn: str = ARN
) -> dict[str, Any]:
    clients = Clients(ec2=fakes, cloudformation=fakes, sns=fakes)
    handler = build_handler(env or environment(), clients=clients, clock=fakes.clock)
    return handler(payload, SimpleNamespace(invoked_function_arn=arn))


def test_finding_is_reported_and_emailed() -> None:
    fakes = Fakes()

    answer = run(fakes, event())

    assert answer["hookStatus"] == "FAILED" and answer["errorCode"] == "NonCompliant"
    assert answer["clientRequestToken"] == "token-1"
    assert "SC-AWS-LAMBDA-002" in answer["message"]
    (email,) = fakes.emails
    assert email["TopicArn"] == TOPIC and SUBNET_A in email["Message"]


def test_compliant_resource_succeeds_without_email() -> None:
    fakes = Fakes()

    answer = run(fakes, event((SUBNET_A, SUBNET_B)))

    assert answer["hookStatus"] == "SUCCESS" and "errorCode" not in answer
    assert not fakes.emails


def test_stack_hook_has_no_control_yet() -> None:
    fakes = Fakes()
    payload = event(hook="StackWarn", targetType="STACK", targetName="STACK")

    assert run(fakes, payload)["hookStatus"] == "SUCCESS" and not fakes.calls


@pytest.mark.parametrize(
    ("payload", "env", "arn"),
    [
        (event(), environment(ENV_TYPE="test"), ARN),
        (event(), environment(MODES="not json"), ARN),
        (event(), environment(MODES='{"SC-AWS-LAMBDA-002": "OFF"}'), ARN),
        (event(hook="Other"), None, ARN),
        (event(), None, ARN.replace("us-west-2", "us-east-1")),
        (event(stack_id=STACK_ID.replace(ACCOUNT, "111111111111")), None, ARN),
    ],
)
def test_configuration_errors_could_not_evaluate(
    payload: dict[str, Any], env: dict[str, str] | None, arn: str
) -> None:
    fakes = Fakes()

    answer = run(fakes, payload, env, arn)

    assert answer["message"].startswith("COULD NOT EVALUATE engine: CONFIG")
    assert len(fakes.emails) == 1 and "ec2" not in fakes.calls


@pytest.mark.parametrize("payload", [None, "text", {"requestData": 5}])
def test_unreadable_event_is_always_answered(payload: Any) -> None:
    assert run(Fakes(), payload)["hookStatus"] == "FAILED"


def test_resource_properties_as_a_json_string_are_read() -> None:
    model = {"resourceProperties": json.dumps({"VpcConfig": {"SubnetIds": [SUBNET_A]}})}

    assert SUBNET_A in run(Fakes(), event(targetModel=model))["message"]


@pytest.mark.parametrize("model", [{}, {"resourceProperties": "{"}])
def test_missing_properties_could_not_evaluate(model: dict[str, Any]) -> None:
    assert "TEMPLATE" in run(Fakes(), event(targetModel=model))["message"]


def test_without_topic_the_answer_does_not_change(capfd: pytest.CaptureFixture[str]) -> None:
    fakes = Fakes()

    answer = run(fakes, event(), environment(FINDINGS_TOPIC_ARN=""))

    assert answer["hookStatus"] == "FAILED" and not fakes.emails
    assert "email_failed" in capfd.readouterr().out


def timeout_error() -> Exception:
    return ReadTimeoutError(endpoint_url="https://example.invalid")


@pytest.mark.parametrize("silent", [True, False])
def test_every_api_silent_or_slow_still_answers_within_20_seconds(silent: bool) -> None:
    fakes = Fakes()
    # A read costs at most its connect plus read timeouts, 3 s.
    fakes.seconds = 3.0
    if silent:
        fakes.errors = {name: timeout_error() for name in ("ec2", "cloudformation", "sns")}

    answer = run(fakes, event(stack_id=STACK_ID.replace(STACK, "root-Child-1ABCDEFGHIJK")))

    assert answer["hookStatus"] == "FAILED"
    assert fakes.clock.monotonic() < 20


def test_late_read_and_silent_email_end_by_second_20(monkeypatch: pytest.MonkeyPatch) -> None:
    fakes = Fakes()
    fakes.seconds = 3.0
    fakes.errors = {name: timeout_error() for name in ("ec2", "sns")}

    def late_read(properties: object, reads: AccountReads) -> Verdict:
        fakes.clock.seconds = 14.9
        reads.subnet_zones([SUBNET_A])
        raise AssertionError("the read must fail")

    controls = (
        replace(fake_control("SC-AWS-TEST-001"), evaluate=late_read),
        fake_control("SC-AWS-TEST-002"),
        fake_control("SC-AWS-TEST-003"),
    )
    monkeypatch.setattr(container, "discover", lambda: controls)
    modes = json.dumps({c.spec.control_id: "WARN" for c in controls})

    answer = run(fakes, event(), environment(MODES=modes))

    assert "SC-AWS-TEST-002" in answer["message"] and "SC-AWS-TEST-003" in answer["message"]
    assert (fakes.calls.count("ec2"), fakes.calls.count("sns")) == (1, 1)
    assert fakes.clock.monotonic() <= 20


def test_no_read_starts_after_second_15(capfd: pytest.CaptureFixture[str]) -> None:
    fakes = Fakes()
    fakes.seconds = 8.0
    fakes.errors = {"ec2": timeout_error()}

    answer = run(fakes, event())

    assert fakes.calls.count("ec2") == 2 and "DEADLINE" in answer["message"]


def test_throttled_describe_stacks_keeps_the_full_name() -> None:
    fakes = Fakes()
    fakes.seconds = 1.5
    fakes.errors = {
        "cloudformation": ClientError({"Error": {"Code": "Throttling"}}, "DescribeStacks")
    }

    answer = run(fakes, event(stack_id=STACK_ID.replace(STACK, "root-Child-1ABCDEFGHIJK")))

    assert fakes.calls.count("cloudformation") == 3
    assert "parent stack unknown" in answer["message"]
    assert not answer["message"].startswith("COULD NOT EVALUATE")
    assert fakes.clock.monotonic() < 20


def sentinel_cases() -> dict[str, dict[str, Any]]:
    secret = {"Variables": {"PASSWORD": MARKER}}

    def model(vpc: object) -> dict[str, Any]:
        properties = {"VpcConfig": vpc, "Environment": secret, "Description": MARKER}
        return {"resourceProperties": properties, "previousResourceProperties": properties}

    extra = {"payload": f"https://bucket.s3.example.invalid/x?X-Amz-Signature={MARKER}"}
    nested = STACK_ID.replace(STACK, "root-Child-1ABCDEFGHIJK")
    return {
        "finding": event(targetModel=model({"SubnetIds": [SUBNET_A]}), **extra),
        "bad_evidence": event(targetModel=model({"SubnetIds": [f"subnet-{MARKER}"]}), **extra),
        "bad_shape": event(targetModel=model(MARKER), **extra),
        "broken_json": event(targetModel={"resourceProperties": "{" + MARKER}),
        "nested": event(stack_id=nested, targetModel=model({"SubnetIds": [SUBNET_A]})),
        "aws_error": event(targetModel=model({"SubnetIds": [SUBNET_A]})),
        "crash": event(targetModel=model({"SubnetIds": [SUBNET_A]})),
        "outer_crash": event(targetModel=model({"SubnetIds": [SUBNET_A]})),
        "lookup_crash": event(stack_id=nested, targetModel=model({"SubnetIds": [SUBNET_A]})),
        "email_fails": event(targetModel=model({"SubnetIds": [SUBNET_A]})),
    }


@pytest.mark.parametrize("case", list(sentinel_cases()))
def test_sentinel_never_leaves_the_function(
    case: str,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caplog.set_level(logging.DEBUG)
    fakes = Fakes()
    fakes.stack = {
        "ParentId": STACK_ID.replace(STACK, "root"),
        "Parameters": [{"ParameterKey": "p", "ParameterValue": MARKER}],
        "Tags": [{"Key": "repo-name", "Value": MARKER}],
    }
    if case == "aws_error":
        error = {"Error": {"Code": f"Bad {MARKER}", "Message": MARKER}}
        fakes.errors = {"ec2": ClientError(error, "DescribeSubnets")}
    if case == "crash":
        fakes.errors = {"ec2": RuntimeError(MARKER)}
    if case == "lookup_crash":
        fakes.errors = {"cloudformation": RuntimeError(MARKER)}
    if case == "email_fails":
        fakes.errors = {"sns": RuntimeError(MARKER)}
    if case == "outer_crash":

        def crash(*_: object) -> None:
            raise RuntimeError(MARKER)

        monkeypatch.setattr(evaluate, "finding_email", crash)
    env = environment(SECRET=MARKER, EXCEPTIONS_TABLE_ARN=MARKER, PORTAL_URL=MARKER)

    answer = run(fakes, sentinel_cases()[case], env)

    captured = capfd.readouterr()
    everything = [captured.out, captured.err, caplog.text, repr(answer), repr(fakes.emails)]
    assert all(MARKER not in text for text in everything)
    assert captured.out and bool(fakes.emails) is (case != "email_fails")
    if case == "outer_crash":
        assert "INTERNAL" in answer["message"]


def test_the_log_never_carries_the_modes(capfd: pytest.CaptureFixture[str]) -> None:
    run(Fakes(), event())

    out = capfd.readouterr().out
    assert "WARN" not in out
    assert all(json.loads(line)["event"] for line in out.splitlines())


def test_entry_point_is_built_at_import(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in environment().items():
        monkeypatch.setenv(name, value)

    module = importlib.reload(importlib.import_module("handler"))

    assert callable(module.handler)


def test_a_crash_while_reporting_a_crash_is_still_answered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(*_: object) -> None:
        raise RuntimeError(MARKER)

    monkeypatch.setattr(Engine, "evaluate", broken)
    monkeypatch.setattr(Engine, "internal_error", broken)

    answer = run(Fakes(), event())

    assert answer["message"] == "COULD NOT EVALUATE engine: INTERNAL"

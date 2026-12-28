"""The whole function, with fake AWS clients and a simulated clock."""

import importlib
import json
import logging
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError, ReadTimeoutError
from fakes import (
    ACCOUNT,
    STACK,
    STACK_ID,
    TABLE_ARN,
    FakeClock,
    create_exceptions_table,
    fake_control,
    put_exception,
)
from moto import mock_aws

from cfnhooks.application.use_cases import evaluate
from cfnhooks.application.use_cases.evaluate import Engine
from cfnhooks.config import container
from cfnhooks.config.container import Clients, build_handler
from cfnhooks.domain.control import AccountReads
from cfnhooks.domain.request import ExceptionKey
from cfnhooks.domain.result import Verdict

ARN = f"arn:aws:lambda:us-west-2:{ACCOUNT}:function:fnc-example"
TOPIC = f"arn:aws:sns:us-east-2:{ACCOUNT}:example-topic"
MARKER = "SENTINEL-7f3a"
SUBNET_A, SUBNET_B = "subnet-0aaaaaaa", "subnet-0bbbbbbb"
PARAMETER = "/example/web-acl-arn"
WEB_ACL = f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/webacl/example-org/1a2b"


class Fakes:
    """The AWS services; every call costs `seconds` of the simulated clock."""

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.seconds = 0.0
        self.zones = {SUBNET_A: "usw2-az1", SUBNET_B: "usw2-az2"}
        self.errors: dict[str, Exception] = {}
        self.stack: dict[str, Any] = {"StackName": STACK}
        self.calls: list[str] = []
        self.emails: list[dict[str, Any]] = []
        self.template: object = {"Resources": {}}
        self.processed: object = {"Resources": {}}
        self.cluster_version = "1.31"
        self.buckets: dict[str, int] = {}
        self.web_acl = WEB_ACL
        self.parameters: list[str] = []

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

    def describe_db_subnet_groups(self, DBSubnetGroupName: str) -> dict[str, Any]:  # noqa: N803
        self._call("rds")
        subnets = [{"SubnetIdentifier": SUBNET_A}]
        return {"DBSubnetGroups": [{"VpcId": "vpc-1", "Subnets": subnets}]}

    def describe_route_tables(self, **_: Any) -> dict[str, Any]:
        self._call("ec2")
        main = {"Associations": [{"Main": True}], "Routes": [{"GatewayId": "igw-0a"}]}
        return {"RouteTables": [main]}

    def describe_stacks(self, StackName: str) -> dict[str, Any]:  # noqa: N803
        self._call("cloudformation")
        return {"Stacks": [self.stack]}

    def get_template(self, **_: str) -> dict[str, Any]:
        self._call("get_template")
        return {"TemplateBody": self.processed}

    def describe_cluster_versions(self, **_: Any) -> dict[str, Any]:
        self._call("eks")
        standard = {"clusterVersion": "1.31", "versionStatus": "STANDARD_SUPPORT"}
        return {"clusterVersions": [standard]}

    def describe_cluster(self, name: str) -> dict[str, Any]:
        self._call("eks")
        return {"cluster": {"name": name, "version": self.cluster_version}}

    def head_bucket(self, Bucket: str) -> dict[str, Any]:  # noqa: N803
        self._call("head_bucket")
        metadata = {"HTTPStatusCode": self.buckets.get(Bucket, 200)}
        if metadata["HTTPStatusCode"] == 200:
            return {"ResponseMetadata": metadata}
        response: Any = {"Error": {}, "ResponseMetadata": metadata}
        raise ClientError(response, "HeadBucket")

    def get_parameter(self, Name: str) -> dict[str, Any]:  # noqa: N803
        self._call("ssm")
        self.parameters.append(Name)
        return {"Parameter": {"Value": self.web_acl}}

    def clients(self, **changes: Any) -> Clients:
        meta = SimpleNamespace(region_name="us-west-2")
        bucket_client = SimpleNamespace(head_bucket=self.head_bucket, meta=meta)
        clients = Clients(
            ec2=self,
            rds=self,
            eks=self,
            s3=lambda _: bucket_client,
            ssm=self,
            cloudformation=self,
            sns=self,
            dynamodb=self,
            fetch=self.fetch,
        )
        return replace(clients, **changes)

    def fetch(self, url: str, budget: object) -> bytes:
        self._call("s3")
        return json.dumps({"template": self.template, "previousTemplate": self.template}).encode()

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
        "WEB_ACL_PARAMETER": PARAMETER,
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
    clients = fakes.clients()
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


def test_stack_hook_without_modes_of_its_controls_could_not_evaluate() -> None:
    fakes = Fakes()
    payload = event(hook="StackWarn", targetType="STACK", targetName="STACK")

    assert "CONFIG" in run(fakes, payload)["message"] and "cloudformation" not in fakes.calls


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


def policy_event(principal: str) -> dict[str, Any]:
    statement = {
        "Sid": MARKER,
        "Effect": "Allow",
        "Principal": {"AWS": principal},
        "Action": ["s3:PutObjectAcl", f"s3:{MARKER}"],
        "Resource": MARKER,
    }
    properties = {"Bucket": MARKER, "PolicyDocument": {"Id": MARKER, "Statement": statement}}
    model = {"resourceProperties": properties, "previousResourceProperties": properties}
    return event(targetType="AWS::S3::BucketPolicy", targetModel=model)


def database_event(group: str = "example-group") -> dict[str, Any]:
    properties = {"DBSubnetGroupName": group, "MasterUserPassword": MARKER}
    model = {"resourceProperties": properties, "previousResourceProperties": properties}
    return event(targetType="AWS::RDS::DBInstance", targetModel=model)


@pytest.mark.parametrize(
    ("payload", "failing", "expected"),
    [
        (policy_event("111111111111"), "", "Evidence: statement 1: s3:PutObjectAcl."),
        (policy_event(MARKER), "", "COULD NOT EVALUATE SC-AWS-S3-005: TEMPLATE"),
        (database_event(), "", f"Evidence: {SUBNET_A}."),
        (database_event(f"{{{{{MARKER}}}}}"), "", "COULD NOT EVALUATE SC-AWS-RDS-003: TEMPLATE"),
        (database_event(), "rds", "COULD NOT EVALUATE SC-AWS-RDS-003: AWS_ERROR"),
    ],
)
def test_policy_and_database_controls_never_show_the_sentinel(
    payload: dict[str, Any],
    failing: str,
    expected: str,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    fakes = Fakes()
    if failing:
        error = {"Error": {"Code": f"Bad {MARKER}", "Message": MARKER}}
        fakes.errors = {failing: ClientError(error, "DescribeDBSubnetGroups")}
    modes = json.dumps({"SC-AWS-S3-005": "WARN", "SC-AWS-RDS-003": "WARN"})

    answer = run(fakes, payload, environment(MODES=modes))

    assert expected in answer["message"] and len(fakes.emails) == 1
    captured = capfd.readouterr()
    everything = [captured.out, captured.err, caplog.text, repr(answer), repr(fakes.emails)]
    assert all(MARKER not in text for text in everything)


CONTROLS = (
    "SC-AWS-EKS-002",
    "SC-AWS-EKS-003",
    "SC-AWS-CLOUDFRONT-002",
    "SC-AWS-CLOUDFRONT-003",
)


def resource_event(kind: str, properties: dict[str, Any]) -> dict[str, Any]:
    model = {"resourceProperties": properties, "previousResourceProperties": properties}
    return event(targetType=kind, targetModel=model)


def distribution_event(*buckets: str, **config: Any) -> dict[str, Any]:
    origins = [{"Id": MARKER, "DomainName": f"{b}.s3.amazonaws.com"} for b in buckets]
    custom = {"Id": MARKER, "DomainName": f"{MARKER}.example.com", "OriginPath": MARKER}
    config = {"Origins": [*origins, custom], "Comment": MARKER} | config
    return resource_event("AWS::CloudFront::Distribution", {"DistributionConfig": config})


def cluster_event(version: object = "1.29") -> dict[str, Any]:
    properties = {"Version": version, "Name": MARKER, "RoleArn": MARKER}
    return resource_event("AWS::EKS::Cluster", properties)


def nodegroup_event(**properties: Any) -> dict[str, Any]:
    named = {"ClusterName": "example-cluster", "Labels": {"a": MARKER}, "NodeRole": MARKER}
    return resource_event("AWS::EKS::Nodegroup", named | properties)


def controls_environment(env: str = "dev", **changes: str) -> dict[str, str]:
    modes = json.dumps(dict.fromkeys(CONTROLS, "WARN"))
    return environment(MODES=modes, ENV_TYPE=env, **changes)


@pytest.mark.parametrize(
    ("payload", "failing", "expected"),
    [
        (cluster_event(), "", "Evidence: 1.29."),
        (cluster_event(MARKER), "", "COULD NOT EVALUATE SC-AWS-EKS-002: TEMPLATE"),
        (cluster_event(), "eks", "COULD NOT EVALUATE SC-AWS-EKS-002: AWS_ERROR"),
        (nodegroup_event(), "", "Evidence: cluster version 1.29."),
        (nodegroup_event(ReleaseVersion="1.29.3-20260101"), "", "Evidence: ReleaseVersion 1.29."),
        (
            nodegroup_event(ReleaseVersion=f"1.29.3-{MARKER}"),
            "",
            "Evidence: cluster version 1.29.",
        ),
        (
            nodegroup_event(Version="1.31", ReleaseVersion=MARKER),
            "",
            "COULD NOT EVALUATE SC-AWS-EKS-003: TEMPLATE",
        ),
        (nodegroup_event(Version=MARKER), "", "COULD NOT EVALUATE SC-AWS-EKS-003: TEMPLATE"),
        (nodegroup_event(), "eks", "COULD NOT EVALUATE SC-AWS-EKS-003: AWS_ERROR"),
        (distribution_event("gone"), "", "Evidence: gone."),
        (
            distribution_event(f"{MARKER}_"),
            "",
            "COULD NOT EVALUATE SC-AWS-CLOUDFRONT-002: TEMPLATE",
        ),
        (
            distribution_event("gone"),
            "head_bucket",
            "COULD NOT EVALUATE SC-AWS-CLOUDFRONT-002: AWS_ERROR",
        ),
        (distribution_event(), "", "Evidence: web ACL missing."),
        (distribution_event(WebACLId=f"{WEB_ACL}x"), "", "Evidence: web ACL different."),
        (
            distribution_event(WebACLId=f"{{{{{MARKER}}}}}"),
            "",
            "COULD NOT EVALUATE SC-AWS-CLOUDFRONT-003: TEMPLATE",
        ),
        (
            distribution_event(WebACLId=WEB_ACL),
            "ssm",
            "COULD NOT EVALUATE SC-AWS-CLOUDFRONT-003: AWS_ERROR",
        ),
    ],
)
def test_eks_and_cloudfront_controls_never_show_the_sentinel(
    payload: dict[str, Any],
    failing: str,
    expected: str,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    fakes = Fakes()
    fakes.cluster_version = "1.29"
    fakes.buckets = {"gone": 404}
    if failing:
        error = {"Error": {"Code": f"Bad {MARKER}", "Message": MARKER}}
        fakes.errors = {failing: ClientError(error, "Read")}

    answer = run(fakes, payload, controls_environment("prod"))

    assert expected in answer["message"] and fakes.emails
    captured = capfd.readouterr()
    everything = [captured.out, captured.err, caplog.text, repr(answer), repr(fakes.emails)]
    assert all(MARKER not in text for text in everything)


def test_compliant_distribution_reads_the_configured_parameter() -> None:
    fakes = Fakes()
    payload = distribution_event("assets", "assets", WebACLId=WEB_ACL)

    answer = run(fakes, payload, controls_environment("prod"))

    assert answer["hookStatus"] == "SUCCESS" and not fakes.emails
    assert fakes.calls == ["head_bucket", "ssm"] and fakes.parameters == [PARAMETER]


def test_web_acl_is_not_judged_in_dev() -> None:
    fakes = Fakes()

    answer = run(fakes, distribution_event(), controls_environment("dev"))

    assert answer["hookStatus"] == "SUCCESS" and not fakes.emails and "ssm" not in fakes.calls


@pytest.mark.parametrize("name", ["", "not a name"])
def test_without_the_parameter_name_the_web_acl_could_not_be_judged(name: str) -> None:
    fakes = Fakes()

    answer = run(
        fakes,
        distribution_event(WebACLId=WEB_ACL),
        controls_environment("prod", WEB_ACL_PARAMETER=name),
    )

    assert "SC-AWS-CLOUDFRONT-003: CONFIG" in answer["message"] and "ssm" not in fakes.calls


@pytest.mark.parametrize("silent", [True, False])
def test_many_origins_and_the_parameter_still_answer_within_20_seconds(silent: bool) -> None:
    fakes = Fakes()
    fakes.seconds = 3.0
    if silent:
        fakes.errors = {name: timeout_error() for name in ("head_bucket", "ssm", "sns")}
    fakes.buckets = {"bucket-00": 404}
    buckets = [f"bucket-{number:02}" for number in range(25)]

    answer = run(fakes, distribution_event(*buckets), controls_environment("prod"))

    assert fakes.clock.monotonic() <= 20 and "SC-AWS-CLOUDFRONT-003" in answer["message"]
    # What was found before the deadline is still reported.
    assert ("Evidence: bucket-00." in answer["message"]) is not silent
    assert ("SC-AWS-CLOUDFRONT-002: AWS_ERROR" in answer["message"]) is silent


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


STACK_SET = "StackSet-example-0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f"
NESTED = "root-Child-1ABCDEFGHIJK"


@pytest.fixture
def table(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "fake")
    monkeypatch.setenv("MOTO_ACCOUNT_ID", ACCOUNT)
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-2")
        create_exceptions_table(client)
        yield client


def key(stack_name: str = STACK) -> ExceptionKey:
    return ExceptionKey("SC-AWS-LAMBDA-002", ACCOUNT, "us-west-2", stack_name, "ExampleFunction")


def run_with_table(fakes: Fakes, dynamodb: Any, stack: str = STACK) -> dict[str, Any]:
    clients = fakes.clients(dynamodb=dynamodb)
    env = environment(EXCEPTIONS_TABLE_ARN=TABLE_ARN)
    handler = build_handler(env, clients=clients, clock=fakes.clock)
    payload = event(stack_id=STACK_ID.replace(STACK, stack))
    return handler(payload, SimpleNamespace(invoked_function_arn=ARN))


@pytest.mark.parametrize(
    ("now", "excepted"),
    [
        (datetime(2026, 1, 15, 23, 59, 59, 999999, tzinfo=UTC), True),
        (datetime(2026, 1, 16, tzinfo=UTC), False),
    ],
)
def test_record_counts_through_the_last_second_of_its_day(
    table: Any, capfd: pytest.CaptureFixture[str], now: datetime, excepted: bool
) -> None:
    put_exception(table, key(), "2026-01-15")
    fakes = Fakes()
    fakes.clock.start = now

    answer = run_with_table(fakes, table)

    assert (answer["hookStatus"] == "SUCCESS") is excepted
    assert bool(fakes.emails) is not excepted
    assert ('"event": "excepted"' in capfd.readouterr().out) is excepted


@pytest.mark.parametrize(
    ("now", "expires", "excepted"),
    [
        # 2026-07-14 is 180 days after 2026-01-15.
        (datetime(2026, 1, 15, 12, tzinfo=UTC), "2026-07-14", True),
        (datetime(2026, 1, 15, 12, tzinfo=UTC), "2026-07-15", False),
        (datetime(2026, 1, 15, 12, tzinfo=UTC), "9999-12-31", False),
        (datetime(2026, 1, 15, 23, 59, 59, 999999, tzinfo=UTC), "2026-07-15", False),
        (datetime(2026, 1, 16, tzinfo=UTC), "2026-07-15", True),
    ],
)
@pytest.mark.parametrize("scope", ["resource", "stack"])
def test_record_that_expires_more_than_180_days_ahead_gives_no_exception(
    table: Any,
    capfd: pytest.CaptureFixture[str],
    scope: str,
    now: datetime,
    expires: str,
    excepted: bool,
) -> None:
    fakes = Fakes()
    fakes.clock.start = now
    if scope == "resource":
        put_exception(table, key(), expires)
        answer = run_with_table(fakes, table)
    else:
        for number in ("001", "002"):
            record = ExceptionKey(f"SC-AWS-TAG-{number}", ACCOUNT, "us-west-2", STACK, None)
            put_exception(table, record, expires)
        fakes.template = buckets(1)
        env = environment(MODES=TAG_MODES, EXCEPTIONS_TABLE_ARN=TABLE_ARN)
        handler = build_handler(env, clients=fakes.clients(dynamodb=table), clock=fakes.clock)
        answer = handler(stack_event(), SimpleNamespace(invoked_function_arn=ARN))

    assert (answer["hookStatus"] == "SUCCESS") is excepted
    assert bool(fakes.emails) is not excepted
    entries = [json.loads(line) for line in capfd.readouterr().out.splitlines()]
    ignored = [e for e in entries if e["event"] == "exception_beyond_limit"]
    assert len(ignored) == (0 if excepted else 1 if scope == "resource" else 2)
    assert all(e["expires_on"] == expires and e["control_id"] for e in ignored)


@pytest.mark.parametrize(
    ("stack", "parent", "recorded", "excepted"),
    [
        (STACK_SET, None, "StackSet-example", True),
        (NESTED, "root", "root-Child", True),
        (NESTED, None, "root-Child", False),
        (f"{STACK}-copy", None, STACK, False),
        ("StackSet-example-0a1b2c3d", None, "StackSet-example", False),
    ],
)
def test_stack_names(
    table: Any, stack: str, parent: str | None, recorded: str, excepted: bool
) -> None:
    put_exception(table, key(recorded), "2026-06-30")
    fakes = Fakes()
    if parent:
        fakes.stack["ParentId"] = STACK_ID.replace(STACK, parent)

    answer = run_with_table(fakes, table, stack)

    assert (answer["hookStatus"] == "SUCCESS") is excepted


class SilentTable:
    def __init__(self, fakes: Fakes) -> None:
        self.fakes = fakes
        self.calls = 0

    def get_item(self, **_: Any) -> Any:
        self.calls += 1
        self.fakes.clock.sleep(3.0)
        raise timeout_error()


def test_silent_table_judges_and_sends_one_error_email_within_20_seconds() -> None:
    fakes = Fakes()

    answer = run_with_table(fakes, SilentTable(fakes))

    assert answer["hookStatus"] == "FAILED"
    assert not answer["message"].startswith("COULD NOT EVALUATE")
    finding, error = fakes.emails
    assert "EXCEPTIONS_TABLE" not in finding["Message"]
    assert "Reason: EXCEPTIONS_TABLE AWS error code: ReadTimeoutError" in error["Message"]
    assert fakes.clock.monotonic() < 20


def run_two_findings(
    fakes: Fakes, dynamodb: Any, monkeypatch: pytest.MonkeyPatch
) -> dict[str, Any]:
    controls = (fake_control("SC-AWS-TEST-001"), fake_control("SC-AWS-TEST-002"))
    monkeypatch.setattr(container, "discover", lambda: controls)
    modes = json.dumps({c.spec.control_id: "WARN" for c in controls})
    env = environment(MODES=modes, EXCEPTIONS_TABLE_ARN=TABLE_ARN)
    clients = fakes.clients(dynamodb=dynamodb)
    handler = build_handler(env, clients=clients, clock=fakes.clock)
    return handler(event(), SimpleNamespace(invoked_function_arn=ARN))


def test_silent_table_is_asked_once_per_invocation_and_every_email_goes_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fakes = Fakes()
    fakes.seconds = 2.0
    table = SilentTable(fakes)

    run_two_findings(fakes, table, monkeypatch)

    first, second, error = fakes.emails
    assert "SC-AWS-TEST-001" in first["Subject"] and "SC-AWS-TEST-002" in second["Subject"]
    assert "SC-AWS-TEST-001 Reason: EXCEPTIONS_TABLE" in error["Message"]
    assert "SC-AWS-TEST-002 Reason: EXCEPTIONS_TABLE" in error["Message"]
    assert table.calls == 3
    assert fakes.clock.monotonic() < 20


def test_the_next_invocation_asks_the_table_again() -> None:
    rig_fakes = Fakes()
    table = SilentTable(rig_fakes)
    clients = rig_fakes.clients(dynamodb=table)
    env = environment(EXCEPTIONS_TABLE_ARN=TABLE_ARN)
    handler = build_handler(env, clients=clients, clock=rig_fakes.clock)

    for _ in range(2):
        handler(event(), SimpleNamespace(invoked_function_arn=ARN))

    assert table.calls == 6


def test_silent_table_and_parent_lookup_still_send_the_finding_in_time() -> None:
    # The error email can miss the 18 s limit here: both lookups use their retries.
    fakes = Fakes()
    fakes.seconds = 3.0
    fakes.errors = {"cloudformation": timeout_error()}

    answer = run_with_table(fakes, SilentTable(fakes), NESTED)

    assert "parent stack unknown" in answer["message"]
    assert "finding in" in fakes.emails[0]["Subject"]
    assert fakes.clock.monotonic() < 20


def test_table_value_that_is_not_valid_is_a_table_that_does_not_answer() -> None:
    fakes = Fakes()

    answer = run(fakes, event(), environment(EXCEPTIONS_TABLE_ARN="not-an-arn"))

    assert answer["hookStatus"] == "FAILED" and "dynamodb" not in fakes.calls
    _finding, error = fakes.emails
    assert "Reason: EXCEPTIONS_TABLE" in error["Message"]


def test_each_client_uses_the_region_of_its_resource(monkeypatch: pytest.MonkeyPatch) -> None:
    regions: dict[str, str] = {}

    def client(service: str, region: str, read_seconds: int) -> None:
        regions[service] = region

    monkeypatch.setattr(container, "_client", client)
    topic = TOPIC.replace("us-east-2", "eu-west-1")

    build_handler(environment(FINDINGS_TOPIC_ARN=topic, EXCEPTIONS_TABLE_ARN=TABLE_ARN))

    assert (regions["sns"], regions["dynamodb"], regions["ec2"]) == (
        "eu-west-1",
        "us-east-2",
        "us-west-2",
    )


TAG_MODES = json.dumps({"SC-AWS-TAG-001": "WARN", "SC-AWS-TAG-002": "WARN"})


def stack_event(hook: str = "StackWarn", stack_id: str = STACK_ID) -> dict[str, Any]:
    url = f"https://bucket.s3.us-west-2.amazonaws.com/x?X-Amz-Signature={MARKER}"
    return event(
        hook=hook,
        stack_id=stack_id,
        targetName="STACK",
        targetType="STACK",
        targetLogicalId=STACK,
        targetModel={},
        payload=url,
    )


def buckets(count: int, **properties: Any) -> dict[str, Any]:
    entry = {"Type": "AWS::S3::Bucket", "Properties": properties}
    return {"Resources": {f"Bucket{number}": entry for number in range(count)}}


def run_tags(fakes: Fakes, **changes: str) -> dict[str, Any]:
    return run(fakes, stack_event(), environment(MODES=TAG_MODES, **changes))


def test_60_resources_without_the_tags_give_one_call_and_one_email() -> None:
    fakes = Fakes()
    fakes.template = buckets(60)

    answer = run_tags(fakes, PORTAL_URL="https://portal.example.com")

    assert answer["hookStatus"] == "FAILED"
    assert fakes.calls == ["cloudformation", "s3", "sns"]
    message = fakes.emails[0]["Message"]
    assert "Missing tags: repo-name, project-name" in message
    assert "Bucket9 and 50 more" in message and "Bucket10," not in message
    assert f"Stack: {STACK}" in message and "Operation stopped: no" in message
    assert "/controls/SC-AWS-TAG-001" in message and "/controls/SC-AWS-TAG-002" in message


def test_stack_with_both_tags_does_not_read_the_template() -> None:
    fakes = Fakes()
    fakes.stack["Tags"] = [{"Key": k, "Value": "x"} for k in ("repo-name", "project-name")]

    assert run_tags(fakes)["hookStatus"] == "SUCCESS"
    assert fakes.calls == ["cloudformation"]


@pytest.mark.parametrize(
    "tags", [[], [{"Key": "Repo-Name", "Value": "x"}], [{"Key": "repo-name", "Value": ""}]]
)
def test_one_missing_tag_is_named_alone(tags: list[dict[str, str]]) -> None:
    fakes = Fakes()
    fakes.stack["Tags"] = [*tags, {"Key": "project-name", "Value": "x"}]
    fakes.template = buckets(1)

    run_tags(fakes)

    assert "Missing tags: repo-name\n" in fakes.emails[0]["Message"]


def test_resources_with_both_tags_are_compliant() -> None:
    fakes = Fakes()
    fakes.template = buckets(
        2, Tags=[{"Key": k, "Value": "x"} for k in ("repo-name", "project-name")]
    )

    assert run_tags(fakes)["hookStatus"] == "SUCCESS" and not fakes.emails


def test_nested_stack_is_judged_at_the_root() -> None:
    fakes = Fakes()
    fakes.stack["ParentId"] = STACK_ID.replace(STACK, "root")

    answer = run_tags(fakes)

    assert answer["hookStatus"] == "SUCCESS" and "judged at the root" in answer["message"]
    assert fakes.calls == ["cloudformation"]


def test_stack_tags_are_read_again_in_the_next_operation() -> None:
    fakes = Fakes()
    fakes.template = buckets(1)
    clients = fakes.clients()
    handler = build_handler(environment(MODES=TAG_MODES), clients=clients, clock=fakes.clock)
    context = SimpleNamespace(invoked_function_arn=ARN)

    assert handler(stack_event(), context)["hookStatus"] == "FAILED"
    fakes.stack["Tags"] = [{"Key": k, "Value": "x"} for k in ("repo-name", "project-name")]
    assert handler(stack_event(), context)["hookStatus"] == "SUCCESS"


def test_transform_is_read_processed() -> None:
    fakes = Fakes()
    fakes.template = {"Transform": "AWS::Serverless-2016-10-31", "Resources": {}}
    fakes.processed = buckets(1)

    assert "Bucket0" in run_tags(fakes)["message"]
    assert fakes.calls.count("get_template") == 1


@pytest.mark.parametrize(
    ("name", "reason"),
    [("cloudformation", "AWS_ERROR"), ("s3", "INTERNAL"), ("get_template", "AWS_ERROR")],
)
def test_stack_read_that_fails_could_not_evaluate(name: str, reason: str) -> None:
    fakes = Fakes()
    fakes.template = {"Transform": "x", "Resources": {}}
    error: Exception = ClientError({"Error": {"Code": "ValidationError"}}, "Read")
    fakes.errors = {name: RuntimeError(MARKER) if name == "s3" else error}

    answer = run_tags(fakes)

    assert f"COULD NOT EVALUATE SC-AWS-TAG-001: {reason}" in answer["message"]
    assert f"COULD NOT EVALUATE SC-AWS-TAG-002: {reason}" in answer["message"]
    assert len(fakes.emails) == 1


@pytest.mark.parametrize("excepted", [["001", "002"], ["001"]])
def test_exception_covers_the_complete_stack(table: Any, excepted: list[str]) -> None:
    for number in excepted:
        record = ExceptionKey(f"SC-AWS-TAG-{number}", ACCOUNT, "us-west-2", STACK, None)
        put_exception(table, record, "2026-06-30")
    fakes = Fakes()
    fakes.template = buckets(3)
    clients = fakes.clients(dynamodb=table)
    env = environment(MODES=TAG_MODES, EXCEPTIONS_TABLE_ARN=TABLE_ARN)

    handler = build_handler(env, clients=clients, clock=fakes.clock)
    answer = handler(stack_event(), SimpleNamespace(invoked_function_arn=ARN))

    assert (answer["hookStatus"] == "SUCCESS") is (len(excepted) == 2)
    assert len(fakes.emails) == 2 - len(excepted)
    assert all("SC-AWS-TAG-001" not in email["Message"] for email in fakes.emails)


@pytest.mark.parametrize(("hook", "stopped"), [("StackBlock", True), ("StackWarn", False)])
def test_tag_control_in_fail_in_prod_stops(hook: str, stopped: bool) -> None:
    fakes = Fakes()
    fakes.template = buckets(1)
    modes = json.dumps({"SC-AWS-TAG-001": "FAIL", "SC-AWS-TAG-002": "FAIL"})

    answer = run(fakes, stack_event(hook), environment(ENV_TYPE="prod", MODES=modes))

    if stopped:
        assert answer["hookStatus"] == "FAILED"
        assert "Operation stopped: yes" in fakes.emails[0]["Message"]
    else:
        assert answer["hookStatus"] == "SUCCESS" and not fakes.calls


def test_slow_stack_reads_still_answer_within_20_seconds() -> None:
    fakes = Fakes()
    fakes.seconds = 3.0
    fakes.template = {"Transform": "x", "Resources": {}}
    fakes.processed = buckets(1)

    assert run_tags(fakes)["hookStatus"] == "FAILED"
    assert fakes.clock.monotonic() < 20


@pytest.mark.parametrize(
    "case", ["finding", "unresolved", "broken_yaml", "failed_url", "aws_error", "crash"]
)
def test_sentinel_never_leaves_the_stack_check(
    case: str, capfd: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    fakes = Fakes()
    fakes.stack |= {
        "Tags": [{"Key": "team", "Value": MARKER}],
        "Parameters": [{"ParameterKey": "P", "ParameterValue": MARKER}],
    }
    template = buckets(
        1, BucketName=MARKER, Tags=[{"Key": MARKER, "Value": {"Fn::Sub": MARKER}}]
    ) | {"Parameters": {"P": {"Type": "String", "Default": MARKER}}}
    fakes.template = template
    if case == "unresolved":
        entry = template["Resources"]["Bucket0"]
        entry["Properties"]["Tags"] = [{"Key": "repo-name", "Value": {"Fn::Sub": MARKER}}]
    if case == "broken_yaml":
        fakes.template = f"a: : {MARKER}"
    if case == "failed_url":
        fakes.template = None
        fakes.errors = {"s3": RuntimeError(MARKER)}
    if case == "aws_error":
        error = {"Error": {"Code": f"Bad {MARKER}", "Message": MARKER}}
        fakes.errors = {"cloudformation": ClientError(error, "DescribeStacks")}
    if case == "crash":
        fakes.errors = {"cloudformation": RuntimeError(MARKER)}

    answer = run_tags(fakes, SECRET=MARKER)

    captured = capfd.readouterr()
    everything = [captured.out, captured.err, caplog.text, repr(answer), repr(fakes.emails)]
    assert all(MARKER not in text for text in everything)
    assert captured.out and fakes.emails


@pytest.mark.parametrize(
    ("condition", "parameter"),
    [
        ({"Fn::Equals": [{"Ref": "P"}, "yes"]}, {"ParameterValue": "yes"}),
        (
            {"Fn::Equals": [{"Ref": "P"}, "yes"]},
            {"ParameterValue": "/name", "ResolvedValue": "yes"},
        ),
        ({"Fn::Equals": [{"Ref": "AWS::Region"}, "us-west-2"]}, {"ParameterValue": "yes"}),
    ],
)
def test_the_verdict_depends_on_what_the_stack_says(
    condition: dict[str, Any], parameter: dict[str, str]
) -> None:
    kind = "AWS::SSM::Parameter::Value<String>" if "ResolvedValue" in parameter else "String"
    fakes = Fakes()
    fakes.stack["Parameters"] = [{"ParameterKey": "P"} | parameter]
    fakes.template = buckets(1) | {
        "Parameters": {"P": {"Type": kind}},
        "Conditions": {"C": condition},
    }
    fakes.template["Resources"]["Bucket0"] = fakes.template["Resources"]["Bucket0"] | {
        "Condition": "C"
    }

    assert "Resources: Bucket0." in run_tags(fakes)["message"]


UNKNOWN = {"Type": "AWS::Example::NewerThanSchemas"}


@pytest.mark.parametrize("known", [0, 1])
def test_type_unknown_to_the_schemas_is_ignored_and_logged(
    capfd: pytest.CaptureFixture[str], known: int
) -> None:
    fakes = Fakes()
    fakes.template = buckets(known)
    fakes.template["Resources"]["Newer"] = UNKNOWN

    answer = run_tags(fakes)

    assert (answer["hookStatus"] == "FAILED") is bool(known) and len(fakes.emails) == known
    assert "Newer" not in answer["message"] + repr(fakes.emails)
    if known:
        assert "Affected resources: Bucket0\n" in fakes.emails[0]["Message"]
    entries = [json.loads(line) for line in capfd.readouterr().out.splitlines()]
    (logged,) = [e for e in entries if e["event"] == "value_not_resolved"]
    assert (logged["logical_id"], logged["resource_type"]) == ("Newer", UNKNOWN["Type"])

"""Outbound adapters against moto and simulated SDK errors."""

from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError, ReadTimeoutError
from fakes import FakeClock
from moto import mock_aws

from cfnhooks.adapters.outbound.aws_reads import AwsReads, AwsStacks
from cfnhooks.adapters.outbound.sns_notifier import SnsNotifier
from cfnhooks.adapters.outbound.system_clock import SystemClock
from cfnhooks.application.budget import Budget
from cfnhooks.application.messages import Email
from cfnhooks.config.container import aws_clients
from cfnhooks.domain.result import EvaluationError, Reason


@pytest.fixture(autouse=True)
def fake_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "fake")


def reads(client: Any) -> AwsReads:
    clock = FakeClock()
    return AwsReads(client, Budget(clock), clock)


def test_subnet_zones() -> None:
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-west-2")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        ids = [
            ec2.create_subnet(
                VpcId=vpc, CidrBlock=f"10.0.{n}.0/24", AvailabilityZone=f"us-west-2{zone}"
            )["Subnet"]["SubnetId"]
            for n, zone in enumerate("ab")
        ]

        zones = reads(ec2).subnet_zones(ids)

    assert len(set(zones.values())) == 2 and set(zones) == set(ids)


def client_error(code: str, status: int = 400) -> Exception:
    error = {"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": status}}
    return ClientError(error, "DescribeSubnets")  # type: ignore[arg-type]


class Failing:
    def __init__(self, error: Exception) -> None:
        self.error = error
        self.calls = 0

    def describe_subnets(self, **_: Any) -> Any:
        self.calls += 1
        raise self.error


@pytest.mark.parametrize(
    ("error", "reason", "code", "attempts"),
    [
        (client_error("UnauthorizedOperation"), Reason.ACCESS_DENIED, "UnauthorizedOperation", 1),
        (client_error("AccessDenied"), Reason.ACCESS_DENIED, "AccessDenied", 1),
        (client_error("RequestLimitExceeded"), Reason.THROTTLED, "RequestLimitExceeded", 3),
        (client_error("InternalError", 500), Reason.AWS_ERROR, "InternalError", 3),
        (client_error("InvalidSubnetID.NotFound"), Reason.AWS_ERROR, "InvalidSubnetID.NotFound", 1),
        (ReadTimeoutError(endpoint_url="x"), Reason.AWS_ERROR, "ReadTimeoutError", 3),
    ],
)
def test_errors_and_retries(error: Exception, reason: Reason, code: str, attempts: int) -> None:
    client = Failing(error)

    with pytest.raises(EvaluationError) as raised:
        reads(client).subnet_zones(["subnet-0aaaaaaa"])

    assert (raised.value.reason, raised.value.aws_code) == (reason, code)
    assert client.calls == attempts


def test_missing_parent_is_none() -> None:
    class Client:
        def describe_stacks(self, **_: Any) -> Any:
            return {"Stacks": [{}]}

    clock = FakeClock()
    assert AwsStacks(Client(), Budget(clock), clock).parent_id("stack") is None


def test_email_is_published() -> None:
    with mock_aws():
        sns = boto3.client("sns", region_name="us-east-2")
        topic = sns.create_topic(Name="example-topic")["TopicArn"]

        SnsNotifier(sns, topic).publish(Email("subject", "body\n"))


def test_clients_have_short_timeouts_and_one_attempt() -> None:
    clients = aws_clients("us-west-2", "us-east-2", "us-east-2")

    for client, read in (
        (clients.ec2, 2),
        (clients.cloudformation, 2),
        (clients.sns, 1),
        (clients.dynamodb, 2),
    ):
        config = client.meta.config
        assert (config.connect_timeout, config.read_timeout) == (1, read)
        assert config.retries["total_max_attempts"] == 1
    assert clients.sns.meta.region_name == clients.dynamodb.meta.region_name == "us-east-2"


def test_system_clock_moves_forward() -> None:
    clock = SystemClock()
    first = clock.monotonic()
    clock.sleep(0.001)
    assert clock.monotonic() > first and clock.now().tzinfo is not None

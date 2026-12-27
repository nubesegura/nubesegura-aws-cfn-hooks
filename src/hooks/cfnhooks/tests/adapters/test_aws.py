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


def reads(client: Any, rds: Any = None) -> AwsReads:
    clock = FakeClock()
    return AwsReads(client, rds, Budget(clock), clock)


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


def test_subnet_group_and_route_tables() -> None:
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-west-2")
        rds = boto3.client("rds", region_name="us-west-2")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        ids = [
            ec2.create_subnet(
                VpcId=vpc, CidrBlock=f"10.0.{n}.0/24", AvailabilityZone=f"us-west-2{zone}"
            )["Subnet"]["SubnetId"]
            for n, zone in enumerate("ab")
        ]
        gateway = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
        public = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
        ec2.create_route(RouteTableId=public, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
        ec2.associate_route_table(RouteTableId=public, SubnetId=ids[0])
        rds.create_db_subnet_group(
            DBSubnetGroupName="example-group", DBSubnetGroupDescription="x", SubnetIds=ids
        )
        adapter = reads(ec2, rds)

        group = adapter.db_subnet_group("example-group")
        tables = adapter.route_tables(group.vpc_id)

    assert group.vpc_id == vpc and set(group.subnet_ids) == set(ids)
    assert [(t.main, t.internet) for t in tables if ids[0] in t.subnet_ids] == [(False, True)]
    assert [t.internet for t in tables if t.main] == [False]


def test_cluster_subnet_group_and_every_page_of_route_tables() -> None:
    class Client:
        def describe_db_clusters(self, **_: Any) -> Any:
            return {"DBClusters": [{"DBSubnetGroup": "example-group"}]}

        def describe_route_tables(self, NextToken: str = "", **_: Any) -> Any:  # noqa: N803
            route = {"GatewayId": "eigw-0a" if not NextToken else "igw-0a"}
            page = {"RouteTables": [{"Routes": [route], "Associations": [{"Main": True}]}]}
            return page if NextToken else page | {"NextToken": "next"}

    adapter = reads(Client(), Client())

    assert adapter.db_cluster_subnet_group("example-cluster") == "example-group"
    assert [t.internet for t in adapter.route_tables("vpc-1")] == [False, True]


IGW = {"GatewayId": "igw-0a"}


@pytest.mark.parametrize(
    ("route", "state", "associated", "internet"),
    [
        (IGW | {"DestinationIpv6CidrBlock": "::/0"}, "associated", True, True),
        (IGW | {"DestinationPrefixListId": "pl-0a"}, "associated", True, True),
        (
            IGW | {"DestinationCidrBlock": "0.0.0.0/0", "State": "blackhole"},
            "associated",
            True,
            True,
        ),
        (IGW, "associating", True, True),
        (IGW, "disassociating", False, True),
        (IGW, "disassociated", False, True),
        (IGW, "failed", False, True),
        ({"GatewayId": "local"}, "associated", True, False),
    ],
)
def test_routes_and_associations(
    route: dict[str, str], state: str, associated: bool, internet: bool
) -> None:
    class Client:
        def describe_route_tables(self, **_: Any) -> Any:
            link = {"SubnetId": "subnet-0a", "AssociationState": {"State": state}}
            return {"RouteTables": [{"Routes": [route], "Associations": [link]}]}

    (table,) = reads(Client()).route_tables("vpc-1")

    assert (table.subnet_ids == {"subnet-0a"}, table.internet) == (associated, internet)


def test_pages_without_end_stop() -> None:
    class Client:
        calls = 0

        def describe_route_tables(self, **_: Any) -> Any:
            self.calls += 1
            return {"RouteTables": [], "NextToken": "again"}

    client = Client()

    with pytest.raises(EvaluationError):
        reads(client).route_tables("vpc-1")
    assert client.calls == 20


def test_account_comes_from_the_function_arn() -> None:
    adapter = reads(None)
    with pytest.raises(EvaluationError):
        adapter.account_id()

    adapter.function_arn = "arn:aws:lambda:us-west-2:000000000000:function:fnc-example"

    assert adapter.account_id() == "000000000000"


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
        (clients.rds, 2),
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

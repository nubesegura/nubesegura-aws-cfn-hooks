"""Outbound adapters against moto and simulated SDK errors."""

from typing import Any

import boto3
import pytest
from botocore.awsrequest import AWSResponse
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


WEB_ACL_PARAMETER = "/example/web-acl-arn"
WEB_ACL = "arn:aws:wafv2:us-east-1:000000000000:global/webacl/example-org/1a2b"


def reads(client: Any, rds: Any = None, **other: Any) -> AwsReads:
    clock = FakeClock()
    clients: dict[str, Any] = {"eks": None, "s3": None, "ssm": None} | other
    return AwsReads(
        client,
        rds,
        budget=Budget(clock),
        clock=clock,
        web_acl_parameter=WEB_ACL_PARAMETER,
        **clients,
    )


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
        (clients.eks, 2),
        (clients.ssm, 2),
        (clients.s3(""), 2),
        (clients.s3("us-east-1"), 2),
    ):
        config = client.meta.config
        assert (config.connect_timeout, config.read_timeout) == (1, read)
        assert config.retries["total_max_attempts"] == 1
    assert clients.sns.meta.region_name == clients.dynamodb.meta.region_name == "us-east-2"
    # The web ACL parameter is global, the rest is of the Region of the function.
    assert clients.ssm.meta.region_name == clients.s3("us-east-1").meta.region_name == "us-east-1"
    assert clients.eks.meta.region_name == clients.s3("").meta.region_name == "us-west-2"


def test_system_clock_moves_forward() -> None:
    clock = SystemClock()
    first = clock.monotonic()
    clock.sleep(0.001)
    assert clock.monotonic() > first and clock.now().tzinfo is not None


class Versions:
    """EKS with two pages; only the standard ones may come out."""

    def __init__(self, *pages: list[dict[str, str]]) -> None:
        self.pages = list(pages)
        self.requests: list[dict[str, Any]] = []

    def describe_cluster_versions(self, **request: Any) -> dict[str, Any]:
        self.requests.append(request)
        number = int(request.get("nextToken", 0))
        page: dict[str, Any] = {"clusterVersions": self.pages[number]}
        if number + 1 < len(self.pages):
            page["nextToken"] = str(number + 1)
        return page


def version(number: str, status: str = "STANDARD_SUPPORT", kind: str = "eks") -> dict[str, str]:
    return {"clusterVersion": number, "versionStatus": status, "clusterType": kind}


def test_standard_versions_of_every_page() -> None:
    eks = Versions(
        [version("1.31"), version("1.28", "EXTENDED_SUPPORT")],
        [version("1.30"), version("1.27", kind="eks-local-outpost")],
    )

    assert reads(None, eks=eks).eks_standard_versions() == {"1.30", "1.31"}
    assert eks.requests == [
        {"versionStatus": "STANDARD_SUPPORT"},
        {"versionStatus": "STANDARD_SUPPORT", "nextToken": "1"},
    ]


def test_no_version_in_support_is_not_believed() -> None:
    with pytest.raises(EvaluationError) as raised:
        reads(None, eks=Versions([])).eks_standard_versions()

    assert raised.value.reason is Reason.AWS_ERROR


def test_version_pages_without_end_stop() -> None:
    eks = Versions(*[[version("1.31")]] * 100)

    with pytest.raises(EvaluationError):
        reads(None, eks=eks).eks_standard_versions()

    assert len(eks.requests) == 20


def test_cluster_version() -> None:
    with mock_aws():
        eks = boto3.client("eks", region_name="us-west-2")
        eks.create_cluster(
            name="example-cluster",
            version="1.30",
            roleArn="arn:aws:iam::000000000000:role/example",
            resourcesVpcConfig={},
        )
        adapter = reads(None, eks=eks)

        assert adapter.eks_cluster_version("example-cluster") == "1.30"
        with pytest.raises(EvaluationError) as raised:
            adapter.eks_cluster_version("not-yet-created")

    assert raised.value.aws_code == "ResourceNotFoundException"


class S3Network:
    """A real S3 client whose requests are answered here, by the Region they go to."""

    def __init__(self, answers: dict[str, tuple[int, str]]) -> None:
        self.answers = answers
        self.urls: list[str] = []

        self.factory = aws_clients("us-west-2", "us-east-2", "us-east-2").s3
        self.built: set[str] = set()

    def client(self, region: str) -> Any:
        """The client of the composition root, so that its settings are tested too."""
        client = self.factory(region)
        if region not in self.built:
            self.built.add(region)
            client.meta.events.register("before-send.s3", self._answer(region or "us-west-2"))
        return client

    def _answer(self, region: str) -> Any:
        def send(request: Any, **_: Any) -> Any:
            self.urls.append(request.url)
            status, header = self.answers[region]
            headers = {"x-amz-bucket-region": header} if header else {}
            return AWSResponse(request.url, status, headers, _Empty())

        return send


class _Empty:
    def stream(self) -> Any:
        yield b""


@pytest.mark.parametrize(
    ("answers", "exists", "requests"),
    [
        ({"us-west-2": (200, "us-west-2")}, True, 1),
        ({"us-west-2": (403, "")}, True, 1),
        ({"us-west-2": (404, "")}, False, 1),
        # The bucket is in another Region: the answer of that Region counts.
        ({"us-west-2": (301, "us-east-1"), "us-east-1": (200, "us-east-1")}, True, 2),
        ({"us-west-2": (301, "us-east-1"), "us-east-1": (403, "us-east-1")}, True, 2),
        ({"us-west-2": (400, "us-east-1"), "us-east-1": (404, "")}, False, 2),
    ],
)
def test_bucket_exists(answers: dict[str, tuple[int, str]], exists: bool, requests: int) -> None:
    network = S3Network(answers)

    assert reads(None, s3=network.client).bucket_exists("assets") is exists
    assert len(network.urls) == requests


@pytest.mark.parametrize(
    ("answers", "code", "requests"),
    [
        # A redirect that leads nowhere says nothing.
        ({"us-west-2": (301, "")}, "301", 1),
        ({"us-west-2": (301, "us-west-2")}, "301", 1),
        ({"us-west-2": (301, "not a region")}, "301", 1),
        ({"us-west-2": (301, "us-east-1"), "us-east-1": (301, "us-west-2")}, "301", 2),
        ({"us-west-2": (400, "")}, "400", 1),
        ({"us-west-2": (409, "")}, "409", 1),
        ({"us-west-2": (503, "")}, "503", 3),
    ],
)
def test_bucket_that_could_not_be_checked(
    answers: dict[str, tuple[int, str]], code: str, requests: int
) -> None:
    network = S3Network(answers)

    with pytest.raises(EvaluationError) as raised:
        reads(None, s3=network.client).bucket_exists("assets")

    assert raised.value.aws_code == code and len(network.urls) == requests


def test_bucket_with_dots_is_asked_by_path() -> None:
    network = S3Network({"us-west-2": (404, "")})

    reads(None, s3=network.client).bucket_exists("www.example.com")

    assert network.urls == ["https://s3.us-west-2.amazonaws.com/www.example.com"]


def web_acl_reads(value: str | None, kind: str = "String") -> str:
    with mock_aws():
        ssm = boto3.client("ssm", region_name="us-east-1")
        if value is not None:
            ssm.put_parameter(Name=WEB_ACL_PARAMETER, Value=value, Type=kind)
        return reads(None, ssm=ssm).organization_web_acl()


def test_web_acl_of_the_organization_is_read_from_the_parameter() -> None:
    assert web_acl_reads(WEB_ACL) == WEB_ACL


@pytest.mark.parametrize(
    ("value", "kind", "reason"),
    [
        (None, "String", Reason.AWS_ERROR),
        ("none", "String", Reason.CONFIG),
        (WEB_ACL.replace("us-east-1", "us-west-2"), "String", Reason.CONFIG),
        # Not decrypted: the value is not an ARN.
        (WEB_ACL, "SecureString", Reason.CONFIG),
    ],
)
def test_parameter_that_does_not_give_a_web_acl(
    value: str | None, kind: str, reason: Reason
) -> None:
    with pytest.raises(EvaluationError) as raised:
        web_acl_reads(value, kind)

    assert raised.value.reason is reason

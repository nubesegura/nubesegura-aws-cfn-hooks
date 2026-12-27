from typing import Any

import pytest

from cfnhooks.domain.control import RouteTable, SubnetGroup
from cfnhooks.domain.controls.rds_003 import CONTROL
from cfnhooks.domain.result import (
    Compliant,
    EvaluationError,
    Finding,
    NotEvaluated,
    Reason,
)

A, B = "subnet-0a000001", "subnet-0b000001"


class Network:
    def __init__(self, *tables: RouteTable, error: Exception | None = None) -> None:
        self.tables = tables or (RouteTable(frozenset(), main=True, internet=False),)
        self.error = error
        self.calls: list[str] = []

    def db_cluster_subnet_group(self, identifier: str) -> str:
        self.calls.append(f"cluster {identifier}")
        return "cluster-group"

    def db_subnet_group(self, name: str) -> SubnetGroup:
        self.calls.append(f"group {name}")
        if self.error:
            raise self.error
        return SubnetGroup("vpc-1", (B, A))

    def route_tables(self, vpc_id: str) -> tuple[RouteTable, ...]:
        self.calls.append(f"tables {vpc_id}")
        return self.tables


def table(*subnets: str, main: bool = False, internet: bool = False) -> RouteTable:
    return RouteTable(frozenset(subnets), main=main, internet=internet)


GROUP = {"DBSubnetGroupName": "example-group"}


def judge(reads: Network, properties: dict[str, Any] = GROUP) -> object:
    return CONTROL.evaluate(properties, reads)  # type: ignore[arg-type]


def test_private_subnets_are_compliant() -> None:
    reads = Network(table(main=True), table("subnet-0c000001", internet=True))

    assert judge(reads) == Compliant()


@pytest.mark.parametrize(
    ("tables", "evidence"),
    [
        # Its own table, whatever the main one says.
        ((table(main=True), table(A, internet=True)), A),
        # No explicit association: the main table of the VPC.
        ((table(main=True, internet=True), table(A)), B),
        ((table(main=True, internet=True),), f"{A}, {B}"),
    ],
)
def test_route_to_an_internet_gateway_names_the_subnets(
    tables: tuple[RouteTable, ...], evidence: str
) -> None:
    verdict = judge(Network(*tables))

    assert verdict == Finding(evidence)
    assert CONTROL.spec.evidence_pattern.fullmatch(evidence)


def test_instance_of_a_cluster_uses_the_group_of_the_cluster() -> None:
    reads = Network()

    judge(reads, {"DBClusterIdentifier": "example-cluster", "DBSubnetGroupName": "other"})

    assert reads.calls == ["cluster example-cluster", "group cluster-group", "tables vpc-1"]


def test_without_group_the_default_one_is_read() -> None:
    reads = Network()

    judge(reads, {})

    assert reads.calls[0] == "group default"


@pytest.mark.parametrize(
    "properties",
    [{"DBSubnetGroupName": value} for value in ("", 5, None, "{{resolve:ssm:x}}", ["a"], "x" * 300)]
    + [{"DBClusterIdentifier": ""}]
    + [
        {key: "source"}
        for key in (
            "SourceDBInstanceIdentifier",
            "SourceDBClusterIdentifier",
            "SourceDbiResourceId",
            "SourceDBInstanceAutomatedBackupsArn",
        )
    ],
)
def test_value_not_readable_is_not_sent_to_aws(properties: dict[str, Any]) -> None:
    reads = Network()

    assert judge(reads, properties) == NotEvaluated(Reason.TEMPLATE) and not reads.calls


def test_vpc_without_main_table_could_not_evaluate() -> None:
    assert judge(Network(table(A))) == NotEvaluated(Reason.AWS_ERROR)


def test_group_without_subnets_could_not_evaluate() -> None:
    class Empty(Network):
        def db_subnet_group(self, name: str) -> SubnetGroup:
            return SubnetGroup("vpc-1", ())

    assert judge(Empty()) == NotEvaluated(Reason.AWS_ERROR)


def test_evidence_counts_the_subnets_that_do_not_fit() -> None:
    subnets = tuple(f"subnet-{number:017x}" for number in range(9))

    class Large(Network):
        def db_subnet_group(self, name: str) -> SubnetGroup:
            return SubnetGroup("vpc-1", subnets)

    verdict = judge(Large(table(main=True, internet=True)))

    assert verdict == Finding(f"{', '.join(subnets[:4])} and 5 more")
    assert CONTROL.spec.evidence_pattern.fullmatch(verdict.evidence)  # type: ignore[union-attr]


def test_group_that_cannot_be_read_propagates() -> None:
    with pytest.raises(EvaluationError):
        judge(Network(error=EvaluationError(Reason.AWS_ERROR, "DBSubnetGroupNotFoundFault")))

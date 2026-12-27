"""Account reads with boto3 clients."""

from collections.abc import Mapping, Sequence
from typing import Any

from cfnhooks.adapters.outbound.retry import call_with_retry
from cfnhooks.application.budget import Budget
from cfnhooks.application.ports.ports import Clock, StackFacts
from cfnhooks.domain.control import RouteTable, SubnetGroup
from cfnhooks.domain.result import EvaluationError, Reason
from cfnhooks.domain.tags import Parameter

# A VPC holds 200 route tables at most by default, 100 in each page.
_MAX_PAGES = 20


def _route_table(table: Mapping[str, Any]) -> RouteTable:
    # An association that is ending or failed leaves the subnet to the main table.
    links = [
        link
        for link in table.get("Associations", [])
        if link.get("AssociationState", {}).get("State", "associated")
        in ("associating", "associated")
    ]
    return RouteTable(
        subnet_ids=frozenset(link["SubnetId"] for link in links if "SubnetId" in link),
        main=any(link.get("Main") for link in table.get("Associations", [])),
        # "igw-" only: an egress-only gateway accepts no connection from the internet.
        internet=any(
            str(route.get("GatewayId", "")).startswith("igw-") for route in table.get("Routes", [])
        ),
    )


class AwsReads:
    def __init__(self, ec2: Any, rds: Any, budget: Budget, clock: Clock) -> None:
        self._ec2 = ec2
        self._rds = rds
        # Set at each invocation: the account is that of the function, never of the event.
        self.function_arn = ""
        self._budget = budget
        self._clock = clock

    def subnet_zones(self, subnet_ids: Sequence[str]) -> dict[str, str]:
        response = call_with_retry(
            lambda: self._ec2.describe_subnets(SubnetIds=list(subnet_ids)),
            self._budget,
            self._clock,
        )
        return {s["SubnetId"]: s["AvailabilityZoneId"] for s in response["Subnets"]}

    def account_id(self) -> str:
        parts = self.function_arn.split(":")
        if len(parts) < 5 or not parts[4]:
            raise EvaluationError(Reason.CONFIG)
        return parts[4]

    def db_subnet_group(self, name: str) -> SubnetGroup:
        response = call_with_retry(
            lambda: self._rds.describe_db_subnet_groups(DBSubnetGroupName=name),
            self._budget,
            self._clock,
        )
        group = response["DBSubnetGroups"][0]
        return SubnetGroup(
            group["VpcId"], tuple(item["SubnetIdentifier"] for item in group["Subnets"])
        )

    def db_cluster_subnet_group(self, identifier: str) -> str:
        response = call_with_retry(
            lambda: self._rds.describe_db_clusters(DBClusterIdentifier=identifier),
            self._budget,
            self._clock,
        )
        return str(response["DBClusters"][0]["DBSubnetGroup"])

    def route_tables(self, vpc_id: str) -> tuple[RouteTable, ...]:
        request: dict[str, Any] = {"Filters": [{"Name": "vpc-id", "Values": [vpc_id]}]}
        tables: list[RouteTable] = []
        for _ in range(_MAX_PAGES):
            response = call_with_retry(
                lambda: self._ec2.describe_route_tables(**request), self._budget, self._clock
            )
            tables += [_route_table(table) for table in response["RouteTables"]]
            if not response.get("NextToken"):
                return tuple(tables)
            request["NextToken"] = response["NextToken"]
        raise EvaluationError(Reason.AWS_ERROR)


class AwsStacks:
    def __init__(self, cloudformation: Any, budget: Budget, clock: Clock) -> None:
        self._cloudformation = cloudformation
        self._budget = budget
        self._clock = clock

    def describe(self, stack_id: str) -> StackFacts:
        stack = self._describe(stack_id)
        return StackFacts(
            tags={tag["Key"]: tag.get("Value", "") for tag in stack.get("Tags", [])},
            parameters={
                item["ParameterKey"]: Parameter(
                    item.get("ParameterValue", ""), item.get("ResolvedValue")
                )
                for item in stack.get("Parameters", [])
            },
            parent_id=str(stack["ParentId"]) if stack.get("ParentId") else None,
        )

    def parent_id(self, stack_id: str) -> str | None:
        parent = self._describe(stack_id).get("ParentId")
        return str(parent) if parent else None

    def _describe(self, stack_id: str) -> Mapping[str, Any]:
        response = call_with_retry(
            lambda: self._cloudformation.describe_stacks(StackName=stack_id),
            self._budget,
            self._clock,
        )
        stack: Mapping[str, Any] = response["Stacks"][0]
        return stack

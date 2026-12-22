"""Account reads with boto3 clients."""

from collections.abc import Sequence
from typing import Any

from cfnhooks.adapters.outbound.retry import call_with_retry
from cfnhooks.application.budget import Budget
from cfnhooks.application.ports.ports import Clock


class AwsReads:
    def __init__(self, ec2: Any, budget: Budget, clock: Clock) -> None:
        self._ec2 = ec2
        self._budget = budget
        self._clock = clock

    def subnet_zones(self, subnet_ids: Sequence[str]) -> dict[str, str]:
        response = call_with_retry(
            lambda: self._ec2.describe_subnets(SubnetIds=list(subnet_ids)),
            self._budget,
            self._clock,
        )
        return {s["SubnetId"]: s["AvailabilityZoneId"] for s in response["Subnets"]}


class AwsStacks:
    def __init__(self, cloudformation: Any, budget: Budget, clock: Clock) -> None:
        self._cloudformation = cloudformation
        self._budget = budget
        self._clock = clock

    def parent_id(self, stack_id: str) -> str | None:
        response = call_with_retry(
            lambda: self._cloudformation.describe_stacks(StackName=stack_id),
            self._budget,
            self._clock,
        )
        parent = response["Stacks"][0].get("ParentId")
        return str(parent) if parent else None

"""Account reads with boto3 clients."""

from collections.abc import Mapping, Sequence
from typing import Any

from cfnhooks.adapters.outbound.retry import call_with_retry
from cfnhooks.application.budget import Budget
from cfnhooks.application.ports.ports import Clock, StackFacts
from cfnhooks.domain.tags import Parameter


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

"""Account reads with boto3 clients."""

import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from botocore.exceptions import ClientError

from cfnhooks.adapters.outbound.retry import call_with_retry
from cfnhooks.application.budget import Budget
from cfnhooks.application.ports.ports import Clock, StackFacts
from cfnhooks.domain import safe
from cfnhooks.domain.control import RouteTable, SubnetGroup
from cfnhooks.domain.result import EvaluationError, Reason
from cfnhooks.domain.tags import Parameter

# A VPC holds 200 route tables at most by default, 100 in each page.
_MAX_PAGES = 20
# What HeadBucket says about a bucket: here, forbidden here, not here and missing.
_BUCKET_ANSWERS = (200, 301, 400, 403, 404)
_GLOBAL_WEB_ACL = re.compile(r"arn:aws[a-z-]*:wafv2:us-east-1:[0-9]{12}:global/webacl/[!-~]+")


def without_region_redirects(s3: Any) -> Any:
    """Stop botocore from following S3 to another Region by itself, outside the time budget."""

    def mark_as_redirected(context: dict[str, Any], **_: Any) -> None:
        context.setdefault("s3_redirect", {})["redirected"] = True

    # "s3_redirect" is private to botocore. If it disappears, botocore follows one redirect by
    # itself: the answer stays right, but that request runs outside the time budget.
    # The same event level as botocore's own handler, so that this one runs after it.
    s3.meta.events.register_last("before-parameter-build.s3", mark_as_redirected)
    return s3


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
    def __init__(
        self,
        ec2: Any,
        rds: Any,
        *,
        eks: Any,
        s3: Callable[[str], Any],
        ssm: Any,
        web_acl_parameter: str,
        budget: Budget,
        clock: Clock,
    ) -> None:
        self._ec2 = ec2
        self._rds = rds
        self._eks = eks
        # One client per Region; "" is the Region of the function.
        self._s3 = s3
        self._ssm = ssm
        self._web_acl_parameter = web_acl_parameter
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

    def eks_standard_versions(self) -> frozenset[str]:
        request: dict[str, Any] = {"versionStatus": "STANDARD_SUPPORT"}
        versions: set[str] = set()
        for _ in range(_MAX_PAGES):
            response = call_with_retry(
                lambda: self._eks.describe_cluster_versions(**request), self._budget, self._clock
            )
            # Outposts have their own support. The status is checked again, not taken on trust.
            versions.update(
                str(item["clusterVersion"])
                for item in response["clusterVersions"]
                if item.get("versionStatus") == "STANDARD_SUPPORT"
                and "outpost" not in str(item.get("clusterType", ""))
            )
            if not response.get("nextToken"):
                # An empty list would report every cluster of the account.
                if not versions:
                    break
                return frozenset(versions)
            request["nextToken"] = response["nextToken"]
        raise EvaluationError(Reason.AWS_ERROR)

    def eks_cluster_version(self, name: str) -> str:
        response = call_with_retry(
            lambda: self._eks.describe_cluster(name=name), self._budget, self._clock
        )
        return str(response["cluster"].get("version", ""))

    def bucket_exists(self, name: str) -> bool:
        status, region = self._head_bucket("", name)
        # Another Region has the bucket: ask there once, and believe only that answer.
        elsewhere = safe.REGION.fullmatch(region) and region != self._s3("").meta.region_name
        if status in (301, 400) and elsewhere:
            status, _ = self._head_bucket(region, name)
        if status in (200, 403):
            return True
        if status == 404:
            return False
        raise EvaluationError(Reason.AWS_ERROR, str(status))

    def _head_bucket(self, region: str, name: str) -> tuple[int, str]:
        """Return the HTTP status and the Region that S3 names for the bucket."""
        client = self._s3(region)

        def head() -> tuple[int, str]:
            try:
                response = client.head_bucket(Bucket=name)
            except ClientError as error:
                response = error.response
                status = response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                if status not in _BUCKET_ANSWERS:
                    raise
            metadata = response["ResponseMetadata"]
            headers = metadata.get("HTTPHeaders", {})
            return metadata["HTTPStatusCode"], str(headers.get("x-amz-bucket-region", ""))

        return call_with_retry(head, self._budget, self._clock)

    def organization_web_acl(self) -> str:
        if not self._web_acl_parameter:
            raise EvaluationError(Reason.CONFIG)
        response = call_with_retry(
            lambda: self._ssm.get_parameter(Name=self._web_acl_parameter),
            self._budget,
            self._clock,
        )
        value = str(response["Parameter"]["Value"])
        if not _GLOBAL_WEB_ACL.fullmatch(value):
            raise EvaluationError(Reason.CONFIG)
        return value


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

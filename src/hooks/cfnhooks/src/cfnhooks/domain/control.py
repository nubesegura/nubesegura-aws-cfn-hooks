"""What a control is."""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import Verdict


@dataclass(frozen=True)
class SubnetGroup:
    vpc_id: str
    subnet_ids: tuple[str, ...]


@dataclass(frozen=True)
class RouteTable:
    """The subnets associated with it and whether a route leads to an internet gateway."""

    subnet_ids: frozenset[str]
    main: bool
    internet: bool


class AccountReads(Protocol):
    """Read-only facts of the account. Failures raise EvaluationError."""

    def subnet_zones(self, subnet_ids: Sequence[str]) -> Mapping[str, str]:
        """Return the availability zone ID of each subnet."""
        ...

    def account_id(self) -> str:
        """Return the account of the function."""
        ...

    def db_subnet_group(self, name: str) -> SubnetGroup: ...

    def db_cluster_subnet_group(self, identifier: str) -> str:
        """Return the name of the subnet group of a database cluster."""
        ...

    def route_tables(self, vpc_id: str) -> Sequence[RouteTable]:
        """Return every route table of the VPC."""
        ...

    def eks_standard_versions(self) -> frozenset[str]:
        """Return the Kubernetes versions that EKS has in standard support."""
        ...

    def eks_cluster_version(self, name: str) -> str: ...

    def bucket_exists(self, name: str) -> bool:
        """Return True also for a bucket that exists and cannot be read."""
        ...

    def organization_web_acl(self) -> str:
        """Return the ARN of the web ACL of the organization."""
        ...


@dataclass(frozen=True)
class ControlSpec:
    control_id: str
    title: str
    severity: str
    environments: frozenset[Env]
    target: Target
    resource_types: frozenset[str]
    finding_reason: str
    remediation: str
    evidence_pattern: re.Pattern[str]


@dataclass(frozen=True)
class Control:
    spec: ControlSpec
    evaluate: Callable[[Mapping[str, Any], AccountReads], Verdict]


@dataclass(frozen=True)
class TagControl:
    """A tag of the complete stack. The engine reads the stack once for all of them."""

    spec: ControlSpec
    tag_key: str


AnyControl = Control | TagControl

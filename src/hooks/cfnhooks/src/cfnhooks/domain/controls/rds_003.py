"""SC-AWS-RDS-003 (RDS.46): no subnet of a database has a route to an internet gateway."""

import re
from collections.abc import Mapping
from typing import Any

from cfnhooks.domain.control import AccountReads, Control, ControlSpec
from cfnhooks.domain.controls._evidence import whole_entries
from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import Compliant, Finding, NotEvaluated, Reason, Verdict

_SUBNET_ID = re.compile(r"subnet-[0-9a-f]{8,17}")
_GROUP_NAME = re.compile(r"[A-Za-z0-9 ._-]{1,255}")
_CLUSTER = re.compile(r"[A-Za-z0-9:_.-]{1,255}")
_DEFAULT_GROUP = "default"
# A copy of one of these takes its network from the source, which is not read.
_SOURCES = (
    "SourceDBInstanceIdentifier",
    "SourceDBClusterIdentifier",
    "SourceDbiResourceId",
    "SourceDBInstanceAutomatedBackupsArn",
)


def _group_name(properties: Mapping[str, Any], reads: AccountReads) -> str | None:
    """Return the subnet group the instance will use, or None when the template does not say."""
    if "DBClusterIdentifier" in properties:
        cluster = properties["DBClusterIdentifier"]
        if not isinstance(cluster, str) or not _CLUSTER.fullmatch(cluster):
            return None
        return reads.db_cluster_subnet_group(cluster)
    if "DBSubnetGroupName" in properties:
        name = properties["DBSubnetGroupName"]
        return name if isinstance(name, str) and _GROUP_NAME.fullmatch(name) else None
    return None if any(key in properties for key in _SOURCES) else _DEFAULT_GROUP


def evaluate(properties: Mapping[str, Any], reads: AccountReads) -> Verdict:
    name = _group_name(properties, reads)
    if name is None:
        return NotEvaluated(Reason.TEMPLATE)
    group = reads.db_subnet_group(name)
    tables = reads.route_tables(group.vpc_id)
    main = next((table for table in tables if table.main), None)
    if main is None or not group.subnet_ids:
        return NotEvaluated(Reason.AWS_ERROR)
    exposed = [
        subnet
        for subnet in sorted(set(group.subnet_ids))
        if next((table for table in tables if subnet in table.subnet_ids), main).internet
    ]
    return Finding(whole_entries(exposed, ", ")) if exposed else Compliant()


CONTROL = Control(
    ControlSpec(
        control_id="SC-AWS-RDS-003",
        title="RDS instances should not be deployed in public subnets",
        severity="HIGH",
        environments=frozenset({Env.DEV, Env.PROD}),
        target=Target.RESOURCE,
        resource_types=frozenset({"AWS::RDS::DBInstance"}),
        finding_reason="Subnets of the database have a route to an internet gateway.",
        remediation="Use a DB subnet group whose subnets have no route to an internet gateway.",
        evidence_pattern=re.compile(
            rf"{_SUBNET_ID.pattern}(, {_SUBNET_ID.pattern})*( and [0-9]+ more)?"
        ),
    ),
    evaluate,
)

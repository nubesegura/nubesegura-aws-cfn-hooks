"""SC-AWS-LAMBDA-002 (Lambda.5): a function in a VPC uses two or more availability zones."""

import re
from collections.abc import Mapping
from typing import Any

from cfnhooks.domain.control import AccountReads, Control, ControlSpec
from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import Compliant, Finding, NotEvaluated, Reason, Verdict

_SUBNET_ID = re.compile(r"subnet-[0-9a-f]{8,17}")


def evaluate(properties: Mapping[str, Any], reads: AccountReads) -> Verdict:
    config = properties.get("VpcConfig")
    if config is None:
        return Compliant()
    if not isinstance(config, Mapping):
        return NotEvaluated(Reason.TEMPLATE)
    subnets = config.get("SubnetIds", [])
    if not isinstance(subnets, list) or not all(
        isinstance(item, str) and _SUBNET_ID.fullmatch(item) for item in subnets
    ):
        return NotEvaluated(Reason.TEMPLATE)
    if not subnets:
        return Compliant()
    wanted = sorted(set(subnets))
    zones = reads.subnet_zones(wanted)
    if not set(wanted) <= set(zones):
        return NotEvaluated(Reason.AWS_ERROR)
    if len({zones[subnet] for subnet in wanted}) > 1:
        return Compliant()
    return Finding(", ".join(wanted))


CONTROL = Control(
    ControlSpec(
        control_id="SC-AWS-LAMBDA-002",
        title="Lambda functions in a VPC should use at least two availability zones",
        severity="MEDIUM",
        environments=frozenset({Env.DEV, Env.PROD}),
        target=Target.RESOURCE,
        resource_types=frozenset({"AWS::Lambda::Function"}),
        finding_reason="All the subnets of the function are in one availability zone.",
        remediation="Add to VpcConfig.SubnetIds a subnet of a second availability zone.",
        evidence_pattern=re.compile(rf"{_SUBNET_ID.pattern}(, {_SUBNET_ID.pattern})*"),
    ),
    evaluate,
)

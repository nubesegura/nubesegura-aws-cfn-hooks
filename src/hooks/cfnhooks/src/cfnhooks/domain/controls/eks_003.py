"""SC-AWS-EKS-003 (EKS.9): a node group uses a Kubernetes version in standard support."""

import re
from collections.abc import Mapping
from typing import Any

from cfnhooks.domain.control import AccountReads, Control, ControlSpec
from cfnhooks.domain.controls._kubernetes import VERSION, support_verdict, version_text
from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import Compliant, NotEvaluated, Reason, Verdict

_CLUSTER = re.compile(r"[0-9A-Za-z][A-Za-z0-9_-]{0,99}")
_AMI_TYPE = re.compile(r"[A-Za-z0-9_]{1,64}")


def _ami_may_be_custom(properties: Mapping[str, Any]) -> bool:
    """A launch template may bring its own AMI, unless a standard AMI type is named."""
    if "AmiType" not in properties:
        return "LaunchTemplate" in properties
    ami = properties["AmiType"]
    return not (isinstance(ami, str) and _AMI_TYPE.fullmatch(ami)) or ami == "CUSTOM"


def evaluate(properties: Mapping[str, Any], reads: AccountReads) -> Verdict:
    if "Version" in properties:
        version = version_text(properties["Version"])
        if version is None:
            return NotEvaluated(Reason.TEMPLATE)
        return support_verdict(version, reads)
    cluster = properties.get("ClusterName")
    if not isinstance(cluster, str) or not _CLUSTER.fullmatch(cluster):
        return NotEvaluated(Reason.TEMPLATE)
    version = reads.eks_cluster_version(cluster)
    if not VERSION.fullmatch(version):
        return NotEvaluated(Reason.AWS_ERROR)
    verdict = support_verdict(version, reads)
    # Nodes are never newer than their cluster, so only a supported version is in doubt.
    if isinstance(verdict, Compliant) and _ami_may_be_custom(properties):
        return NotEvaluated(Reason.TEMPLATE)
    return verdict


CONTROL = Control(
    ControlSpec(
        control_id="SC-AWS-EKS-003",
        title="EKS node groups should run a Kubernetes version in standard support",
        severity="HIGH",
        environments=frozenset({Env.DEV, Env.PROD}),
        target=Target.RESOURCE,
        resource_types=frozenset({"AWS::EKS::Nodegroup"}),
        finding_reason="The Kubernetes version of the node group is not in standard support.",
        remediation="Set Version, on the node group or its cluster, to one in standard support.",
        evidence_pattern=VERSION,
    ),
    evaluate,
)

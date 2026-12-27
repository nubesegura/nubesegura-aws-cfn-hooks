"""SC-AWS-EKS-002 (EKS.2): a cluster uses a Kubernetes version in standard support."""

from collections.abc import Mapping
from typing import Any

from cfnhooks.domain.control import AccountReads, Control, ControlSpec
from cfnhooks.domain.controls._kubernetes import VERSION, support_verdict, version_text
from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import Compliant, NotEvaluated, Reason, Verdict


def evaluate(properties: Mapping[str, Any], reads: AccountReads) -> Verdict:
    if "Version" not in properties:
        return Compliant()
    version = version_text(properties["Version"])
    # A local cluster of an Outpost has its own versions, which are not read.
    if version is None or "OutpostConfig" in properties:
        return NotEvaluated(Reason.TEMPLATE)
    return support_verdict(version, reads)


CONTROL = Control(
    ControlSpec(
        control_id="SC-AWS-EKS-002",
        title="EKS clusters should run a Kubernetes version in standard support",
        severity="HIGH",
        environments=frozenset({Env.DEV, Env.PROD}),
        target=Target.RESOURCE,
        resource_types=frozenset({"AWS::EKS::Cluster"}),
        finding_reason="The Kubernetes version of the cluster is not in standard support.",
        remediation="Set Version to a Kubernetes version that EKS has in standard support.",
        evidence_pattern=VERSION,
    ),
    evaluate,
)

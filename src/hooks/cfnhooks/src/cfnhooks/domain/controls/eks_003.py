"""SC-AWS-EKS-003 (EKS.9): a node group uses a Kubernetes version in standard support."""

import re
from collections.abc import Mapping
from enum import Enum, auto
from functools import cache
from typing import Any

from cfnhooks.domain.control import AccountReads, Control, ControlSpec
from cfnhooks.domain.controls._kubernetes import VERSION, version_text
from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import Compliant, Finding, NotEvaluated, Reason, Verdict

_CLUSTER = re.compile(r"[0-9A-Za-z][A-Za-z0-9_-]{0,99}")
_AMI_TYPE = re.compile(r"[A-Za-z0-9_]{1,64}")
_AMAZON_LINUX = re.compile(r"AL2(?:023)?_[A-Za-z0-9_]{1,60}")
_OTHER_IMAGE = re.compile(r"CUSTOM|(?:BOTTLEROCKET|WINDOWS)_[A-Za-z0-9_]{1,60}")
# The release of an Amazon Linux AMI: Kubernetes major.minor.patch and the date.
_RELEASE = re.compile(rf"({VERSION.pattern})\.[0-9]{{1,3}}-[0-9]{{8}}")


class _Image(Enum):
    AMAZON_LINUX = auto()
    OTHER = auto()
    UNKNOWN = auto()


def _image(properties: Mapping[str, Any]) -> _Image:
    """Say which family of images the node group uses."""
    if "AmiType" not in properties:
        # The default of EKS is Amazon Linux. A launch template with a custom AMI does not
        # allow ReleaseVersion, so this holds with a template too.
        return _Image.AMAZON_LINUX
    ami = properties["AmiType"]
    if isinstance(ami, str) and _AMAZON_LINUX.fullmatch(ami):
        return _Image.AMAZON_LINUX
    if isinstance(ami, str) and _OTHER_IMAGE.fullmatch(ami):
        return _Image.OTHER
    return _Image.UNKNOWN


def _ami_may_be_custom(properties: Mapping[str, Any]) -> bool:
    """A launch template may bring its own AMI, unless a standard AMI type is named."""
    if "AmiType" not in properties:
        return "LaunchTemplate" in properties
    ami = properties["AmiType"]
    return not (isinstance(ami, str) and _AMI_TYPE.fullmatch(ami)) or ami == "CUSTOM"


def evaluate(properties: Mapping[str, Any], reads: AccountReads) -> Verdict:
    supported = cache(reads.eks_standard_versions)
    named: dict[str, str] = {}
    # A property that is there and cannot be judged: then the node group is never compliant.
    doubt = False
    if "Version" in properties:
        version = version_text(properties["Version"])
        if version is None:
            doubt = True
        else:
            named["Version"] = version
    image = _image(properties)
    if "ReleaseVersion" in properties and image is not _Image.OTHER:
        value = properties["ReleaseVersion"]
        release = _RELEASE.fullmatch(value) if isinstance(value, str) else None
        if release is None:
            doubt = True
        elif image is _Image.AMAZON_LINUX:
            named["ReleaseVersion"] = release[1]
        elif release[1] not in supported():
            doubt = True
    old = [f"{name} {version}" for name, version in named.items() if version not in supported()]
    if old:
        return Finding(", ".join(old))
    if "Version" not in properties:
        cluster = properties.get("ClusterName")
        if not isinstance(cluster, str) or not _CLUSTER.fullmatch(cluster):
            return NotEvaluated(Reason.TEMPLATE)
        version = reads.eks_cluster_version(cluster)
        if not VERSION.fullmatch(version):
            return NotEvaluated(Reason.AWS_ERROR)
        if version not in supported():
            return Finding(f"cluster version {version}")
        # Nodes are never newer than their cluster, so only a supported version is in doubt.
        doubt = doubt or _ami_may_be_custom(properties)
    return NotEvaluated(Reason.TEMPLATE) if doubt else Compliant()


_V = VERSION.pattern
_EVIDENCE = rf"Version {_V}(?:, ReleaseVersion {_V})?|ReleaseVersion {_V}|cluster version {_V}"

CONTROL = Control(
    ControlSpec(
        control_id="SC-AWS-EKS-003",
        title="EKS node groups should run a Kubernetes version in standard support",
        severity="HIGH",
        environments=frozenset({Env.DEV, Env.PROD}),
        target=Target.RESOURCE,
        resource_types=frozenset({"AWS::EKS::Nodegroup"}),
        finding_reason="The Kubernetes version of the node group is not in standard support.",
        remediation="Use Version, ReleaseVersion and a cluster version in standard support.",
        evidence_pattern=re.compile(_EVIDENCE),
    ),
    evaluate,
)

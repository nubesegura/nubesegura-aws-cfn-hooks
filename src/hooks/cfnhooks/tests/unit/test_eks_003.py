from typing import Any

import pytest

from cfnhooks.domain.controls.eks_003 import CONTROL
from cfnhooks.domain.result import (
    Compliant,
    EvaluationError,
    Finding,
    NotEvaluated,
    Reason,
)

SUPPORTED, OLD = "1.31", "1.28"


class Cluster:
    def __init__(self, version: str = SUPPORTED, error: Exception | None = None) -> None:
        self.version = version
        self.error = error
        self.calls: list[str] = []

    def eks_standard_versions(self) -> frozenset[str]:
        self.calls.append("versions")
        return frozenset({"1.30", SUPPORTED})

    def eks_cluster_version(self, name: str) -> str:
        self.calls.append(f"cluster {name}")
        if self.error:
            raise self.error
        return self.version


def judge(properties: dict[str, Any], reads: Cluster) -> object:
    return CONTROL.evaluate({"ClusterName": "example-cluster"} | properties, reads)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("properties", "expected"),
    [({"Version": SUPPORTED}, Compliant()), ({"Version": OLD}, Finding(f"Version {OLD}"))],
)
def test_named_version_is_judged_without_reading_the_cluster(
    properties: dict[str, Any], expected: object
) -> None:
    reads = Cluster(version=OLD)

    assert judge(properties, reads) == expected and reads.calls == ["versions"]


@pytest.mark.parametrize(
    "properties",
    [
        {},
        {"AmiType": "BOTTLEROCKET_x86_64"},
        {"AmiType": "WINDOWS_CORE_2022_x86_64"},
        {"LaunchTemplate": {"Id": "lt-1"}, "AmiType": "AL2023_x86_64_STANDARD"},
    ],
)
def test_without_version_the_cluster_one_counts(properties: dict[str, Any]) -> None:
    reads = Cluster()

    assert judge(properties, reads) == Compliant()
    assert reads.calls == ["cluster example-cluster", "versions"]
    assert judge(properties, Cluster(version=OLD)) == Finding(f"cluster version {OLD}")


# The AMI of a launch template may be a custom one, older than a supported cluster.
@pytest.mark.parametrize(
    "properties",
    [
        {"LaunchTemplate": {"Id": "lt-1"}},
        {"AmiType": "CUSTOM"},
        {"AmiType": "CUSTOM", "LaunchTemplate": {"Id": "lt-1"}},
        {"LaunchTemplate": {"Id": "lt-1"}, "AmiType": 5},
    ],
)
def test_custom_ami_hides_only_a_supported_version(properties: dict[str, Any]) -> None:
    assert judge(properties, Cluster()) == NotEvaluated(Reason.TEMPLATE)
    # Nodes are never newer than their cluster.
    assert judge(properties, Cluster(version=OLD)) == Finding(f"cluster version {OLD}")


@pytest.mark.parametrize("name", [None, "", 5, "{{resolve:ssm:x}}", "arn:aws:eks:x", "a" * 101])
def test_cluster_name_not_readable_could_not_evaluate(name: object) -> None:
    reads = Cluster()

    assert judge({"ClusterName": name}, reads) == NotEvaluated(Reason.TEMPLATE) and not reads.calls


@pytest.mark.parametrize("version", [1.3, "latest", None])
def test_version_not_readable_could_not_evaluate(version: object) -> None:
    reads = Cluster()

    assert judge({"Version": version}, reads) == NotEvaluated(Reason.TEMPLATE) and not reads.calls


def test_cluster_answer_without_a_version_could_not_evaluate() -> None:
    assert judge({}, Cluster(version="")) == NotEvaluated(Reason.AWS_ERROR)


def test_cluster_that_cannot_be_read_yet_propagates() -> None:
    with pytest.raises(EvaluationError):
        judge({}, Cluster(error=EvaluationError(Reason.AWS_ERROR, "ResourceNotFoundException")))


NEW_AMI, OLD_AMI = f"{SUPPORTED}.4-20260101", f"{OLD}.15-20260101"


def release(value: object = OLD_AMI, **properties: Any) -> dict[str, Any]:
    return {"ReleaseVersion": value} | properties


@pytest.mark.parametrize(
    "ami",
    [
        {},
        {"AmiType": "AL2_x86_64"},
        {"AmiType": "AL2_x86_64_GPU"},
        {"AmiType": "AL2_ARM_64"},
        {"AmiType": "AL2023_x86_64_STANDARD"},
        {"AmiType": "AL2023_ARM_64_NVIDIA"},
        {"AmiType": "AL2023_x86_64_NEURON", "LaunchTemplate": {"Id": "lt-1"}},
    ],
)
def test_release_version_of_amazon_linux_is_judged(ami: dict[str, Any]) -> None:
    reads = Cluster()

    verdict = judge(release(**ami), reads)

    assert verdict == Finding(f"ReleaseVersion {OLD}") and reads.calls == ["versions"]
    assert judge(release(NEW_AMI, **ami), Cluster()) == Compliant()
    assert CONTROL.spec.evidence_pattern.fullmatch(verdict.evidence)  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("properties", "expected"),
    [
        (release(OLD_AMI, Version=SUPPORTED), f"ReleaseVersion {OLD}"),
        (release(NEW_AMI, Version=OLD), f"Version {OLD}"),
        (release(OLD_AMI, Version=OLD), f"Version {OLD}, ReleaseVersion {OLD}"),
        (release(OLD_AMI, Version="latest"), f"ReleaseVersion {OLD}"),
        (release("latest", Version=OLD), f"Version {OLD}"),
    ],
)
def test_either_version_out_of_support_is_reported(
    properties: dict[str, Any], expected: str
) -> None:
    assert judge(properties, Cluster()) == Finding(expected)
    assert CONTROL.spec.evidence_pattern.fullmatch(expected)


def test_old_release_version_does_not_need_the_cluster() -> None:
    reads = Cluster(error=EvaluationError(Reason.AWS_ERROR))

    assert judge(release(ClusterName=None), reads) == Finding(f"ReleaseVersion {OLD}")


def test_current_release_version_does_not_hide_an_old_cluster() -> None:
    reads = Cluster(version=OLD)

    assert judge(release(NEW_AMI), reads) == Finding(f"cluster version {OLD}")
    assert reads.calls == ["versions", "cluster example-cluster"]


UNREADABLE = [
    None,
    5,
    1.31,
    "",
    "latest",
    "1.31",
    "1.31.4",
    "1.31-20260101",
    "1.31-2026.01.01",
    "1.31.4-7c3e9198",
    "1.31.4-202601011",
    f" {NEW_AMI}",
    "{{resolve:ssm:x}}",
    [NEW_AMI],
]


@pytest.mark.parametrize("value", UNREADABLE)
@pytest.mark.parametrize("version", [{}, {"Version": SUPPORTED}])
def test_release_version_not_readable_is_never_compliant(
    value: object, version: dict[str, str]
) -> None:
    properties = release(value, **version)

    assert judge(properties, Cluster()) == NotEvaluated(Reason.TEMPLATE)


def test_release_version_not_readable_does_not_hide_an_old_cluster() -> None:
    assert judge(release("latest"), Cluster(version=OLD)) == Finding(f"cluster version {OLD}")


@pytest.mark.parametrize(
    "ami",
    [
        "BOTTLEROCKET_x86_64",
        "BOTTLEROCKET_ARM_64_NVIDIA_FIPS",
        "WINDOWS_CORE_2022_x86_64",
        "CUSTOM",
    ],
)
def test_release_version_of_other_images_is_not_read(ami: str) -> None:
    properties = {"AmiType": ami}

    for value in (OLD_AMI, "latest"):
        assert judge(release(value, **properties), Cluster()) == judge(properties, Cluster())
        named = properties | {"Version": SUPPORTED}
        assert judge(release(value, **named), Cluster()) == Compliant()


# EKS rejects ReleaseVersion with a custom AMI, so a template alone brings the default image.
def test_release_version_with_a_launch_template_alone_is_judged() -> None:
    template = {"LaunchTemplate": {"Id": "lt-1"}}
    old = Finding(f"ReleaseVersion {OLD}")

    assert judge(release(OLD_AMI, **template), Cluster()) == old
    assert judge(release(OLD_AMI, Version=SUPPORTED, **template), Cluster()) == old
    assert judge(release(NEW_AMI, Version=SUPPORTED, **template), Cluster()) == Compliant()
    # A current release does not settle what the template may bring without a Version.
    assert judge(release(NEW_AMI, **template), Cluster()) == NotEvaluated(Reason.TEMPLATE)
    unreadable = release("latest", Version=SUPPORTED, **template)
    assert judge(unreadable, Cluster()) == NotEvaluated(Reason.TEMPLATE)


# The image is not told: an AMI type that is not known or cannot be read.
@pytest.mark.parametrize("ami", [{"AmiType": "AL3_x86_64"}, {"AmiType": 5}])
def test_release_version_of_an_unknown_image_is_only_a_doubt(ami: dict[str, Any]) -> None:
    named = ami | {"Version": SUPPORTED}

    assert judge(release(OLD_AMI, **named), Cluster()) == NotEvaluated(Reason.TEMPLATE)
    assert judge(release("latest", **named), Cluster()) == NotEvaluated(Reason.TEMPLATE)
    assert judge(release(NEW_AMI, **named), Cluster()) == Compliant()
    old = release(OLD_AMI, **ami | {"Version": OLD})
    assert judge(old, Cluster()) == Finding(f"Version {OLD}")

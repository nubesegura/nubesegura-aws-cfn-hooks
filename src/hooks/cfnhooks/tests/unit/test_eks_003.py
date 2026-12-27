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
    [({"Version": SUPPORTED}, Compliant()), ({"Version": OLD}, Finding(OLD))],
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
        {"ReleaseVersion": "1.31.0-20260101"},
        {"LaunchTemplate": {"Id": "lt-1"}, "AmiType": "AL2023_x86_64_STANDARD"},
    ],
)
def test_without_version_the_cluster_one_counts(properties: dict[str, Any]) -> None:
    reads = Cluster()

    assert judge(properties, reads) == Compliant()
    assert reads.calls == ["cluster example-cluster", "versions"]
    assert judge(properties, Cluster(version=OLD)) == Finding(OLD)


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
    assert judge(properties, Cluster(version=OLD)) == Finding(OLD)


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

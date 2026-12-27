from typing import Any

import pytest

from cfnhooks.domain.controls.eks_002 import CONTROL
from cfnhooks.domain.result import (
    Compliant,
    EvaluationError,
    Finding,
    NotEvaluated,
    Reason,
)


class Versions:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls = 0

    def eks_standard_versions(self) -> frozenset[str]:
        self.calls += 1
        if self.error:
            raise self.error
        return frozenset({"1.30", "1.31"})


def judge(properties: dict[str, Any], reads: Versions | None = None) -> object:
    return CONTROL.evaluate(properties, reads or Versions())  # type: ignore[arg-type]


@pytest.mark.parametrize("version", ["1.30", "1.31", 1.31])
def test_version_in_standard_support_is_compliant(version: object) -> None:
    assert judge({"Version": version}) == Compliant()


@pytest.mark.parametrize(
    ("version", "evidence"), [("1.29", "1.29"), ("1.3", "1.3"), (1.29, "1.29")]
)
def test_version_out_of_standard_support_is_reported(version: object, evidence: str) -> None:
    assert judge({"Version": version}) == Finding(evidence)
    assert CONTROL.spec.evidence_pattern.fullmatch(evidence)


def test_no_version_is_compliant_without_reading() -> None:
    reads = Versions()

    assert judge({"Name": "example"}, reads) == Compliant() and not reads.calls


# A number with one decimal may have lost a zero: 1.30 and 1.3 arrive as the same number.
@pytest.mark.parametrize(
    "version", [1.3, 1, True, None, "", "latest", "1.30.1", " 1.30", "{{resolve:ssm:x}}", ["1.30"]]
)
def test_version_not_readable_could_not_evaluate(version: object) -> None:
    reads = Versions()

    assert judge({"Version": version}, reads) == NotEvaluated(Reason.TEMPLATE) and not reads.calls


def test_local_cluster_of_an_outpost_could_not_evaluate() -> None:
    assert judge({"Version": "1.30", "OutpostConfig": {}}) == NotEvaluated(Reason.TEMPLATE)


def test_versions_that_cannot_be_read_propagate() -> None:
    with pytest.raises(EvaluationError):
        judge({"Version": "1.30"}, Versions(EvaluationError(Reason.ACCESS_DENIED)))

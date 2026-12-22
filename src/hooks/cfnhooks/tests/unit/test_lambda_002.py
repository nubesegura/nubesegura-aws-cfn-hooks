from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from cfnhooks.domain.controls.lambda_002 import CONTROL
from cfnhooks.domain.result import (
    Compliant,
    EvaluationError,
    Finding,
    NotEvaluated,
    Reason,
)

A1, A2, B1 = "subnet-0a000001", "subnet-0a000002", "subnet-0b000001"


class Zones:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls = 0

    def subnet_zones(self, subnet_ids: Sequence[str]) -> Mapping[str, str]:
        self.calls += 1
        if self.error:
            raise self.error
        return {i: "zone-b" if i == B1 else "zone-a" for i in subnet_ids}


def vpc(*subnets: str) -> dict[str, Any]:
    return {"VpcConfig": {"SubnetIds": list(subnets)}}


def test_two_zones_is_compliant() -> None:
    assert CONTROL.evaluate(vpc(A1, B1), Zones()) == Compliant()


@pytest.mark.parametrize("subnets", [(A1,), (A1, A2), (A1, A1)])
def test_one_zone_is_a_finding_that_names_the_subnets(subnets: tuple[str, ...]) -> None:
    verdict = CONTROL.evaluate(vpc(*subnets), Zones())

    assert verdict == Finding(", ".join(sorted(set(subnets))))
    assert CONTROL.spec.evidence_pattern.fullmatch(verdict.evidence)  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "properties",
    [{}, {"VpcConfig": {}}, {"VpcConfig": {"SubnetIds": []}}, {"VpcConfig": None}],
)
def test_without_vpc_is_compliant_without_reads(properties: dict[str, Any]) -> None:
    reads = Zones()

    assert CONTROL.evaluate(properties, reads) == Compliant() and not reads.calls


@pytest.mark.parametrize(
    "properties",
    [
        {"VpcConfig": "text"},
        {"VpcConfig": {"SubnetIds": "subnet-0a000001"}},
        {"VpcConfig": {"SubnetIds": ["{{resolve:x}}"]}},
        {"VpcConfig": {"SubnetIds": [5]}},
        *({"VpcConfig": {"SubnetIds": value}} for value in ("", 0, False, {}, None)),
    ],
)
def test_value_not_readable_is_not_sent_to_aws(properties: dict[str, Any]) -> None:
    reads = Zones()

    assert CONTROL.evaluate(properties, reads) == NotEvaluated(Reason.TEMPLATE)
    assert not reads.calls


def test_account_read_failing_propagates() -> None:
    with pytest.raises(EvaluationError):
        CONTROL.evaluate(vpc(A1), Zones(EvaluationError(Reason.ACCESS_DENIED)))


def test_subnet_missing_from_the_answer_is_not_compliant() -> None:
    class Partial(Zones):
        def subnet_zones(self, subnet_ids: Sequence[str]) -> Mapping[str, str]:
            return {A1: "zone-a"}

    assert CONTROL.evaluate(vpc(A1, B1), Partial()) == NotEvaluated(Reason.AWS_ERROR)

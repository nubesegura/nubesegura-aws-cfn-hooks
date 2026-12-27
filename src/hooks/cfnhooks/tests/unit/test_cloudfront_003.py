from typing import Any

import pytest

from cfnhooks.domain.controls.cloudfront_003 import CONTROL
from cfnhooks.domain.modes import Env
from cfnhooks.domain.result import (
    Compliant,
    EvaluationError,
    Finding,
    NotEvaluated,
    Reason,
)

ORGANIZATION = "arn:aws:wafv2:us-east-1:000000000000:global/webacl/example-org/1a2b"


class Parameter:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls = 0

    def organization_web_acl(self) -> str:
        self.calls += 1
        if self.error:
            raise self.error
        return ORGANIZATION


def judge(config: object, reads: Parameter) -> object:
    return CONTROL.evaluate({"DistributionConfig": config}, reads)  # type: ignore[arg-type]


def test_the_web_acl_of_the_organization_is_compliant() -> None:
    assert judge({"WebACLId": ORGANIZATION}, Parameter()) == Compliant()


@pytest.mark.parametrize("config", [{}, {"WebACLId": ""}, {"WebACLId": None}])
def test_missing_web_acl_is_reported_without_reading(config: dict[str, Any]) -> None:
    reads = Parameter()

    assert judge(config, reads) == Finding("web ACL missing") and not reads.calls


@pytest.mark.parametrize(
    "value", [ORGANIZATION.replace("1a2b", "9z9z"), "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f"]
)
def test_another_web_acl_is_reported_as_different(value: str) -> None:
    assert judge({"WebACLId": value}, Parameter()) == Finding("web ACL different")


def test_evidence_is_only_missing_or_different() -> None:
    pattern = CONTROL.spec.evidence_pattern

    assert pattern.fullmatch("web ACL missing") and pattern.fullmatch("web ACL different")
    assert not pattern.fullmatch(ORGANIZATION)


@pytest.mark.parametrize("value", [5, ["x"], "{{resolve:ssm:x}}"])
def test_web_acl_not_readable_could_not_evaluate(value: object) -> None:
    reads = Parameter()

    assert judge({"WebACLId": value}, reads) == NotEvaluated(Reason.TEMPLATE) and not reads.calls


@pytest.mark.parametrize("config", [None, "text"])
def test_configuration_not_readable_could_not_evaluate(config: object) -> None:
    assert judge(config, Parameter()) == NotEvaluated(Reason.TEMPLATE)


def test_parameter_that_cannot_be_read_propagates() -> None:
    with pytest.raises(EvaluationError):
        judge({"WebACLId": ORGANIZATION}, Parameter(EvaluationError(Reason.AWS_ERROR)))


def test_applies_only_to_prod() -> None:
    assert CONTROL.spec.environments == frozenset({Env.PROD})

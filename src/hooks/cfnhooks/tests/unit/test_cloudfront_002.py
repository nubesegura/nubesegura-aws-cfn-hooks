from typing import Any

import pytest

from cfnhooks.domain.controls.cloudfront_002 import CONTROL
from cfnhooks.domain.result import (
    Compliant,
    EvaluationError,
    Finding,
    NotEvaluated,
    Reason,
)


class Buckets:
    def __init__(self, *missing: str, errors: tuple[str, ...] = ()) -> None:
        self.missing = missing
        self.errors = errors
        self.calls: list[str] = []

    def bucket_exists(self, name: str) -> bool:
        self.calls.append(name)
        if name in self.errors:
            raise EvaluationError(Reason.AWS_ERROR, "301")
        return name not in self.missing


def origin(domain: object, **extra: Any) -> dict[str, Any]:
    return {"Id": "example", "DomainName": domain} | extra


def judge(reads: Buckets, *origins: object, **config: Any) -> object:
    properties = {"DistributionConfig": {"Origins": list(origins)} | config}
    return CONTROL.evaluate(properties, reads)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("domain", "bucket"),
    [
        ("assets.s3.amazonaws.com", "assets"),
        ("assets.s3.us-east-2.amazonaws.com", "assets"),
        ("assets.s3-us-west-2.amazonaws.com", "assets"),
        ("assets.s3-external-1.amazonaws.com", "assets"),
        ("assets.s3.dualstack.us-east-1.amazonaws.com", "assets"),
        ("assets.s3-fips.us-east-1.amazonaws.com", "assets"),
        ("assets.s3-fips.dualstack.us-east-1.amazonaws.com", "assets"),
        ("assets.s3-accelerate.amazonaws.com", "assets"),
        ("assets.s3-accelerate.dualstack.amazonaws.com", "assets"),
        ("assets.s3-website-us-east-1.amazonaws.com", "assets"),
        ("assets.s3-website.us-east-2.amazonaws.com", "assets"),
        ("www.example.com.s3.amazonaws.com", "www.example.com"),
        ("www.example.com.s3-website-us-east-1.amazonaws.com", "www.example.com"),
        ("my.s3.archive.s3.us-east-1.amazonaws.com", "my.s3.archive"),
        ("Assets.S3.Amazonaws.com.", "assets"),
    ],
)
def test_bucket_of_every_form_of_domain(domain: str, bucket: str) -> None:
    reads = Buckets(bucket)

    assert judge(reads, origin(domain)) == Finding(bucket)
    assert reads.calls == [bucket]
    assert CONTROL.spec.evidence_pattern.fullmatch(bucket)


def test_existing_buckets_are_compliant_and_read_once() -> None:
    reads = Buckets()

    verdict = judge(
        reads,
        origin("assets.s3.amazonaws.com"),
        origin("assets.s3.us-east-2.amazonaws.com", S3OriginConfig={}),
        origin("logs.s3.amazonaws.com"),
    )

    assert verdict == Compliant() and reads.calls == ["assets", "logs"]


@pytest.mark.parametrize(
    "domain",
    [
        "www.example.com",
        "abc.execute-api.us-east-2.amazonaws.com",
        "s3-proxy-123.us-east-2.elb.amazonaws.com",
        "abc.lambda-url.us-east-2.on.aws",
    ],
)
def test_origin_that_is_not_s3_is_not_read(domain: str) -> None:
    reads = Buckets()

    assert judge(reads, origin(domain, CustomOriginConfig={})) == Compliant() and not reads.calls


@pytest.mark.parametrize(
    "item",
    [
        "text",
        {},
        origin(None),
        origin(5),
        origin(""),
        origin("{{resolve:ssm:x}}"),
        origin("s3.amazonaws.com"),
        origin("s3.us-east-1.amazonaws.com", OriginPath="/assets"),
        origin("name-123.s3-accesspoint.us-east-1.amazonaws.com"),
        origin("name.mrap.accesspoint.s3-global.amazonaws.com"),
        origin("assets--use2-az1--x-s3.s3express-use2-az1.us-east-2.amazonaws.com"),
        origin("www.example.com", S3OriginConfig={}),
        origin("-bad-.s3.amazonaws.com"),
        origin("assets.s3.cn-north-1.amazonaws.com.cn"),
        origin("name-123.op-0a1b.s3-outposts.us-east-1.amazonaws.com"),
        origin("name-123.s3-object-lambda.us-east-1.amazonaws.com"),
    ],
)
def test_origin_that_cannot_be_told_could_not_evaluate(item: object) -> None:
    reads = Buckets()

    assert judge(reads, item) == NotEvaluated(Reason.TEMPLATE) and not reads.calls
    # A missing bucket beside it is still reported.
    assert judge(Buckets("gone"), item, origin("gone.s3.amazonaws.com")) == Finding("gone")


@pytest.mark.parametrize("key", ["S3Origin", "CustomOrigin"])
def test_legacy_origin_is_read(key: str) -> None:
    reads = Buckets("gone")
    domain = (
        "gone.s3.amazonaws.com" if key == "S3Origin" else "gone.s3-website-us-east-1.amazonaws.com"
    )
    properties = {"DistributionConfig": {key: {"DNSName": domain}}}

    assert CONTROL.evaluate(properties, reads) == Finding("gone")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "config",
    [
        None,
        "text",
        {"Origins": "text"},
        {"S3Origin": "text"},
        # A legacy S3 origin is S3 whatever its domain says.
        {"S3Origin": {"DNSName": "www.example.com"}},
    ],
)
def test_configuration_not_readable_could_not_evaluate(config: object) -> None:
    properties = {"DistributionConfig": config}

    verdict = CONTROL.evaluate(properties, Buckets())  # type: ignore[arg-type]

    assert verdict == NotEvaluated(Reason.TEMPLATE)


def test_a_bucket_that_cannot_be_checked_could_not_evaluate() -> None:
    reads = Buckets(errors=("assets",))
    origins = origin("assets.s3.amazonaws.com"), origin("logs.s3.amazonaws.com")

    assert judge(reads, *origins) == NotEvaluated(Reason.AWS_ERROR, "301")
    assert reads.calls == ["assets", "logs"]


def test_a_missing_bucket_wins_over_one_that_cannot_be_checked() -> None:
    reads = Buckets("gone", errors=("assets",))
    origins = origin("assets.s3.amazonaws.com"), origin("gone.s3.amazonaws.com")

    assert judge(reads, *origins) == Finding("gone")


def test_evidence_counts_the_buckets_that_do_not_fit() -> None:
    names = [f"{'a' * 40}-{number}" for number in range(5)]

    verdict = judge(Buckets(*names), *[origin(f"{n}.s3.amazonaws.com") for n in names])

    assert verdict == Finding(f"{names[0]}, {names[1]} and 3 more")
    assert CONTROL.spec.evidence_pattern.fullmatch(verdict.evidence)  # type: ignore[union-attr]

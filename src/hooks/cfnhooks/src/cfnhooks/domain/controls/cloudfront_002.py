"""SC-AWS-CLOUDFRONT-002 (CloudFront.12): the bucket of every S3 origin exists."""

import re
from collections.abc import Iterator, Mapping
from typing import Any

from cfnhooks.domain.control import AccountReads, Control, ControlSpec
from cfnhooks.domain.controls._evidence import whole_entries
from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import (
    Compliant,
    EvaluationError,
    Finding,
    NotEvaluated,
    Reason,
    Verdict,
)

_BUCKET = r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
_REGION = r"[a-z]{2}(?:-[a-z]+)+-[0-9]"
# Website, accelerate and legacy endpoints; then the regional, FIPS, dualstack and global ones.
_ENDPOINT = (
    rf"s3(?:-website[.-](?:dualstack\.)?{_REGION}|-accelerate(?:\.dualstack)?|-external-1"
    rf"|-{_REGION}|(?:-fips)?(?:\.dualstack)?(?:\.{_REGION})?)"
)
_BUCKET_HOST = re.compile(rf"(?P<bucket>.+)\.{_ENDPOINT}\.amazonaws\.com")
# S3 endpoints whose domain does not name a bucket: path style, access points, directory
# buckets, Outposts and other partitions.
_OTHER_S3_HOST = re.compile(
    rf"(?:^|\.)(?:s3(?:[.-]{_REGION})?\.amazonaws\.com"
    r"|(?:s3-accesspoint(?:-fips)?|s3-outposts|s3-object-lambda|s3-global|s3express-[a-z0-9-]+)"
    r"\..*amazonaws\.com"
    r"|s3[.-].*amazonaws\.com\.cn)$"
)
_HOST = re.compile(r"[A-Za-z0-9._-]{1,255}")
# The legacy properties of a distribution and whether they are an S3 origin.
_LEGACY = (("S3Origin", True), ("CustomOrigin", False))


def _origins(config: Mapping[str, Any]) -> Iterator[tuple[object, bool]]:
    """Yield the domain of each origin and whether the template declares it as S3."""
    listed = config.get("Origins", [])
    if not isinstance(listed, list):
        yield None, True
        listed = []
    for origin in listed:
        if isinstance(origin, Mapping):
            yield origin.get("DomainName"), "S3OriginConfig" in origin
        else:
            yield None, True
    for key, is_s3 in _LEGACY:
        if key in config:
            origin = config[key]
            yield (origin.get("DNSName") if isinstance(origin, Mapping) else None), is_s3


def _bucket_names(config: Mapping[str, Any]) -> tuple[list[str], bool]:
    """Return the buckets of the S3 origins and whether every origin could be told."""
    names: set[str] = set()
    complete = True
    for domain, declared_s3 in _origins(config):
        if not isinstance(domain, str) or not _HOST.fullmatch(domain):
            complete = False
            continue
        host = domain.lower().removesuffix(".")
        match = _BUCKET_HOST.fullmatch(host)
        if match and re.fullmatch(_BUCKET, match["bucket"]):
            names.add(match["bucket"])
        elif match or declared_s3 or _OTHER_S3_HOST.search(host):
            complete = False
    return sorted(names), complete


def evaluate(properties: Mapping[str, Any], reads: AccountReads) -> Verdict:
    config = properties.get("DistributionConfig")
    if not isinstance(config, Mapping):
        return NotEvaluated(Reason.TEMPLATE)
    names, complete = _bucket_names(config)
    missing: list[str] = []
    failure: NotEvaluated | None = None
    # One bucket that cannot be checked must not hide another that is missing.
    for name in names:
        try:
            if not reads.bucket_exists(name):
                missing.append(name)
        except EvaluationError as error:
            failure = failure or NotEvaluated(error.reason, error.aws_code)
    if missing:
        return Finding(whole_entries(missing, ", "))
    if failure:
        return failure
    return Compliant() if complete else NotEvaluated(Reason.TEMPLATE)


CONTROL = Control(
    ControlSpec(
        control_id="SC-AWS-CLOUDFRONT-002",
        title="CloudFront distributions should not point to non-existent S3 origins",
        severity="HIGH",
        environments=frozenset({Env.DEV, Env.PROD}),
        target=Target.RESOURCE,
        resource_types=frozenset({"AWS::CloudFront::Distribution"}),
        finding_reason="The bucket of an S3 origin does not exist.",
        remediation="Create the bucket before the distribution, or correct or remove the origin.",
        evidence_pattern=re.compile(rf"{_BUCKET}(, {_BUCKET})*( and [0-9]+ more)?"),
    ),
    evaluate,
)

"""SC-AWS-CLOUDFRONT-003 (CloudFront.6): a distribution uses the organization's web ACL."""

import re
from collections.abc import Mapping
from typing import Any

from cfnhooks.domain.control import AccountReads, Control, ControlSpec
from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import Compliant, Finding, NotEvaluated, Reason, Verdict

_MISSING = "web ACL missing"
_DIFFERENT = "web ACL different"
# An ARN, or the ID of a web ACL of the previous version of WAF.
_WEB_ACL = re.compile(r"[A-Za-z0-9:/_-]{1,2048}")


def evaluate(properties: Mapping[str, Any], reads: AccountReads) -> Verdict:
    config = properties.get("DistributionConfig")
    if not isinstance(config, Mapping):
        return NotEvaluated(Reason.TEMPLATE)
    web_acl = config.get("WebACLId")
    if web_acl is None or web_acl == "":
        return Finding(_MISSING)
    if not isinstance(web_acl, str) or not _WEB_ACL.fullmatch(web_acl):
        return NotEvaluated(Reason.TEMPLATE)
    return Compliant() if web_acl == reads.organization_web_acl() else Finding(_DIFFERENT)


CONTROL = Control(
    ControlSpec(
        control_id="SC-AWS-CLOUDFRONT-003",
        title="CloudFront distributions should have the web ACL of the organization",
        severity="MEDIUM",
        environments=frozenset({Env.PROD}),
        target=Target.RESOURCE,
        resource_types=frozenset({"AWS::CloudFront::Distribution"}),
        finding_reason="The distribution does not use the web ACL of the organization.",
        remediation="Set DistributionConfig.WebACLId to the web ACL of the organization.",
        evidence_pattern=re.compile(f"{_MISSING}|{_DIFFERENT}"),
    ),
    evaluate,
)

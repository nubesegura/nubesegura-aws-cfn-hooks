"""SC-AWS-S3-005 (S3.6): a bucket policy allows sensitive actions only to the own account."""

import json
import re
from collections.abc import Mapping
from enum import Enum, auto
from fnmatch import fnmatchcase
from typing import Any

from cfnhooks.domain.control import AccountReads, Control, ControlSpec
from cfnhooks.domain.controls._evidence import whole_entries
from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import Compliant, Finding, NotEvaluated, Reason, Verdict

_SENSITIVE = (
    "DeleteBucketPolicy",
    "PutBucketAcl",
    "PutBucketPolicy",
    "PutEncryptionConfiguration",
    "PutObjectAcl",
)
# Condition keys, in lower case, that say how a call is made and never who makes it.
_NEVER_NARROWS = frozenset(
    {"aws:securetransport", "s3:tlsversion", "s3:x-amz-acl", "s3:x-amz-server-side-encryption"}
)
_ACCOUNT_KEY = "aws:principalaccount"
# Only these require the value itself: not the "IfExists", set or negated forms.
_EQUALITY = frozenset({"StringEquals", "StringLike"})
_ACCOUNT = re.compile(r"[0-9]{12}")
_PRINCIPAL_ARN = re.compile(r"arn:aws[a-z-]*:(?:iam|sts)::([^:]*):.+")
_ACTION = "|".join(_SENSITIVE)
# The service prefix is written once for each statement, so that every action fits.
_ENTRY = rf"statement [0-9]+: s3:(?:{_ACTION})(?:, (?:{_ACTION}))*"


class _Reach(Enum):
    """Who a statement allows."""

    OWN = auto()
    OUTSIDE = auto()
    UNKNOWN = auto()


def _strings(value: object) -> tuple[list[str], bool]:
    """Return the readable items and whether they are all the items."""
    items = value if isinstance(value, list) else [value]
    texts = [item for item in items if isinstance(item, str) and item]
    return texts, bool(items) and len(texts) == len(items)


def _allowed_actions(statement: Mapping[str, Any]) -> tuple[list[str], bool]:
    """Return the sensitive actions of the statement and whether all of it could be read."""
    if ("Action" in statement) == ("NotAction" in statement):
        return [], False
    negated = "NotAction" in statement
    patterns, complete = _strings(statement["NotAction" if negated else "Action"])
    if not patterns:
        return [], False
    # IAM knows only "*" and "?"; a bracket is an ordinary character.
    globs = [pattern.lower().replace("[", "[[]") for pattern in patterns]
    actions = [
        action
        for action in _SENSITIVE
        if any(fnmatchcase(f"s3:{action}".lower(), glob) for glob in globs) is not negated
    ]
    return actions, complete


def _account_reach(principal: str, own: str) -> _Reach:
    if principal == "*":
        return _Reach.OUTSIDE
    arn = _PRINCIPAL_ARN.fullmatch(principal)
    account = arn[1] if arn else principal
    if account == own:
        return _Reach.OWN
    if _ACCOUNT.fullmatch(account) or (arn and ("*" in account or "?" in account)):
        return _Reach.OUTSIDE
    return _Reach.UNKNOWN


def _principal_reach(principal: object, own: str) -> _Reach:
    if isinstance(principal, str):
        return _account_reach(principal, own)
    if not isinstance(principal, Mapping) or not principal:
        return _Reach.UNKNOWN
    reaches = set()
    for kind, value in principal.items():
        if kind != "AWS":
            reaches.add(_Reach.UNKNOWN)
            continue
        names, complete = _strings(value)
        reaches.update(_account_reach(name, own) for name in names)
        if not complete:
            reaches.add(_Reach.UNKNOWN)
    for reach in (_Reach.OUTSIDE, _Reach.UNKNOWN):
        if reach in reaches:
            return reach
    return _Reach.OWN


def _condition_reach(condition: object, own: str) -> _Reach:
    """Say who a condition leaves of everyone: everyone, the own account or not decided."""
    if not condition:
        return _Reach.OUTSIDE
    if not isinstance(condition, Mapping):
        return _Reach.UNKNOWN
    keys: set[str] = set()
    limited = False
    for operator, block in condition.items():
        if not isinstance(block, Mapping) or not block:
            return _Reach.UNKNOWN
        names = [str(name).lower() for name in block]
        if len(set(names)) != len(names):
            return _Reach.UNKNOWN
        keys.update(names)
        for name, value in zip(names, block.values(), strict=True):
            if operator in _EQUALITY and name == _ACCOUNT_KEY:
                texts, complete = _strings(value)
                # Every value: they are alternatives. A wildcard is never equal to an account.
                limited = limited or (complete and all(text == own for text in texts))
    # All keys of all operators must hold, so one limit to the own account is enough.
    if limited:
        return _Reach.OWN
    return _Reach.OUTSIDE if keys <= _NEVER_NARROWS else _Reach.UNKNOWN


def _reach(statement: Mapping[str, Any], own: str) -> _Reach:
    if ("Principal" in statement) == ("NotPrincipal" in statement):
        return _Reach.UNKNOWN
    condition = statement.get("Condition")
    if "NotPrincipal" in statement:
        # Everyone but the listed ones, so other accounts too, unless the condition narrows it.
        return _condition_reach(condition, own)
    principal = statement["Principal"]
    listed = principal.get("AWS") if isinstance(principal, Mapping) else principal
    names, complete = _strings(listed)
    if "*" not in names:
        return _principal_reach(principal, own)
    narrowed = _condition_reach(condition, own)
    if narrowed is _Reach.OWN:
        aws_only = not isinstance(principal, Mapping) or set(principal) == {"AWS"}
        return _Reach.OWN if aws_only and complete else _Reach.UNKNOWN
    if narrowed is _Reach.OUTSIDE:
        return _Reach.OUTSIDE
    # Who the wildcard reaches is not decided; a named account still counts.
    named = {_account_reach(name, own) for name in names if name != "*"}
    return _Reach.OUTSIDE if _Reach.OUTSIDE in named else _Reach.UNKNOWN


def _statements(document: object) -> list[object] | None:
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except ValueError, RecursionError:
            return None
    if not isinstance(document, Mapping) or "Statement" not in document:
        return None
    statements = document["Statement"]
    return statements if isinstance(statements, list) else [statements]


def evaluate(properties: Mapping[str, Any], reads: AccountReads) -> Verdict:
    statements = _statements(properties.get("PolicyDocument"))
    if statements is None:
        return NotEvaluated(Reason.TEMPLATE)
    own = reads.account_id()
    found: list[str] = []
    unknown = False
    for number, statement in enumerate(statements, start=1):
        if not isinstance(statement, Mapping) or statement.get("Effect") not in ("Allow", "Deny"):
            unknown = True
            continue
        if statement["Effect"] == "Deny":
            continue
        actions, complete = _allowed_actions(statement)
        if complete and not actions:
            continue
        reach = _reach(statement, own)
        if reach is _Reach.OWN:
            continue
        if reach is _Reach.OUTSIDE and actions:
            found.append(f"statement {number}: s3:{', '.join(actions)}")
        else:
            unknown = True
    if found:
        return Finding(whole_entries(found, "; "))
    return NotEvaluated(Reason.TEMPLATE) if unknown else Compliant()


CONTROL = Control(
    ControlSpec(
        control_id="SC-AWS-S3-005",
        title="S3 bucket policies should restrict access to other AWS accounts",
        severity="HIGH",
        environments=frozenset({Env.DEV, Env.PROD}),
        target=Target.RESOURCE,
        resource_types=frozenset({"AWS::S3::BucketPolicy"}),
        finding_reason="The policy allows sensitive actions to a principal outside the account.",
        remediation="Allow those actions only to principals of this account, without wildcards.",
        evidence_pattern=re.compile(rf"{_ENTRY}(?:; {_ENTRY})*(?: and [0-9]+ more)?"),
    ),
    evaluate,
)

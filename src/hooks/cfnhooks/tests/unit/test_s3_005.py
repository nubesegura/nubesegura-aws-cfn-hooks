import json
from typing import Any

import pytest
from fakes import ACCOUNT

from cfnhooks.domain.controls.s3_005 import CONTROL
from cfnhooks.domain.result import (
    Compliant,
    EvaluationError,
    Finding,
    NotEvaluated,
    Reason,
    Verdict,
)

OTHER = "1" * 12
ALL = (
    "s3:DeleteBucketPolicy, PutBucketAcl, PutBucketPolicy, PutEncryptionConfiguration, PutObjectAcl"
)


class Own:
    def account_id(self) -> str:
        return ACCOUNT


def statement(principal: Any = "*", action: Any = "s3:PutBucketAcl", **more: Any) -> dict[str, Any]:
    values = {"Effect": "Allow", "Principal": principal, "Action": action} | more
    return {key: value for key, value in values.items() if value is not None}


def judge(*statements: Any) -> Verdict:
    document = {"Version": "2012-10-17", "Statement": list(statements)}
    return CONTROL.evaluate({"PolicyDocument": document}, Own())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "principal",
    [
        ACCOUNT,
        {"AWS": ACCOUNT},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
        {"AWS": [f"arn:aws:iam::{ACCOUNT}:role/x", f"arn:aws:iam::{ACCOUNT}:user/y"]},
        {"AWS": f"arn:aws:sts::{ACCOUNT}:assumed-role/x/session"},
        {"AWS": f"arn:aws-us-gov:iam::{ACCOUNT}:root"},
    ],
)
def test_principals_of_the_own_account_are_compliant(principal: Any) -> None:
    assert judge(statement(principal, "s3:*")) == Compliant()


@pytest.mark.parametrize(
    "principal",
    [
        "*",
        {"AWS": "*"},
        {"AWS": OTHER},
        {"AWS": [ACCOUNT, f"arn:aws:iam::{OTHER}:root"]},
        {"AWS": "arn:aws:iam::*:root"},
        {"AWS": f"arn:aws-cn:iam::{OTHER}:root"},
        {"AWS": [OTHER, ""]},
        {"AWS": [5, OTHER]},
        {"AWS": "*", "Service": "logging.s3.amazonaws.com"},
    ],
)
def test_principal_outside_the_account_is_a_finding(principal: Any) -> None:
    verdict = judge(statement(principal))

    assert verdict == Finding("statement 1: s3:PutBucketAcl")
    assert CONTROL.spec.evidence_pattern.fullmatch(verdict.evidence)  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("action", "named"),
    [
        ("*", ALL),
        ("S3:*", ALL),
        ("s3:put*acl", "s3:PutBucketAcl, PutObjectAcl"),
        (["s3:GetObject", "s3:PutBucketPolic?"], "s3:PutBucketPolicy"),
    ],
)
def test_action_wildcards_and_case(action: Any, named: str) -> None:
    verdict = judge(statement(action=action))

    assert verdict == Finding(f"statement 1: {named}")
    assert CONTROL.spec.evidence_pattern.fullmatch(verdict.evidence)  # type: ignore[union-attr]


def test_not_action_allows_every_sensitive_action_that_it_does_not_name() -> None:
    allowed = statement(action=None, NotAction=["s3:Put*"])

    assert judge(allowed) == Finding("statement 1: s3:DeleteBucketPolicy")
    assert judge(statement(action=None, NotAction="s3:*")) == Compliant()


def test_allow_with_not_principal_is_a_finding() -> None:
    allowed = statement(None, NotPrincipal={"AWS": f"arn:aws:iam::{ACCOUNT}:root"})

    assert judge(allowed) == Finding("statement 1: s3:PutBucketAcl")


def test_statements_are_numbered_and_only_allowed_sensitive_actions_count() -> None:
    verdict = judge(
        statement(action="s3:GetObject"),
        statement(Effect="Deny", action="s3:*"),
        statement(),
    )

    assert verdict == Finding("statement 3: s3:PutBucketAcl")


def test_evidence_keeps_whole_entries_and_counts_the_rest() -> None:
    verdict = judge(statement(action="*"), statement(action="*"), statement())

    assert verdict == Finding(f"statement 1: {ALL} and 2 more")
    assert CONTROL.spec.evidence_pattern.fullmatch(verdict.evidence)  # type: ignore[union-attr]
    assert len(verdict.evidence) <= 128  # type: ignore[union-attr]


@pytest.mark.parametrize("key", ["Action", "NotAction"])
def test_an_unreadable_item_does_not_hide_a_sensitive_action(key: str) -> None:
    items = ["s3:PutBucketAcl" if key == "Action" else "s3:Put*", "", 5]
    named = "PutBucketAcl" if key == "Action" else "DeleteBucketPolicy"

    assert judge(statement(action=None, **{key: items})) == Finding(f"statement 1: s3:{named}")


def test_a_bracket_in_an_action_is_an_ordinary_character() -> None:
    assert judge(statement(action="s3:PutBucket[A]cl")) == Compliant()


@pytest.mark.parametrize(
    "document",
    [
        {"Statement": statement()},
        json.dumps({"Statement": [statement()]}),
    ],
)
def test_single_statement_and_json_text(document: Any) -> None:
    verdict = CONTROL.evaluate({"PolicyDocument": document}, Own())  # type: ignore[arg-type]

    assert verdict == Finding("statement 1: s3:PutBucketAcl")


@pytest.mark.parametrize(
    "bad",
    [
        statement(None, NotPrincipal={"AWS": OTHER}, Condition={"Bool": {"k": "v"}}),
        statement({"Service": "logging.s3.amazonaws.com"}),
        statement({"CanonicalUser": "abc"}),
        statement({"Federated": "cognito-identity.amazonaws.com"}),
        statement({"AWS": "AROAEXAMPLEEXAMPLE"}),
        statement({"AWS": "arn:aws:iam::cloudfront:user/example"}),
        statement({"AWS": "{{resolve:ssm:x}}"}),
        statement({"AWS": []}),
        statement({"AWS": [ACCOUNT, ""]}),
        statement(action=["s3:GetObject", ""]),
        statement(action=None, NotAction=["s3:*", 5]),
        statement(NotPrincipal={"AWS": OTHER}),
        statement(None),
        statement(action=None),
        statement(action=[5]),
        statement(NotAction="s3:GetObject"),
        statement(Effect="allow"),
        "text",
    ],
)
def test_what_cannot_be_judged_is_never_compliant(bad: Any) -> None:
    assert judge(bad) == NotEvaluated(Reason.TEMPLATE)


def test_a_condition_does_not_hide_a_named_account_beside_a_wildcard() -> None:
    verdict = judge(statement({"AWS": ["*", OTHER]}, Condition={"Bool": {"k": "v"}}))

    assert verdict == Finding("statement 1: s3:PutBucketAcl")


def limited(operator: str = "StringEquals", value: Any = ACCOUNT) -> dict[str, Any]:
    return {operator: {"aws:PrincipalAccount": value}}


OPEN = [
    statement(),
    statement({"AWS": ["*", OTHER]}),
    statement(None, NotPrincipal={"AWS": OTHER}),
]


@pytest.mark.parametrize(
    "condition",
    [
        {"Bool": {"aws:SecureTransport": "true"}},
        {
            "Bool": {"AWS:securetransport": "true"},
            "NumericGreaterThanEquals": {"s3:TlsVersion": 1.2},
        },
        {"StringEquals": {"s3:x-amz-acl": "private", "s3:x-amz-server-side-encryption": "AES256"}},
    ],
)
@pytest.mark.parametrize("open_statement", OPEN)
def test_a_condition_that_never_narrows_who_calls_is_public(
    open_statement: dict[str, Any], condition: dict[str, Any]
) -> None:
    assert judge(open_statement | {"Condition": condition}) == Finding(
        "statement 1: s3:PutBucketAcl"
    )


@pytest.mark.parametrize(
    "condition",
    [
        limited(),
        limited("StringLike", [ACCOUNT, ACCOUNT]),
        {"StringEquals": {"AWS:principalACCOUNT": [ACCOUNT]}},
        {"StringEquals": {"aws:PrincipalAccount": ACCOUNT, "aws:SourceVpc": "vpc-1"}},
        limited() | {"Bool": {"aws:SecureTransport": "true"}},
    ],
)
@pytest.mark.parametrize("open_statement", OPEN)
def test_a_condition_that_limits_to_the_own_account_is_compliant(
    open_statement: dict[str, Any], condition: dict[str, Any]
) -> None:
    assert judge(open_statement | {"Condition": condition}) == Compliant()


@pytest.mark.parametrize(
    "condition",
    [
        limited(value=OTHER),
        limited(value=[ACCOUNT, OTHER]),
        limited(value=[OTHER, ACCOUNT]),
        limited(value=[ACCOUNT, ""]),
        limited(value=[]),
        limited("StringLike", "*"),
        limited("StringLike", f"{ACCOUNT[:-1]}?"),
        limited("StringEqualsIfExists"),
        limited("StringLikeIfExists"),
        limited("StringNotEquals"),
        limited("StringNotLike"),
        limited("ForAllValues:StringEquals"),
        limited("ForAnyValue:StringEquals"),
        limited("StringEqualsIgnoreCase"),
        limited("ArnLike"),
        limited("Null", "false"),
        {"StringEquals": {"aws:PrincipalAccount": ACCOUNT, "AWS:PrincipalAccount": OTHER}},
        {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
        {"Bool": {"aws:SecureTransport": "true"}, "IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
        {"StringEquals": {"aws:SourceAccount": ACCOUNT}},
        {"StringEquals": {}},
        limited() | {"Bool": "true"},
        "text",
    ],
)
def test_any_other_condition_on_a_wildcard_could_not_evaluate(condition: Any) -> None:
    assert judge(statement(Condition=condition)) == NotEvaluated(Reason.TEMPLATE)


@pytest.mark.parametrize(
    "principal",
    [{"AWS": "*", "Service": "logging.s3.amazonaws.com"}, {"AWS": ["*", ""]}],
)
def test_own_account_condition_does_not_settle_other_principals(principal: Any) -> None:
    assert judge(statement(principal, Condition=limited())) == NotEvaluated(Reason.TEMPLATE)


def test_a_named_account_is_a_finding_whatever_the_condition() -> None:
    verdict = judge(statement({"AWS": OTHER}, Condition=limited()))

    assert verdict == Finding("statement 1: s3:PutBucketAcl")


def test_a_certain_finding_wins_over_a_statement_that_cannot_be_judged() -> None:
    verdict = judge(statement({"CanonicalUser": "abc"}), statement({"AWS": OTHER}))

    assert verdict == Finding("statement 2: s3:PutBucketAcl")


@pytest.mark.parametrize(
    "properties",
    [{}, {"PolicyDocument": None}, {"PolicyDocument": "{"}, {"PolicyDocument": {}}],
)
def test_without_a_readable_policy_could_not_evaluate(properties: dict[str, Any]) -> None:
    assert CONTROL.evaluate(properties, Own()) == NotEvaluated(Reason.TEMPLATE)  # type: ignore[arg-type]


def test_account_read_failing_propagates() -> None:
    class Unknown:
        def account_id(self) -> str:
            raise EvaluationError(Reason.CONFIG)

    with pytest.raises(EvaluationError):
        CONTROL.evaluate({"PolicyDocument": {"Statement": statement()}}, Unknown())  # type: ignore[arg-type]

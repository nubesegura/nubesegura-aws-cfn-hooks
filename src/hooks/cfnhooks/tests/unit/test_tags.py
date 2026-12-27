"""Which resources of a template lack a tag of the stack (requirements 4.2 to 4.5)."""

from typing import Any

import pytest

from cfnhooks.domain.result import EvaluationError
from cfnhooks.domain.tags import Judgment, Parameter, judge

KEY = "repo-name"
BUCKET = "AWS::S3::Bucket"
PSEUDO = {"AWS::Region": "us-west-2", "AWS::AccountId": "000000000000"}


def tags(value: object, key: str = KEY) -> list[dict[str, object]]:
    return [{"Key": key, "Value": value}]


def resource(value: object = None, kind: str = BUCKET, **extra: Any) -> dict[str, Any]:
    properties = {} if value is None else {"Tags": value}
    return {"Type": kind, "Properties": properties} | extra


def run(template: dict[str, Any], **parameters: Parameter) -> Judgment:
    return judge(template, parameters, PSEUDO, KEY)


def one(entry: dict[str, Any], **parameters: Parameter) -> Judgment:
    declared = {name: {"Type": "String"} for name in parameters}
    return run({"Parameters": declared, "Resources": {"A": entry}}, **parameters)


LACKS = Judgment(("A",), ())
HAS = Judgment((), ())
UNRESOLVED = Judgment((), ("A",))


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, LACKS),
        ([], LACKS),
        (tags("x"), HAS),
        ({KEY: "x"}, HAS),
        (tags(""), LACKS),
        (tags(None), LACKS),
        ({KEY: ""}, LACKS),
        (tags("x", "Repo-Name"), LACKS),
        (tags("x", "repo_name"), LACKS),
        ({"Ref": "AWS::NoValue"}, LACKS),
        ([{"Ref": "AWS::NoValue"}], LACKS),
        (tags({"Fn::Sub": "${AWS::StackName}"}), UNRESOLVED),
        (tags({"Ref": "Missing"}), UNRESOLVED),
        ({"Fn::If": ["c", tags("x"), []]}, UNRESOLVED),
        ([{"Fn::If": ["c", {}, {}]}], UNRESOLVED),
        ([{"Key": {"Fn::Sub": "k"}, "Value": "x"}], UNRESOLVED),
        ([{"Fn::If": ["c", {}, {}]}, *tags("x")], HAS),
    ],
)
def test_values_of_a_resource_tag(value: object, expected: Judgment) -> None:
    assert one(resource(value)) == expected


@pytest.mark.parametrize(
    ("parameter", "expected"),
    [
        (Parameter("x"), HAS),
        (Parameter(""), LACKS),
        (Parameter("****"), HAS),
    ],
)
def test_parameters_as_value_and_as_key(parameter: Parameter, expected: Judgment) -> None:
    assert one(resource(tags({"Ref": "P"})), P=parameter) == expected
    keyed = [{"Key": {"Ref": "K"}, "Value": "x"}]
    assert one(resource(keyed), K=Parameter(KEY)) == HAS


def test_no_echo_and_ssm_parameters() -> None:
    template = {
        "Parameters": {
            "Hidden": {"Type": "String", "NoEcho": True},
            "Stored": {"Type": "AWS::SSM::Parameter::Value<String>"},
        },
        "Resources": {
            "A": resource(tags({"Ref": "Hidden"})),
            "B": resource(tags({"Ref": "Stored"})),
        },
    }

    assert run(template, Hidden=Parameter(""), Stored=Parameter("name", "")).lacking == ("B",)
    assert run(template, Hidden=Parameter(""), Stored=Parameter("name")).unresolved == ("B",)


@pytest.mark.parametrize(
    ("kind", "lacks"),
    [
        ("AWS::S3::BucketPolicy", False),
        ("AWS::Budgets::Budget", False),
        ("AWS::CDK::Metadata", False),
        ("Custom::Thing", False),
        ("Vendor::Service::Thing", False),
        ("AWS::CloudFormation::Stack", True),
        ("AWS::Route53::HostedZone", True),
        # Not offered in us-east-2 and without a tag property.
        ("AWS::Lex::BotVersion", False),
    ],
)
def test_types_that_accept_no_tags_are_ignored(kind: str, lacks: bool) -> None:
    assert one(resource(kind=kind)) == (LACKS if lacks else HAS)


@pytest.mark.parametrize(
    ("kind", "properties"),
    [
        ("AWS::EFS::FileSystem", {"FileSystemTags": tags("x")}),
        ("AWS::Cognito::UserPool", {"UserPoolTags": {KEY: "x"}}),
        ("AWS::EC2::ClientVpnEndpoint", {"TagSpecifications": [{"Tags": tags("x")}]}),
        ("AWS::Lex::Bot", {"BotTags": tags("x")}),
        ("AWS::Lex::BotAlias", {"BotAliasTags": tags("x")}),
        ("AWS::CloudFront::AnycastIpList", {"Tags": {"Items": tags("x")}}),
    ],
)
def test_types_with_their_own_tag_property(kind: str, properties: dict[str, Any]) -> None:
    assert one({"Type": kind, "Properties": properties}) == HAS
    assert one({"Type": kind}) == LACKS


def equals(left: object, right: object) -> dict[str, object]:
    return {"Fn::Equals": [left, right]}


IS_PROD = equals({"Ref": "Env"}, "prod")
IMPORTED = equals({"Fn::ImportValue": "x"}, "y")


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        (IS_PROD, HAS),
        ({"Fn::Not": [IS_PROD]}, LACKS),
        ({"Fn::Or": [IS_PROD, {"Condition": "IsDev"}]}, LACKS),
        ({"Fn::And": [IMPORTED, IS_PROD]}, HAS),
        ({"Fn::And": [IMPORTED, {"Condition": "IsDev"}]}, UNRESOLVED),
        ({"Fn::Or": [IMPORTED, {"Condition": "IsDev"}]}, LACKS),
        (IMPORTED, UNRESOLVED),
        (equals({"Ref": "Hidden"}, "****"), UNRESOLVED),
        (equals({"Ref": "AWS::Region"}, "us-west-2"), LACKS),
        ({"Condition": "C"}, UNRESOLVED),
    ],
)
def test_conditions(condition: dict[str, Any], expected: Judgment) -> None:
    template = {
        "Parameters": {"Env": {"Type": "String"}, "Hidden": {"Type": "String", "NoEcho": "true"}},
        "Conditions": {"C": condition, "IsDev": equals({"Ref": "Env"}, "dev")},
        "Resources": {"A": resource(Condition="C")},
    }

    assert run(template, Env=Parameter("dev"), Hidden=Parameter("****")) == expected


@pytest.mark.parametrize(
    "template",
    [{}, {"Resources": []}, {"Resources": {"A": "text"}}, {"Resources": {"A": {}}}],
)
def test_template_of_a_wrong_shape(template: dict[str, Any]) -> None:
    with pytest.raises(EvaluationError):
        run(template)

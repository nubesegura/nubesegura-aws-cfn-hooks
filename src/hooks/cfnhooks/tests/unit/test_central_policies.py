"""Who the policies of templates/central.yaml let use the exceptions table and its key."""

from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from cfnlint.decode import cfn_yaml

ROOT = Path(__file__).parents[5]
RESOURCES: Any = cfn_yaml.load(str(ROOT / "templates/central.yaml"))["Resources"]
TABLE = RESOURCES["ExceptionsTable"]["Properties"]["ResourcePolicy"]["PolicyDocument"]["Statement"]
KEY = RESOURCES["DataKey"]["Properties"]["KeyPolicy"]["Statement"]

SHARED = "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/iamr-useast2-"
TRACKER = "arn:${AWS::Partition}:iam::${TrackerAccountId}:"
LOADER = f"{SHARED}cfnhooks-loader-org"
PORTAL = f"{SHARED}ctrlportal-register-org"
READER = f"{TRACKER}role/iamr-useast2-fndtrack-findings-org"
WRITER = f"{TRACKER}role/iamr-useast2-fndtrack-exceptions-org"


def listed(value: Any) -> list[str]:
    values = value if isinstance(value, list) else [value]
    return [item["Fn::Sub"] if isinstance(item, dict) else item for item in values]


def denied(principal: str, action: str) -> bool:
    for statement in (s for s in TABLE if s["Effect"] == "Deny"):
        patterns = listed(statement.get("Action", statement.get("NotAction")))
        if any(fnmatchcase(action, p) for p in patterns) != ("Action" in statement):
            continue
        condition = statement.get("Condition")
        if condition is None:
            return True
        ((operator, test),) = condition.items()
        matches = any(fnmatchcase(principal, p) for p in listed(test["aws:PrincipalArn"]))
        if matches != ("Not" in operator):
            return True
    return False


def test_only_the_loader_and_the_tracker_put_or_delete() -> None:
    others = [PORTAL, f"{SHARED}ctrlportal-exceptions-org", READER, f"{TRACKER}role/other"]
    for action in ("dynamodb:PutItem", "dynamodb:DeleteItem"):
        assert not denied(LOADER, action) and not denied(WRITER, action)
        assert all(denied(principal, action) for principal in others)
    assert denied(WRITER, "dynamodb:UpdateItem") and denied(WRITER, "dynamodb:BatchWriteItem")
    assert denied(PORTAL, "dynamodb:Scan") and denied(f"{TRACKER}role/other", "dynamodb:Scan")
    for reader in (LOADER, f"{SHARED}ctrlportal-exceptions-org", READER):
        assert not denied(reader, "dynamodb:Scan")
    assert not denied(WRITER, "dynamodb:GetItem")


def test_any_principal_is_allowed_only_within_the_organization() -> None:
    for statement in (*TABLE, *KEY):
        if statement["Effect"] == "Allow" and "*" in str(statement.get("Principal")):
            assert "aws:PrincipalOrgID" in str(statement.get("Condition"))


def test_the_tracker_account_is_allowed_only_through_its_two_roles() -> None:
    allowed = {
        s["Sid"]: (listed(s["Action"]), listed(s["Condition"]["ArnEquals"]["aws:PrincipalArn"]))
        for s in (*TABLE, *KEY)
        if "TrackerAccountId" in str(s.get("Principal"))
    }
    assert allowed == {
        "TrackerReads": (["dynamodb:Scan"], [READER]),
        "TrackerManages": (
            ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"],
            [WRITER],
        ),
        "TrackerUsesTheKey": (["kms:Decrypt"], [READER, WRITER]),
    }
    (key,) = (s for s in KEY if s["Sid"] == "TrackerUsesTheKey")
    assert listed(key["Condition"]["StringEquals"]["kms:ViaService"]) == [
        "dynamodb.${AWS::Region}.amazonaws.com"
    ]


def test_the_deployment_masks_the_tracker_account_before_passing_it() -> None:
    workflow = (ROOT / ".github/workflows/infra-deploy.yml").read_text(encoding="utf-8")
    mask = 'do mask "$line"; done <<<"$TRACKER_ACCOUNT_ID"'
    assert workflow.index(mask) < workflow.index('"TrackerAccountId=$TRACKER_ACCOUNT_ID"')

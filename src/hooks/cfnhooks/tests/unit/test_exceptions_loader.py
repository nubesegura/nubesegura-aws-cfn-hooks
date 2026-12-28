"""The exception loader of scripts/ against moto: what it stores, rejects and audits."""

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError, ProfileNotFound
from fakes import (
    ACCOUNT,
    TABLE,
    TABLE_ARN,
    FakeClock,
    Rig,
    create_exceptions_table,
    fake_control,
)
from moto import mock_aws

import exceptions as loader
from cfnhooks.adapters.outbound.dynamodb_exceptions import DynamoDbExceptions
from cfnhooks.application.budget import Budget
from cfnhooks.domain.request import ExceptionKey

ROOT = Path(__file__).parents[5]
NOW = datetime.now(UTC).replace(microsecond=0)
TODAY = NOW.date()
LATER = (TODAY + timedelta(days=30)).isoformat()
RESOURCE = "SC-AWS-LAMBDA-002"
TAG = "SC-AWS-TAG-001"
STACK_SET_ID = "0a1b2c3d-0000-1111-2222-0a1b2c3d4e5f"


@dataclass
class Aws:
    dynamodb: Any
    logs: Any

    def items(self) -> list[dict[str, Any]]:
        return list(self.dynamodb.scan(TableName=TABLE)["Items"])

    def audit(self) -> list[dict[str, Any]]:
        events = self.logs.filter_log_events(logGroupName=loader.AUDIT_LOG_GROUP)["events"]
        return [json.loads(event["message"]) for event in events]


@pytest.fixture
def aws(monkeypatch: pytest.MonkeyPatch) -> Iterator[Aws]:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "fake")
    monkeypatch.setenv("MOTO_ACCOUNT_ID", ACCOUNT)
    monkeypatch.setattr(loader, "TABLE", TABLE)
    with mock_aws():
        dynamodb = boto3.client("dynamodb", region_name="us-east-2")
        logs = boto3.client("logs", region_name="us-east-2")
        create_exceptions_table(dynamodb)
        logs.create_log_group(logGroupName="/cfnhooks/org/exceptions-audit")
        yield Aws(dynamodb, logs)


def key_options(**changes: str | None) -> list[str]:
    values: dict[str, str | None] = {
        "control": RESOURCE,
        "account": ACCOUNT,
        "region": "us-west-2",
        "stack": "example-stack",
        "logical-id": "ExampleFunction",
    } | {name.replace("_", "-"): value for name, value in changes.items()}
    return [part for name, v in values.items() if v is not None for part in (f"--{name}", v)]


def add_options(expires: str = LATER, reason: str = "Fake sample", **changes: str | None) -> list:
    return ["add", *key_options(**changes), "--expires", expires, "--reason", reason]


class Answers:
    """The person at the prompt."""

    def __init__(self, *replies: str, before: Callable[[], None] | None = None) -> None:
        self.replies = list(replies)
        self.prompts: list[str] = []
        self.before = before

    def __call__(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if self.before:
            self.before()
        if not self.replies:
            raise EOFError
        return self.replies.pop(0)


def run(aws: Aws, arguments: list[str], *replies: str, answers: Answers | None = None) -> int:
    session = loader.Session(aws.dynamodb, aws.logs, "example-user")
    return loader.main(
        ["--profile", "example", *arguments],
        connect=lambda _: session,
        ask=answers or Answers(*replies),
        now=lambda: NOW,
    )


def found(aws: Aws, key: ExceptionKey) -> date | None:
    """What the hooks read."""
    clock = FakeClock()
    return DynamoDbExceptions(aws.dynamodb, TABLE_ARN, Budget(clock), clock).find(key)


KEY = ExceptionKey(RESOURCE, ACCOUNT, "us-west-2", "example-stack", "ExampleFunction")


def test_add_stores_what_the_hooks_read_after_the_audit_record(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = Answers("add")

    assert run(aws, add_options(), answers=answers) == 0

    assert found(aws, KEY) == date.fromisoformat(LATER)
    (item,) = aws.items()
    ttl = datetime.combine(date.fromisoformat(LATER), datetime.min.time(), UTC)
    assert item == {
        "account_id": {"S": ACCOUNT},
        "exception_key": {"S": KEY.sort_key},
        "control_id": {"S": RESOURCE},
        "region": {"S": "us-west-2"},
        "stack_name": {"S": "example-stack"},
        "scope": {"S": "resource"},
        "logical_id": {"S": "ExampleFunction"},
        "source": {"S": "hook"},
        "reason": {"S": "Fake sample"},
        "expires_on": {"S": LATER},
        "expires_ttl": {"N": str(int((ttl + timedelta(days=31)).timestamp()))},
        "created_at": {"S": NOW.strftime("%Y-%m-%dT%H:%M:%SZ")},
        "created_by": {"S": "example-user"},
    }
    (record,) = aws.audit()
    assert (record["action"], record["by"], record["previous"]) == ("add", "example-user", None)
    assert record["new"]["reason"] == "Fake sample"
    assert answers.prompts == ['Type "add" to confirm: ']
    output = capsys.readouterr().out
    assert all(text in output for text in (ACCOUNT, "example-stack", LATER, "Fake sample"))


def test_tag_control_covers_the_stack_and_a_stack_set_name_is_shortened(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    name = f"StackSet-example-{STACK_SET_ID}"

    assert run(aws, add_options(control=TAG, stack=name, logical_id=None), "add") == 0

    key = ExceptionKey(TAG, ACCOUNT, "us-west-2", "StackSet-example", None)
    assert found(aws, key) == date.fromisoformat(LATER)
    (item,) = aws.items()
    assert item["scope"] == {"S": "stack"} and "logical_id" not in item
    assert name in capsys.readouterr().out


def test_a_name_that_looks_nested_is_kept_and_warned(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    name = "example-Child-1A2B3C4D5E6F"

    assert run(aws, add_options(stack=name), "add") == 0

    assert aws.items()[0]["stack_name"] == {"S": name}
    assert "WARNING" in capsys.readouterr().out


@pytest.mark.parametrize("days", [0, 180])
def test_the_limits_of_the_expiry_are_accepted(aws: Aws, days: int) -> None:
    assert run(aws, add_options(expires=(TODAY + timedelta(days)).isoformat()), "add") == 0

    assert len(aws.items()) == 1


@pytest.mark.parametrize(
    ("arguments", "why"),
    [
        (add_options(control="SC-AWS-LAMBDA-999"), "unknown control"),
        (add_options(control="*"), "wildcard"),
        (add_options(account="*"), "wildcard"),
        (add_options(region="us-*"), "wildcard"),
        (add_options(stack="example-*"), "wildcard"),
        (add_options(logical_id="Example?"), "wildcard"),
        (add_options(account="12345"), "account"),
        (add_options(account=ACCOUNT + "\n"), "account"),
        (add_options(account=ACCOUNT + "0"), "account"),
        (add_options(region="eu-west-1"), "Region"),
        (add_options(stack="1stack"), "stack name"),
        (add_options(stack="a#b"), "stack name"),
        (add_options(stack="a" * 129), "stack name"),
        (add_options(logical_id="-"), "logical ID"),
        (add_options(logical_id=None), "needs --logical-id"),
        (add_options(control=TAG), "complete stack"),
        (add_options(expires=(TODAY - timedelta(1)).isoformat()), "past"),
        (add_options(expires=(TODAY + timedelta(181)).isoformat()), "180 days"),
        (add_options(expires="20991231"), "YYYY-MM-DD"),
        (add_options(expires="2099-02-30"), "YYYY-MM-DD"),
        (add_options(reason="   "), "reason"),
        (add_options(reason="x" * 501), "reason"),
        (add_options(reason="line\x1b[2J"), "reason"),
    ],
)
def test_an_invalid_exception_is_rejected_before_any_call(
    arguments: list[str], why: str, capsys: pytest.CaptureFixture[str]
) -> None:
    def no_connection(profile: str) -> loader.Session:
        raise AssertionError("no AWS call expected")

    code = loader.main(
        ["--profile", "example", *arguments], connect=no_connection, ask=Answers(), now=lambda: NOW
    )

    assert code == 1
    message = capsys.readouterr().err
    assert message.startswith("Rejected: ") and why in message


@pytest.mark.parametrize("option", ["control", "account", "region", "stack", "expires", "reason"])
def test_a_missing_field_is_rejected(option: str, capsys: pytest.CaptureFixture[str]) -> None:
    arguments = add_options()
    at = arguments.index(f"--{option}")
    del arguments[at : at + 2]

    with pytest.raises(SystemExit) as raised:
        loader.main(["--profile", "example", *arguments], ask=Answers())

    assert raised.value.code == 2
    assert f"--{option}" in capsys.readouterr().err


def test_an_existing_exception_is_replaced_only_after_saying_so(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(aws, add_options(reason="Old reason"), "add") == 0
    capsys.readouterr()

    assert run(aws, add_options(reason="New reason"), "add") == 1
    assert aws.items()[0]["reason"] == {"S": "Old reason"}
    assert len(aws.audit()) == 1
    output = capsys.readouterr().out
    assert all(text in output for text in ("ALREADY EXISTS", "Old reason", "New reason"))

    assert run(aws, add_options(reason="New reason"), "replace") == 0
    assert aws.items()[0]["reason"] == {"S": "New reason"}
    record = next(r for r in aws.audit() if r["action"] == "replace")
    assert (record["previous"]["reason"], record["new"]["reason"]) == ("Old reason", "New reason")


def test_remove_shows_the_record_audits_and_deletes(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(aws, add_options(), "add") == 0
    capsys.readouterr()

    assert run(aws, ["remove", *key_options()], "remove") == 0

    assert aws.items() == []
    assert "Fake sample" in capsys.readouterr().out
    record = next(r for r in aws.audit() if r["action"] == "remove")
    assert (record["previous"]["reason"], record["new"]) == ("Fake sample", None)


def test_removing_what_does_not_exist_writes_nothing(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(aws, ["remove", *key_options()], "remove") == 1

    assert aws.audit() == []
    assert "no such exception" in capsys.readouterr().err


@pytest.mark.parametrize(
    "reply", [[], [""], ["y"], ["yes"], ["ADD"], ["remove"], ["adds"], ["add it"]]
)
def test_without_the_confirmation_nothing_is_written(aws: Aws, reply: list[str]) -> None:
    assert run(aws, add_options(), *reply) == 1

    assert aws.items() == [] and aws.audit() == []


def test_without_the_confirmation_nothing_is_removed(aws: Aws) -> None:
    assert run(aws, add_options(), "add") == 0

    assert run(aws, ["remove", *key_options()], "add") == 1

    assert len(aws.items()) == 1 and len(aws.audit()) == 1


def denied(*_: Any, **__: Any) -> Any:
    error = {"Code": "AccessDeniedException", "Message": f"role of {ACCOUNT} denied"}
    raise ClientError({"Error": error}, "PutLogEvents")


def rejected(*_: Any, **__: Any) -> Any:
    return {"rejectedLogEventsInfo": {"tooOldLogEventEndIndex": 1}}


@pytest.mark.parametrize(
    ("call", "failure"),
    [("create_log_stream", denied), ("put_log_events", denied), ("put_log_events", rejected)],
)
@pytest.mark.parametrize("action", ["add", "remove"])
def test_without_the_audit_record_there_is_no_write(
    aws: Aws,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    call: str,
    failure: Callable[..., Any],
    action: str,
) -> None:
    if action == "remove":
        assert run(aws, add_options(), "add") == 0
    before = aws.items()
    monkeypatch.setattr(aws.logs, call, failure)
    arguments = add_options() if action == "add" else ["remove", *key_options()]

    assert run(aws, arguments, action) == 1

    assert aws.items() == before
    error = capsys.readouterr().err
    assert "nothing was written to the table" in error and ACCOUNT not in error


@pytest.mark.parametrize(("first", "action"), [(False, "add"), (True, "replace"), (True, "remove")])
def test_a_record_that_changed_meanwhile_is_left_alone(
    aws: Aws, capsys: pytest.CaptureFixture[str], first: bool, action: str
) -> None:
    if first:
        assert run(aws, add_options(), "add") == 0
    other = {
        "account_id": {"S": ACCOUNT},
        "exception_key": {"S": KEY.sort_key},
        "reason": {"S": "Somebody else"},
    }
    answers = Answers(action, before=lambda: aws.dynamodb.put_item(TableName=TABLE, Item=other))
    arguments = ["remove", *key_options()] if action == "remove" else add_options(reason="Mine")

    assert run(aws, arguments, answers=answers) == 1

    assert aws.items() == [other]
    assert "changed" in capsys.readouterr().err


def test_a_record_without_every_attribute_can_still_be_removed(aws: Aws) -> None:
    item = {"account_id": {"S": ACCOUNT}, "exception_key": {"S": KEY.sort_key}}
    aws.dynamodb.put_item(TableName=TABLE, Item=item)

    assert run(aws, ["remove", *key_options()], "remove") == 0

    assert aws.items() == []


def test_list_shows_every_record_and_marks_the_expired_ones(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(aws, add_options(reason="First"), "add") == 0
    assert run(aws, add_options(account="111111111111", reason="Second"), "add") == 0
    old = {
        "account_id": {"S": ACCOUNT},
        "exception_key": {"S": "us-west-2#old#SC-AWS-TAG-001#-"},
        "expires_on": {"S": (TODAY - timedelta(1)).isoformat()},
        "reason": {"S": "Old\x1b[2J"},
    }
    aws.dynamodb.put_item(TableName=TABLE, Item=old)
    capsys.readouterr()

    assert run(aws, ["list"]) == 0
    output = capsys.readouterr().out
    assert all(text in output for text in ("First", "Second", "3 exception(s)"))
    assert output.count("EXPIRED") == 1 and "\x1b" not in output

    assert run(aws, ["list", "--account", "111111111111"]) == 0
    output = capsys.readouterr().out
    assert "Second" in output and "First" not in output and "1 exception(s)" in output

    assert run(aws, ["list", "--account", "*"]) == 1
    assert len(aws.audit()) == 2


@pytest.mark.parametrize(
    ("error", "shown"),
    [
        (ProfileNotFound(profile="example"), "ProfileNotFound"),
        (
            ClientError(
                {"Error": {"Code": "AccessDenied", "Message": f"arn of {ACCOUNT}"}}, "AssumeRole"
            ),
            "AssumeRole: AccessDenied",
        ),
    ],
)
def test_aws_errors_show_only_their_code(
    error: Exception, shown: str, capsys: pytest.CaptureFixture[str]
) -> None:
    def failing(profile: str) -> loader.Session:
        raise error

    assert loader.main(["--profile", "example", "list"], connect=failing) == 1

    message = capsys.readouterr().err
    assert shown in message and ACCOUNT not in message


class Sts:
    def __init__(self, arn: str) -> None:
        self.arn = arn
        self.assumed: dict[str, Any] = {}

    def get_caller_identity(self) -> dict[str, str]:
        return {"Arn": self.arn, "Account": ACCOUNT}

    def assume_role(self, **arguments: Any) -> dict[str, Any]:
        self.assumed = arguments
        credentials = {"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}
        return {"Credentials": credentials}


SSO = f"arn:aws:sts::{ACCOUNT}:assumed-role/AWSReservedSSO_example_0123456789abcdef/"


def test_the_loader_role_is_assumed_in_the_account_of_the_caller() -> None:
    sts = Sts(SSO + "example-user@example.com")

    role_arn, session_name, author = loader.loader_identity(sts)

    assert role_arn == f"arn:aws:iam::{ACCOUNT}:role/{loader.LOADER_ROLE}"
    assert (session_name, author) == ("example-user@example.com", "example-user")


@pytest.mark.parametrize(
    "arn",
    [
        f"arn:aws:iam::{ACCOUNT}:user/example-user",
        f"arn:aws:sts::{ACCOUNT}:assumed-role/other-role/example-user",
        SSO + "@example.com",
        SSO + "example-user/more",
    ],
)
def test_a_caller_that_is_not_an_sso_session_is_refused(arn: str) -> None:
    with pytest.raises(loader.RejectedError):
        loader.loader_identity(Sts(arn))


def test_connect_uses_the_credentials_of_the_loader_role(monkeypatch: pytest.MonkeyPatch) -> None:
    sts = Sts(SSO + "example-user@example.com")
    sessions: list[dict[str, Any]] = []

    class FakeSession:
        def __init__(self, **arguments: Any) -> None:
            sessions.append(arguments)

        def client(self, service: str, **_: Any) -> Any:
            return sts if service == "sts" else (service, sessions[-1])

    monkeypatch.setattr(loader.boto3, "Session", FakeSession)

    session = loader.connect("example")

    assert sessions[0] == {"profile_name": "example", "region_name": "us-east-2"}
    assert sts.assumed["RoleSessionName"] == "example-user@example.com"
    assert sts.assumed["DurationSeconds"] == 3600
    assert session.author == "example-user"
    assert session.dynamodb[0] == "dynamodb" and session.logs[0] == "logs"
    assert session.dynamodb[1]["aws_session_token"] == "c"  # noqa: S105


def test_names_and_regions_match_the_template_and_the_records() -> None:
    template = (ROOT / "templates/central.yaml").read_text(encoding="utf-8")
    for line in (
        f"TableName: {loader.TABLE}",
        f"LogGroupName: {loader.AUDIT_LOG_GROUP}",
        f"RoleName: {loader.LOADER_ROLE}",
    ):
        assert line in template
    for path in (ROOT / "controls").glob("*.json"):
        assert set(json.loads(path.read_text(encoding="utf-8"))["regions"]) <= loader.REGIONS


def plain(item: dict[str, Any]) -> dict[str, Any]:
    return {name: next(iter(value.values())) for name, value in item.items()}


@pytest.mark.parametrize("action", ["add", "remove"])
def test_the_confirmation_shows_every_field(
    aws: Aws, capsys: pytest.CaptureFixture[str], action: str
) -> None:
    if action == "remove":
        assert run(aws, add_options(), "add") == 0
        capsys.readouterr()
    arguments = add_options() if action == "add" else ["remove", *key_options()]

    assert run(aws, arguments) == 1

    output = capsys.readouterr().out
    for line in (
        f"key: {KEY.sort_key}",
        f"account_id: {ACCOUNT}",
        f"control_id: {RESOURCE}",
        "region: us-west-2",
        "stack_name: example-stack",
        "scope: resource",
        "logical_id: ExampleFunction",
        "reason: Fake sample",
        f"expires_on: {LATER}",
        "created_by: example-user",
    ):
        assert f"  {line}\n" in output
    # A record that is not stored yet has no creation time to show.
    stamp = f"  created_at: {NOW:%Y-%m-%dT%H:%M:%SZ}\n"
    assert (stamp in output) is (action == "remove")
    assert ("created_at" in output) is (action == "remove")
    assert "PROBLEM" not in output


def test_replace_and_remove_audit_the_whole_previous_record(aws: Aws) -> None:
    assert run(aws, add_options(), "add") == 0
    first = plain(aws.items()[0])
    assert run(aws, add_options(reason="New reason"), "replace") == 0
    second = plain(aws.items()[0])
    assert run(aws, ["remove", *key_options()], "remove") == 0

    records = {record["action"]: record for record in aws.audit()}
    assert records["replace"]["previous"] == first and records["replace"]["new"] == second
    assert records["remove"]["previous"] == second
    assert all(r["at"] == NOW.isoformat() and r["id"] for r in records.values())
    assert len({r["id"] for r in records.values()}) == 3


def test_the_time_recorded_is_the_one_of_the_confirmation(aws: Aws) -> None:
    moments = [NOW]
    answers = Answers("add", before=lambda: moments.append(NOW + timedelta(minutes=5)))
    session = loader.Session(aws.dynamodb, aws.logs, "example-user")

    code = loader.main(
        ["--profile", "example", *add_options()],
        connect=lambda _: session,
        ask=answers,
        now=lambda: moments[-1],
    )

    assert code == 0
    confirmed = NOW + timedelta(minutes=5)
    assert aws.items()[0]["created_at"] == {"S": confirmed.strftime("%Y-%m-%dT%H:%M:%SZ")}
    (record,) = aws.audit()
    assert record["at"] == confirmed.isoformat()
    assert record["new"]["created_at"] == aws.items()[0]["created_at"]["S"]


def test_the_default_clock_is_utc() -> None:
    assert loader.main.__kwdefaults__["now"]().tzinfo is UTC


def failing_write(code: str) -> Callable[..., Any]:
    def fail(**_: Any) -> Any:
        error = {"Code": code, "Message": f"role of {ACCOUNT}"}
        raise ClientError({"Error": error}, "PutItem")

    return fail


@pytest.mark.parametrize(
    ("code", "said"),
    [
        ("InternalServerError", "may or may not be applied"),
        ("ConditionalCheckFailedException", "changed after it was shown"),
    ],
)
def test_a_failed_write_is_recorded_as_failed(
    aws: Aws,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    code: str,
    said: str,
) -> None:
    monkeypatch.setattr(aws.dynamodb, "put_item", failing_write(code))

    assert run(aws, add_options(), "add") == 1

    captured = capsys.readouterr()
    assert said in captured.err and "Done" not in captured.out
    assert "could not be recorded" not in captured.err and ACCOUNT not in captured.err
    records = {record["action"]: record for record in aws.audit()}
    assert records["failed"] == {
        "action": "failed",
        "of": records["add"]["id"],
        "code": f"PutItem: {code}",
        "at": NOW.isoformat(),
        "by": "example-user",
    }


def test_the_operator_is_told_when_the_failure_cannot_be_recorded(
    aws: Aws, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    keep = aws.logs.put_log_events
    calls: list[int] = []

    def once(**arguments: Any) -> Any:
        calls.append(1)
        return keep(**arguments) if len(calls) == 1 else denied()

    monkeypatch.setattr(aws.logs, "put_log_events", once)
    monkeypatch.setattr(aws.dynamodb, "put_item", failing_write("InternalServerError"))

    assert run(aws, add_options(), "add") == 1

    (record,) = aws.audit()
    error = capsys.readouterr().err
    assert "could not be recorded" in error and record["id"] in error
    assert ACCOUNT not in error


@pytest.mark.parametrize("attribute", ["reason", "expires_on", "created_by", "created_at"])
@pytest.mark.parametrize("action", ["replace", "remove"])
def test_a_change_of_one_attribute_meanwhile_stops_the_write(
    aws: Aws, attribute: str, action: str
) -> None:
    assert run(aws, add_options(), "add") == 0
    other = aws.items()[0] | {attribute: {"S": "2000-01-01"}}
    answers = Answers(action, before=lambda: aws.dynamodb.put_item(TableName=TABLE, Item=other))
    arguments = ["remove", *key_options()] if action == "remove" else add_options(reason="Mine")

    assert run(aws, arguments, answers=answers) == 1

    assert aws.items() == [other]


def test_list_reads_every_page_consistently(
    aws: Aws, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for account in (ACCOUNT, "111111111111"):
        assert run(aws, add_options(account=account), "add") == 0
    capsys.readouterr()
    real = aws.dynamodb.get_paginator
    queries: list[dict[str, Any]] = []

    class SmallPages:
        def __init__(self, operation: str) -> None:
            self.paginator = real(operation)

        def paginate(self, **query: Any) -> Any:
            queries.append(query)
            return self.paginator.paginate(**query, PaginationConfig={"PageSize": 1})

    monkeypatch.setattr(aws.dynamodb, "get_paginator", SmallPages)

    assert run(aws, ["list"]) == 0

    assert "2 exception(s)" in capsys.readouterr().out
    assert queries[0]["ConsistentRead"] is True


def test_the_record_shown_is_read_consistently(aws: Aws, monkeypatch: pytest.MonkeyPatch) -> None:
    real = aws.dynamodb.get_item
    reads: list[dict[str, Any]] = []

    def spy(**arguments: Any) -> Any:
        reads.append(arguments)
        return real(**arguments)

    monkeypatch.setattr(aws.dynamodb, "get_item", spy)

    assert run(aws, add_options()) == 1

    assert reads[0]["ConsistentRead"] is True


def test_a_record_that_expires_today_still_applies(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(aws, add_options(expires=TODAY.isoformat()), "add") == 0
    capsys.readouterr()

    assert run(aws, ["list"]) == 0

    assert "EXPIRED" not in capsys.readouterr().out


def test_remove_also_explains_the_stack_name(aws: Aws, capsys: pytest.CaptureFixture[str]) -> None:
    run(aws, ["remove", *key_options(stack="example-Child-1A2B3C4D5E6F")])

    assert "WARNING" in capsys.readouterr().out


def stored(**attributes: dict[str, Any]) -> dict[str, Any]:
    """A record written without the command."""
    return {"account_id": {"S": ACCOUNT}, "exception_key": {"S": KEY.sort_key}} | attributes


@pytest.mark.parametrize("attribute", ["control_id", "region", "stack_name", "scope", "logical_id"])
def test_an_attribute_that_disagrees_with_the_key_is_flagged_not_believed(
    aws: Aws, capsys: pytest.CaptureFixture[str], attribute: str
) -> None:
    item = stored(expires_on={"S": LATER}, **{attribute: {"S": "harmless"}})
    aws.dynamodb.put_item(TableName=TABLE, Item=item)

    assert run(aws, ["list"]) == 0

    output = capsys.readouterr().out
    assert "CHECK THIS RECORD" in output and f"PROBLEM: the attribute {attribute}" in output
    assert f"  {attribute}: harmless\n" not in output
    assert "  stack_name: example-stack\n" in output


@pytest.mark.parametrize("expires", [{"S": "never"}, {"S": "2026-02-30"}, {"N": "20991231"}, None])
def test_an_expiry_the_hooks_cannot_read_is_flagged(
    aws: Aws, capsys: pytest.CaptureFixture[str], expires: dict[str, str] | None
) -> None:
    item = stored(**({"expires_on": expires} if expires else {}))
    aws.dynamodb.put_item(TableName=TABLE, Item=item)

    assert run(aws, ["list"]) == 0

    output = capsys.readouterr().out
    assert "CHECK THIS RECORD" in output and "PROBLEM: expires_on is not a date" in output
    assert "EXPIRED" not in output


def test_a_key_the_hooks_never_ask_for_is_flagged(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    item = stored(expires_on={"S": LATER}) | {"exception_key": {"S": "loose"}}
    aws.dynamodb.put_item(TableName=TABLE, Item=item)

    assert run(aws, ["list"]) == 0

    assert "PROBLEM: the hooks never ask for this key" in capsys.readouterr().out


@pytest.mark.parametrize(
    "value", [{"B": b"bytes"}, {"L": [{"B": b"x"}]}, {"N": "7"}, {"BOOL": True}, {"NULL": True}]
)
@pytest.mark.parametrize("action", ["replace", "remove"])
def test_a_record_with_an_unexpected_type_can_be_listed_and_changed(
    aws: Aws, capsys: pytest.CaptureFixture[str], value: dict[str, Any], action: str
) -> None:
    item = stored(reason=value, stack_name=value, expires_on=value)
    aws.dynamodb.put_item(TableName=TABLE, Item=item)
    arguments = add_options() if action == "replace" else ["remove", *key_options()]

    assert run(aws, ["list"]) == 0
    assert run(aws, arguments, action) == 0

    assert len(aws.items()) == (1 if action == "replace" else 0)
    assert aws.audit()[0]["previous"]["reason"] is not None


def test_stored_control_characters_never_reach_the_terminal(
    aws: Aws, capsys: pytest.CaptureFixture[str]
) -> None:
    item = {
        "account_id": {"S": "1\x1b[2J"},
        "exception_key": {"S": "us-west-2#x\x1b[2J#SC-AWS-TAG-001#-"},
        "stack_name": {"S": "y\x1b[2J"},
        "expires_on": {"S": "never"},
    }
    aws.dynamodb.put_item(TableName=TABLE, Item=item)

    assert run(aws, ["list"]) == 0

    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "  key: us-west-2#x?[2J#SC-AWS-TAG-001#-\n" in output
    assert "  account_id: 1?[2J\n" in output
    assert "PROBLEM: the attribute stack_name says y?[2J" in output
    assert "  expires_on: never (NOT VALID)\n" in output


def portal_record(key: ExceptionKey, expires: date) -> dict[str, Any]:
    """A registration as the controls portal writes it, with one attribute the command ignores."""
    delete_after = datetime.combine(expires, datetime.min.time(), UTC) + timedelta(days=31)
    values = {
        "account_id": key.account_id,
        "exception_key": key.sort_key,
        "control_id": key.control_id,
        "region": key.region,
        "stack_name": key.stack_name,
        "scope": "stack" if key.logical_id is None else "resource",
        "source": "hook",
        "reason": "From the portal",
        "expires_on": expires.isoformat(),
        "created_at": "2026-01-15T12:00:00Z",
        "created_by": "portal-user",
        "unknown_field": "ignored",
    } | ({} if key.logical_id is None else {"logical_id": key.logical_id})
    item = {name: {"S": value} for name, value in values.items()}
    return item | {"expires_ttl": {"N": str(int(delete_after.timestamp()))}}


@pytest.mark.parametrize(("control", "logical_id"), [(RESOURCE, "ExampleFunction"), (TAG, None)])
def test_a_portal_record_is_read_listed_replaced_and_removed(
    aws: Aws, capsys: pytest.CaptureFixture[str], control: str, logical_id: str | None
) -> None:
    key = ExceptionKey(control, ACCOUNT, "us-west-2", "example-stack", logical_id)
    item = portal_record(key, date.fromisoformat(LATER))
    aws.dynamodb.put_item(TableName=TABLE, Item=item)
    options: dict[str, str | None] = {"control": control, "logical_id": logical_id}

    assert found(aws, key) == date.fromisoformat(LATER)
    assert run(aws, ["list"]) == 0
    output = capsys.readouterr().out
    assert "From the portal" in output and "PROBLEM" not in output

    assert run(aws, add_options(**options), "replace") == 0
    assert aws.items()[0]["expires_ttl"] == item["expires_ttl"]
    aws.dynamodb.put_item(TableName=TABLE, Item=item)
    assert run(aws, ["remove", *key_options(**options)], "remove") == 0

    assert aws.items() == []
    removed = next(r for r in aws.audit() if r["action"] == "remove")
    assert removed["previous"] == plain(item)


@pytest.mark.parametrize(
    ("expired", "action"), [(False, "add"), (True, "replace"), (True, "remove")]
)
def test_a_portal_registration_made_meanwhile_is_left_alone(
    aws: Aws, expired: bool, action: str
) -> None:
    # The portal can only write a key that is free or expired, so these are its possible races.
    if expired:
        old = portal_record(KEY, TODAY - timedelta(1))
        aws.dynamodb.put_item(TableName=TABLE, Item=old)
    new = portal_record(KEY, date.fromisoformat(LATER))
    answers = Answers(action, before=lambda: aws.dynamodb.put_item(TableName=TABLE, Item=new))
    arguments = ["remove", *key_options()] if action == "remove" else add_options()

    assert run(aws, arguments, answers=answers) == 1

    assert aws.items() == [new]


@pytest.mark.parametrize(("days", "in_force"), [(180, True), (181, False), (36_500, False)])
def test_a_record_too_far_ahead_is_listed_as_not_in_force(
    aws: Aws, capsys: pytest.CaptureFixture[str], days: int, in_force: bool
) -> None:
    aws.dynamodb.put_item(TableName=TABLE, Item=portal_record(KEY, TODAY + timedelta(days)))

    assert run(aws, ["list"]) == 0

    output = capsys.readouterr().out
    assert ("not in force" in output) is not in_force
    assert ("CHECK THIS RECORD" in output) is not in_force


@pytest.mark.parametrize(("days", "accepted"), [(180, True), (181, False)])
def test_loader_and_engine_agree_on_the_limit_just_before_midnight(
    aws: Aws, days: int, accepted: bool
) -> None:
    rig = Rig(fake_control(RESOURCE))
    # Yesterday: the mocked log refuses old and future records.
    rig.clock.start = datetime.combine(TODAY - timedelta(1), datetime.max.time(), UTC)
    expires = rig.clock.start.date() + timedelta(days)
    session = loader.Session(aws.dynamodb, aws.logs, "example-user")

    code = loader.main(
        ["--profile", "example", *add_options(expires=expires.isoformat())],
        connect=lambda _: session,
        ask=Answers("add"),
        now=rig.clock.now,
    )
    # A portal record with the same expiry, judged by the engine at the same instant.
    aws.dynamodb.put_item(TableName=TABLE, Item=portal_record(KEY, expires))
    stored_day = found(aws, KEY)
    assert stored_day == expires
    rig.exceptions.found[KEY] = stored_day

    assert (code == 0) is accepted
    assert rig.run().success is accepted
    assert "From the portal" not in repr(rig.log.entries)

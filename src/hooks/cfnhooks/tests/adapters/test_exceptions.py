"""The exceptions table adapter against moto and simulated SDK errors."""

from collections.abc import Iterator
from dataclasses import replace
from datetime import date
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError, ReadTimeoutError
from fakes import ACCOUNT, TABLE_ARN, FakeClock, create_exceptions_table, put_exception
from moto import mock_aws

from cfnhooks.adapters.outbound.dynamodb_exceptions import DynamoDbExceptions
from cfnhooks.application.budget import Budget
from cfnhooks.domain.request import ExceptionKey
from cfnhooks.domain.result import EvaluationError, Reason

KEY = ExceptionKey("SC-AWS-TEST-001", ACCOUNT, "us-west-2", "example-stack", "ExampleFunction")
STACK_KEY = replace(KEY, logical_id=None)
SORT_KEY = "us-west-2#example-stack#SC-AWS-TEST-001#ExampleFunction"


@pytest.fixture
def table(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "fake")
    monkeypatch.setenv("MOTO_ACCOUNT_ID", ACCOUNT)
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-2")
        create_exceptions_table(client)
        yield client


def store(client: Any, table_arn: str = TABLE_ARN) -> DynamoDbExceptions:
    clock = FakeClock()
    return DynamoDbExceptions(client, table_arn, Budget(clock), clock)


def test_sort_key_of_a_resource_and_of_a_stack() -> None:
    assert KEY.sort_key == SORT_KEY
    assert STACK_KEY.sort_key == "us-west-2#example-stack#SC-AWS-TEST-001#-"


@pytest.mark.parametrize(
    "other",
    [
        replace(KEY, control_id="SC-AWS-TEST-002"),
        replace(KEY, account_id="111111111111"),
        replace(KEY, region="us-east-2"),
        replace(KEY, stack_name="example-stac"),
        replace(KEY, logical_id="Examplefunction"),
        STACK_KEY,
    ],
)
def test_only_the_exact_key_is_found(table: Any, other: ExceptionKey) -> None:
    put_exception(table, KEY, "2026-06-30")

    assert store(table).find(KEY) == date(2026, 6, 30)
    assert store(table).find(other) is None


def test_stack_exception_does_not_cover_a_resource_with_a_look_alike_id(table: Any) -> None:
    put_exception(table, STACK_KEY, "2026-06-30")

    assert store(table).find(STACK_KEY) == date(2026, 6, 30)
    assert store(table).find(replace(KEY, logical_id="-")) is None
    assert store(table).find(KEY) is None


@pytest.mark.parametrize(
    "attributes",
    [
        {},
        {"expires_on": {"N": "20260630"}},
        {"expires_on": {"S": "20260630"}},
        {"expires_on": {"S": "2026-02-30"}},
        {"expires_on": {"S": "2026-06-30T00:00:00Z"}},
    ],
)
def test_unreadable_record_is_an_error_and_not_an_exception(
    table: Any, attributes: dict[str, Any]
) -> None:
    item = {"account_id": {"S": ACCOUNT}, "exception_key": {"S": SORT_KEY}} | attributes
    table.put_item(TableName=TABLE_ARN.rsplit("/", 1)[1], Item=item)

    with pytest.raises(EvaluationError) as raised:
        store(table).find(KEY)

    assert raised.value.reason is Reason.EXCEPTIONS_TABLE


class Failing:
    def __init__(self, error: Exception) -> None:
        self.error = error
        self.calls = 0

    def get_item(self, **_: Any) -> Any:
        self.calls += 1
        raise self.error


@pytest.mark.parametrize(
    ("error", "code", "attempts"),
    [
        (
            ClientError({"Error": {"Code": "AccessDeniedException"}}, "GetItem"),
            "AccessDeniedException",
            1,
        ),
        (ReadTimeoutError(endpoint_url="x"), "ReadTimeoutError", 3),
    ],
)
def test_silent_or_denying_table_raises(error: Exception, code: str, attempts: int) -> None:
    client = Failing(error)

    with pytest.raises(EvaluationError) as raised:
        store(client).find(KEY)

    assert (raised.value.aws_code, client.calls) == (code, attempts)


def test_table_value_that_is_not_valid_raises_without_a_call() -> None:
    client = Failing(RuntimeError("no call expected"))

    with pytest.raises(EvaluationError):
        store(client, "").find(KEY)

    assert not client.calls

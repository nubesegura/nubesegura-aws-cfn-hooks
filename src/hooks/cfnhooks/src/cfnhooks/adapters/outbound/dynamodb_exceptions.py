"""Exceptions table. One exact read per finding; a record that cannot be read is an error."""

import re
from collections.abc import Mapping
from datetime import date
from typing import Any

from cfnhooks.adapters.outbound.retry import call_with_retry
from cfnhooks.application.budget import Budget
from cfnhooks.application.ports.ports import Clock
from cfnhooks.domain import safe
from cfnhooks.domain.request import ExceptionKey
from cfnhooks.domain.result import EvaluationError, Reason

_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def _expiry_day(item: Mapping[str, Any]) -> date:
    value = item.get("expires_on", {}).get("S", "")
    try:
        if _DAY.fullmatch(value):
            return date.fromisoformat(value)
    except ValueError:
        pass
    raise EvaluationError(Reason.EXCEPTIONS_TABLE)


class DynamoDbExceptions:
    def __init__(self, dynamodb: Any, table_arn: str, budget: Budget, clock: Clock) -> None:
        self._dynamodb = dynamodb
        self._table_arn = table_arn
        self._budget = budget
        self._clock = clock

    def find(self, key: ExceptionKey) -> date | None:
        # Any other value, such as "-", could read the record of a complete stack.
        if key.logical_id is not None and not safe.LOGICAL_ID.fullmatch(key.logical_id):
            return None
        if not self._table_arn:
            raise EvaluationError(Reason.EXCEPTIONS_TABLE)
        response = call_with_retry(
            lambda: self._dynamodb.get_item(
                TableName=self._table_arn,
                Key={"account_id": {"S": key.account_id}, "exception_key": {"S": key.sort_key}},
            ),
            self._budget,
            self._clock,
        )
        item = response.get("Item")
        return None if item is None else _expiry_day(item)

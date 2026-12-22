"""The only retry loop. SDK clients are limited to one attempt."""

import random
from collections.abc import Callable

from botocore.exceptions import BotoCoreError, ClientError

from cfnhooks.application.budget import Budget
from cfnhooks.application.ports.ports import Clock
from cfnhooks.domain.result import EvaluationError, Reason

_ATTEMPTS = 3
_THROTTLING = frozenset(
    {"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException"}
)
_DENIED = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError"}
)


def _classify(error: ClientError) -> tuple[Reason, str, bool]:
    code = str(error.response.get("Error", {}).get("Code", ""))
    if code in _THROTTLING:
        return Reason.THROTTLED, code, True
    if code in _DENIED:
        return Reason.ACCESS_DENIED, code, False
    status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
    return Reason.AWS_ERROR, code, status >= 500


def call_with_retry[T](operation: Callable[[], T], budget: Budget, clock: Clock) -> T:
    attempt = 0
    while True:
        if not budget.may_read():
            raise EvaluationError(Reason.DEADLINE)
        attempt += 1
        try:
            return operation()
        except ClientError as error:
            reason, code, retryable = _classify(error)
        except BotoCoreError as error:
            reason, code, retryable = Reason.AWS_ERROR, type(error).__name__, True
        if not retryable or attempt >= _ATTEMPTS:
            raise EvaluationError(reason, code)
        if not budget.may_read():
            # No further attempt may start, so the wait would only delay the emails.
            raise EvaluationError(Reason.DEADLINE)
        clock.sleep(random.uniform(0.1, 0.5) * attempt)  # noqa: S311 - jitter, not a secret

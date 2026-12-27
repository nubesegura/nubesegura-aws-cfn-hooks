"""Reads the event of a Lambda hook and builds its answer."""

import json
from collections.abc import Mapping
from typing import Any

from cfnhooks.application.use_cases.evaluate import Answer, Engine
from cfnhooks.domain.modes import Target, parse_hook
from cfnhooks.domain.request import Request
from cfnhooks.domain.stack_name import name_from_id

_LAST_RESORT = Answer(False, "COULD NOT EVALUATE engine: INTERNAL")


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _properties(value: object) -> Mapping[str, Any] | None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    return value if isinstance(value, Mapping) else None


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def to_request(event: object, function_arn: str) -> Request:
    """Account and Region come from the function itself; the event only has to agree."""
    data = _mapping(event)
    request = _mapping(data.get("requestData"))
    stack_id = _text(data.get("stackId"))
    hook = parse_hook(data.get("hookTypeName"))
    arn = function_arn.split(":")
    region, account = (arn[3], arn[4]) if len(arn) > 4 else ("", "")
    stack_arn = stack_id.split(":")
    identity_ok = (
        bool(account)
        and data.get("awsAccountId") == account
        and stack_arn[3:5] == [region, account]
    )
    resource_type = _text(request.get("targetType"))
    is_stack = resource_type == Target.STACK
    attempt = _mapping(data.get("requestContext")).get("invocation")
    return Request(
        account_id=account,
        region=region,
        identity_ok=identity_ok,
        hook=hook,
        stack_id=stack_id,
        stack_name=name_from_id(stack_id),
        logical_id=None if is_stack else _text(request.get("targetLogicalId")),
        resource_type=resource_type,
        properties=_properties(_mapping(request.get("targetModel")).get("resourceProperties")),
        attempt=attempt if isinstance(attempt, int) else 1,
        template_url=_text(request.get("payload")),
    )


def _response(event: object, answer: Answer) -> dict[str, str]:
    response = {
        "hookStatus": "SUCCESS" if answer.success else "FAILED",
        "message": answer.message,
        "clientRequestToken": _text(_mapping(event).get("clientRequestToken")),
    }
    if not answer.success:
        response["errorCode"] = "NonCompliant"
    return response


def handle(engine: Engine, event: object, function_arn: str) -> dict[str, str]:
    """Evaluate and always answer, so that CloudFormation never sees a raw error."""
    request: Request | None = None
    try:
        request = to_request(event, function_arn)
        answer = engine.evaluate(request)
    except Exception as error:
        try:
            answer = engine.internal_error(request, type(error).__name__)
        except Exception:
            answer = _LAST_RESORT
    return _response(event, answer)

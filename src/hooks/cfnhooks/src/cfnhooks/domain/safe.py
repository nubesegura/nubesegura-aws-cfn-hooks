"""Checks for values that come from whoever deploys, before they are shown anywhere."""

import re

NOT_SHOWN = "not shown"
_LIMIT = 128
STACK_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,127}")
LOGICAL_ID = re.compile(r"[A-Za-z0-9]{1,255}")
RESOURCE_TYPE = re.compile(r"STACK|[A-Za-z0-9]{1,64}(::[A-Za-z0-9]{1,64}){1,3}")
ACCOUNT_ID = re.compile(r"[0-9]{12}")
REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]")
AWS_CODE = re.compile(r"[A-Za-z0-9.]{1,64}")


def shown(value: object, pattern: re.Pattern[str], limit: int = _LIMIT) -> str:
    """Return the value when it matches the whole pattern, cut to a printable length."""
    if isinstance(value, str) and pattern.fullmatch(value) and value.isprintable():
        return value[:limit]
    return NOT_SHOWN

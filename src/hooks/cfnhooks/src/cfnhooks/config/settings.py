"""Reads the environment variables of the function. It never raises and never logs them."""

import json
import re
from collections.abc import Mapping

from cfnhooks.application.settings import Settings
from cfnhooks.domain.modes import Env, Mode

_TOPIC = re.compile(r"arn:aws[a-z-]*:sns:([a-z0-9-]+):[0-9]{12}:[A-Za-z0-9_-]{1,256}")
_TABLE = re.compile(r"arn:aws[a-z-]*:dynamodb:([a-z0-9-]+):[0-9]{12}:table/[A-Za-z0-9_.-]{3,255}")
_PARAMETER = re.compile(r"/[A-Za-z0-9_./-]{1,1000}")
_PORTAL = re.compile(r"https://[A-Za-z0-9._~/:-]+")


def _modes(text: str) -> dict[str, Mode] | None:
    try:
        values = json.loads(text)
        return {str(control): Mode(mode) for control, mode in values.items()}
    except ValueError, TypeError, AttributeError:
        return None


def read_settings(environ: Mapping[str, str]) -> Settings:
    env = environ.get("ENV_TYPE", "")
    portal = environ.get("PORTAL_URL", "")
    return Settings(
        env=Env(env) if env in Env else None,
        modes=_modes(environ.get("MODES", "")),
        portal_url=portal if _PORTAL.fullmatch(portal) else "",
    )


def topic(environ: Mapping[str, str]) -> tuple[str, str]:
    """Return the topic ARN and its Region, both empty when the value is not valid."""
    arn = environ.get("FINDINGS_TOPIC_ARN", "")
    match = _TOPIC.fullmatch(arn)
    return (arn, match.group(1)) if match else ("", "")


def exceptions_table(environ: Mapping[str, str]) -> tuple[str, str]:
    """Return the table ARN and its Region, both empty when the value is not valid."""
    arn = environ.get("EXCEPTIONS_TABLE_ARN", "")
    match = _TABLE.fullmatch(arn)
    return (arn, match.group(1)) if match else ("", "")


def web_acl_parameter(environ: Mapping[str, str]) -> str:
    """Return the name of the parameter, empty when the value is not valid."""
    name = environ.get("WEB_ACL_PARAMETER", "")
    return name if _PARAMETER.fullmatch(name) else ""

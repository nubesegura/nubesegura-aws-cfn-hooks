"""Reads the template of the operation: from the presigned address, or processed when it
has a transform. The address and the template can hold secrets: errors carry codes only."""

import json
import re
from collections.abc import Callable, Mapping
from http.client import HTTPSConnection
from typing import Any
from urllib.parse import urlsplit

import yaml

from cfnhooks.adapters.outbound.retry import call_with_retry
from cfnhooks.application.budget import Budget
from cfnhooks.application.ports.ports import Clock
from cfnhooks.domain.result import EvaluationError, Reason

MAX_BYTES = 5 * 1024 * 1024
# The pure-Python YAML parser costs up to 12 seconds per MB on one full core (flow lists), and
# Lambda at 512 MB gives a fraction of one. At this size it took 1.6 s on that core. JSON is not
# limited. To be measured in Lambda.
MAX_YAML_BYTES = 150_000
_CONNECT_SECONDS = 1
_READ_SECONDS = 2
_CHUNK = 65536
_S3_HOST = re.compile(
    r"(?:[a-z0-9][a-z0-9.-]*\.)?"
    r"s3(?:-accelerate|-fips|-[a-z]{2}(?:-[a-z]+)+-[0-9])?"
    r"(?:\.dualstack)?(?:\.[a-z]{2}(?:-[a-z]+)+-[0-9])?\.amazonaws\.com"
)
_PRINTABLE = re.compile(r"[!-~]+")


def _unreadable() -> EvaluationError:
    return EvaluationError(Reason.TEMPLATE)


def fetch_s3(url: str, budget: Budget) -> bytes:
    """One GET over https from Amazon S3. Redirects are not followed."""
    if not budget.may_read():
        raise EvaluationError(Reason.DEADLINE)
    try:
        parts = urlsplit(url)
        host = parts.netloc
        if not (_PRINTABLE.fullmatch(url) and parts.scheme == "https" and _S3_HOST.fullmatch(host)):
            raise _unreadable()
        connection = HTTPSConnection(host, timeout=_CONNECT_SECONDS)
        try:
            connection.connect()
            connection.sock.settimeout(_READ_SECONDS)
            connection.request("GET", f"{parts.path}?{parts.query}")
            response = connection.getresponse()
            if response.status != 200:
                raise _unreadable()
            body = bytearray()
            while chunk := response.read1(_CHUNK):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise _unreadable()
                if not budget.may_read():
                    raise EvaluationError(Reason.DEADLINE)
            return bytes(body)
        finally:
            connection.close()
    except EvaluationError:
        raise
    except Exception:
        # The text of the error could quote the address and its signature.
        raise _unreadable() from None


class _TemplateLoader(yaml.SafeLoader):  # type: ignore[misc]
    """CloudFormation YAML: short intrinsic tags, scalars as written and no aliases."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise _unreadable()
        return super().compose_node(parent, index)


def _intrinsic(loader: Any, suffix: str, node: Any) -> dict[str, Any]:
    if isinstance(node, yaml.ScalarNode):
        value: Any = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    name = suffix if suffix in ("Ref", "Condition") else f"Fn::{suffix}"
    return {name: value}


_TemplateLoader.add_multi_constructor("!", _intrinsic)
for _tag in ("bool", "int", "float", "timestamp"):
    _TemplateLoader.add_constructor(
        f"tag:yaml.org,2002:{_tag}", lambda loader, node: loader.construct_scalar(node)
    )


def parse_template(body: object) -> Mapping[str, Any]:
    """Accept a JSON or YAML text, or a template already decoded."""
    try:
        if isinstance(body, str):
            try:
                # Numbers keep their text: Fn::Equals compares "1.50" with a parameter.
                body = json.loads(body, parse_int=str, parse_float=str)
            except ValueError:
                if len(body.encode()) > MAX_YAML_BYTES:
                    raise _unreadable() from None
                body = yaml.load(body, Loader=_TemplateLoader)  # noqa: S506 - a SafeLoader
    except Exception:
        # The YAML library quotes lines of the template in its errors.
        raise _unreadable() from None
    if not isinstance(body, Mapping):
        raise _unreadable()
    return body


def _has_transform(template: Mapping[str, Any]) -> bool:
    if "Transform" in template:
        return True
    pending: list[object] = [template]
    while pending:
        node = pending.pop()
        if isinstance(node, Mapping):
            if "Fn::Transform" in node:
                return True
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return False


class TemplateReader:
    def __init__(
        self,
        cloudformation: Any,
        budget: Budget,
        clock: Clock,
        fetch: Callable[[str, Budget], bytes] = fetch_s3,
    ) -> None:
        self._cloudformation = cloudformation
        self._budget = budget
        self._clock = clock
        self._fetch = fetch

    def read(self, stack_id: str, url: str) -> Mapping[str, Any]:
        content = self._fetch(url, self._budget)
        try:
            original = json.loads(content, parse_int=str, parse_float=str)["template"]
        except Exception:
            raise _unreadable() from None
        template = self._parse(original)
        if not _has_transform(template):
            return template
        response = call_with_retry(
            lambda: self._cloudformation.get_template(
                StackName=stack_id, TemplateStage="Processed"
            ),
            self._budget,
            self._clock,
        )
        return self._parse(response.get("TemplateBody"))

    def _parse(self, body: object) -> Mapping[str, Any]:
        template = parse_template(body)
        # A slow parse must still leave time for the error email.
        if not self._budget.may_read():
            raise EvaluationError(Reason.DEADLINE)
        return template

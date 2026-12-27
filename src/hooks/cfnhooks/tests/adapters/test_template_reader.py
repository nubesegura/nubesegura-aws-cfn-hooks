"""Template of the operation: the presigned address, the two formats and the processed template."""

import json
from typing import Any, ClassVar

import pytest
from fakes import STACK_ID, FakeClock

from cfnhooks.adapters.outbound import template_reader
from cfnhooks.adapters.outbound.template_reader import (
    MAX_BYTES,
    TemplateReader,
    fetch_s3,
)
from cfnhooks.application.budget import Budget
from cfnhooks.domain.result import EvaluationError, Reason

URL = "https://example-bucket.s3.us-west-2.amazonaws.com/key?X-Amz-Signature=fake"
YAML = """
AWSTemplateFormatVersion: 2010-09-09
Conditions:
  IsProd: !Equals [!Ref Env, true]
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Condition: IsProd
    Properties:
      Tags:
        - {Key: repo-name, Value: !Sub x}
        - {Key: other, Value: !GetAtt Role.Arn}
"""


def reader(payload: object, cloudformation: Any = None) -> TemplateReader:
    clock = FakeClock()
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return TemplateReader(cloudformation, Budget(clock), clock, lambda url, budget: body)


def read(template: object, cloudformation: Any = None) -> Any:
    return reader({"template": template}, cloudformation).read(STACK_ID, URL)


def test_yaml_with_short_tags_keeps_scalars_as_text() -> None:
    template = read(YAML)

    assert template["AWSTemplateFormatVersion"] == "2010-09-09"
    assert template["Conditions"]["IsProd"] == {"Fn::Equals": [{"Ref": "Env"}, "true"]}
    values = [tag["Value"] for tag in template["Resources"]["Bucket"]["Properties"]["Tags"]]
    assert values == [{"Fn::Sub": "x"}, {"Fn::GetAtt": "Role.Arn"}]


@pytest.mark.parametrize("template", [{"Resources": {}}, '{"Resources": {}}', "Resources: {}"])
def test_json_and_yaml_templates(template: object) -> None:
    assert read(template) == {"Resources": {}}


@pytest.mark.parametrize(
    "template",
    [
        "a: &x [1]\nb: *x",
        "a: &x {k: v}\nb: {<<: *x}",
        "[" * 100_000,
        "a: : :",
        "- a list",
        "",
        None,
    ],
)
def test_templates_that_are_not_readable(template: object) -> None:
    with pytest.raises(EvaluationError) as raised:
        read(template)

    assert raised.value.reason is Reason.TEMPLATE


def test_numbers_keep_their_text() -> None:
    body = b'{"template": {"Resources": {}, "a": 1.50, "b": "{}"}}'

    assert reader(body).read(STACK_ID, URL)["a"] == "1.50"
    assert read('{"Resources": {}, "a": 1.50, "b": 7}') == {"Resources": {}, "a": "1.50", "b": "7"}


def test_yaml_over_the_limit_is_not_parsed_and_json_of_1_mb_is() -> None:
    # Written here, not imported: raising the limit needs a measurement in Lambda and this line.
    padding = "x" * 150_000
    assert read("Resources: {}\n#" + padding[:-20])

    with pytest.raises(EvaluationError) as raised:
        read("Resources: {}\n#" + padding)

    assert raised.value.reason is Reason.TEMPLATE
    assert read(json.dumps({"Resources": {}, "Metadata": "x" * 1_000_000}))


def test_a_parse_that_ends_late_says_deadline() -> None:
    clock = FakeClock()

    def fetch(url: str, budget: Budget) -> bytes:
        clock.seconds = 15.0
        return json.dumps({"template": "Resources: {}"}).encode()

    with pytest.raises(EvaluationError) as raised:
        TemplateReader(None, Budget(clock), clock, fetch).read(STACK_ID, URL)

    assert raised.value.reason is Reason.DEADLINE


@pytest.mark.parametrize("payload", [b"not json", b"[]", b"{}"])
def test_payloads_that_are_not_readable(payload: bytes) -> None:
    with pytest.raises(EvaluationError):
        reader(payload).read(STACK_ID, URL)


class CloudFormation:
    def __init__(self, body: object) -> None:
        self.body = body
        self.calls: list[dict[str, str]] = []

    def get_template(self, **arguments: str) -> dict[str, object]:
        self.calls.append(arguments)
        return {"TemplateBody": self.body}


@pytest.mark.parametrize(
    "original",
    [
        "Transform: AWS::Serverless-2016-10-31\nResources: {}",
        {"Resources": {"A": {"Fn::Transform": {"Name": "x"}}}},
    ],
)
@pytest.mark.parametrize("processed", ["Resources: {B: {}}", {"Resources": {"B": {}}}])
def test_template_with_transform_is_read_processed(original: object, processed: object) -> None:
    cloudformation = CloudFormation(processed)

    assert read(original, cloudformation) == {"Resources": {"B": {}}}
    assert cloudformation.calls == [{"StackName": STACK_ID, "TemplateStage": "Processed"}]


class Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self.body = body

    def read1(self, size: int) -> bytes:
        chunk, self.body = self.body[:size], self.body[size:]
        return chunk


class Connection:
    made: ClassVar[list[Connection]] = []
    status = 200
    body = b"content"

    def __init__(self, host: str, **_: object) -> None:
        self.host = host
        self.paths: list[str] = []
        self.timeouts: list[float] = []
        self.sock = self
        Connection.made.append(self)

    def connect(self) -> None:
        pass

    def settimeout(self, seconds: float) -> None:
        self.timeouts.append(seconds)

    def request(self, method: str, path: str) -> None:
        self.paths.append(path)

    def getresponse(self) -> Response:
        return Response(self.status, self.body)

    def close(self) -> None:
        pass


@pytest.fixture
def connection(monkeypatch: pytest.MonkeyPatch) -> type[Connection]:
    Connection.made, Connection.status, Connection.body = [], 200, b"content"
    monkeypatch.setattr(template_reader, "HTTPSConnection", Connection)
    return Connection


def budget() -> Budget:
    return Budget(FakeClock())


@pytest.mark.parametrize(
    "host",
    [
        "s3.amazonaws.com",
        "example.bucket.s3.amazonaws.com",
        "s3.us-west-2.amazonaws.com",
        "example.s3.dualstack.us-west-2.amazonaws.com",
        "example.s3-us-west-2.amazonaws.com",
    ],
)
def test_amazon_s3_addresses_are_read(connection: type[Connection], host: str) -> None:
    assert fetch_s3(f"https://{host}/a/b?c=d", budget()) == b"content"
    assert (connection.made[0].host, connection.made[0].paths) == (host, ["/a/b?c=d"])
    assert connection.made[0].timeouts == [2]


@pytest.mark.parametrize(
    "url",
    [
        URL.replace("https", "http"),
        "https://example.invalid/x",
        "https://s3.amazonaws.com.example.invalid/x",
        "https://example.execute-api.us-west-2.amazonaws.com/x",
        "https://user" + "@s3.amazonaws.com/x",
        "https://s3.amazonaws.com:8443/x",
        "https://s3.amazonaws.com/x y",
        "https://[/x",
        "",
    ],
)
def test_other_addresses_are_not_opened(connection: type[Connection], url: str) -> None:
    with pytest.raises(EvaluationError):
        fetch_s3(url, budget())

    assert not connection.made


@pytest.mark.parametrize(
    ("status", "body"), [(302, b""), (403, b"x"), (200, b"x" * (MAX_BYTES + 1))]
)
def test_redirects_errors_and_large_files_are_refused(
    connection: type[Connection], status: int, body: bytes
) -> None:
    connection.status, connection.body = status, body

    with pytest.raises(EvaluationError) as raised:
        fetch_s3(URL, budget())

    assert raised.value.reason is Reason.TEMPLATE and len(connection.made) == 1


def test_no_download_after_second_15(connection: type[Connection]) -> None:
    clock = FakeClock()
    late = Budget(clock)
    clock.seconds = 15.0

    with pytest.raises(EvaluationError) as raised:
        fetch_s3(URL, late)

    assert raised.value.reason is Reason.DEADLINE and not connection.made


def test_a_network_error_never_carries_the_address(
    connection: type[Connection], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(self: Connection) -> None:
        raise OSError(f"cannot reach {URL}")

    monkeypatch.setattr(Connection, "connect", refuse)

    with pytest.raises(EvaluationError) as raised:
        fetch_s3(URL, budget())

    assert raised.value.reason is Reason.TEMPLATE and raised.value.__suppress_context__


def test_a_slow_download_is_cut(
    connection: type[Connection], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = FakeClock()
    reads: list[int] = []

    def read1(self: Response, size: int) -> bytes:
        reads.append(size)
        clock.seconds += 6.0
        return b"x" if len(reads) < 10 else b""

    monkeypatch.setattr(Response, "read1", read1)

    with pytest.raises(EvaluationError) as raised:
        fetch_s3(URL, Budget(clock))

    assert raised.value.reason is Reason.DEADLINE and len(reads) == 3

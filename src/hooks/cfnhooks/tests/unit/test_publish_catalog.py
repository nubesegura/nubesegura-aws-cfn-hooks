"""scripts/publish_catalog.py: the catalog sent to the portal and what the public log may hold."""

import io
import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError, ReadTimeoutError
from botocore.response import StreamingBody
from botocore.stub import Stubber

import check_catalog
import publish_catalog

RECORDS = Path(__file__).parents[5] / "controls"
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
PARAMETERS = [
    "ModeS3005", "ModeRds003", "ModeLambda002", "ModeEks002", "ModeEks003",
    "ModeCloudfront002", "ModeCloudfront003", "ModeTag001", "ModeTag002",
]  # fmt: skip
TEMPLATE = RECORDS.parent / "templates" / "member.yaml"
# Literal on purpose: a wrong name would read as "no prod StackSet".
STACK_SET = {
    "StackSetName": "stks-useast2-accounts-addon-cfnhooks-prod-org",
    "CallAs": "DELEGATED_ADMIN",
}
SENTINEL = "SENTINEL-mode-value"
PRIVATE = "arn:aws:lambda:us-east-2:000000000000:function:private"


def accepted(records: int = 9, left_out: int = 0) -> dict[str, Any]:
    return {
        "status": "published",
        "kind": "catalog",
        "source": "hook",
        "records": records,
        "records_left_out": left_out,
        "warnings": [PRIVATE],
    }


class Portal:
    def __init__(self, answer: object, **response: Any) -> None:
        """An exception as the answer is raised by the invocation."""
        self._error = answer if isinstance(answer, Exception) else None
        answer = None if self._error else answer
        self.calls: list[dict[str, Any]] = []
        self._body = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
        self._response = {"StatusCode": 200, **response}

    def invoke(self, **request: Any) -> dict[str, Any]:
        self.calls.append(request)
        if self._error:
            raise self._error
        body = StreamingBody(io.BytesIO(self._body), len(self._body))
        return {**self._response, "Payload": body}

    def envelope(self) -> dict[str, Any]:
        event = json.loads(self.calls[0]["Payload"])
        assert set(event) == {"kind", "document"}
        assert event["kind"] == "catalog"
        document: dict[str, Any] = event["document"]
        return document


def stack_set(
    modes: dict[str, str] | None,
    instances: tuple[str, ...] = ("CURRENT", "CURRENT"),
    error: str = "StackSetNotFoundException",
    status: str = "ACTIVE",
) -> Any:
    """CloudFormation client that answers with these prod parameters, or with the error."""
    client = boto3.client(
        "cloudformation",
        region_name="us-east-2",
        aws_access_key_id="fake",
        aws_secret_access_key="fake",  # noqa: S106
    )
    stubber = Stubber(client)
    if modes is None:
        stubber.add_client_error(
            "describe_stack_set", error, PRIVATE, 400, expected_params=STACK_SET
        )
    else:
        parameters = [{"ParameterKey": k, "ParameterValue": v} for k, v in modes.items()]
        stubber.add_response(
            "describe_stack_set",
            {"StackSet": {"Status": status, "Parameters": parameters}},
            STACK_SET,
        )
        # Two pages, so that an instance of the second page is also read.
        for number, instance in enumerate(instances, 1):
            page: dict[str, Any] = {"Summaries": [{"Status": instance}]}
            expected = dict(STACK_SET)
            if number > 1:
                expected["NextToken"] = str(number - 1)
            if number < len(instances):
                page["NextToken"] = str(number)
            stubber.add_response("list_stack_instances", page, expected)
        if not instances:
            stubber.add_response("list_stack_instances", {"Summaries": []}, STACK_SET)
    stubber.activate()
    return client


def run(cloudformation: Any, portal: Portal, directory: Path = RECORDS) -> int:
    return publish_catalog.main(lambda: (cloudformation, portal), directory, lambda: NOW)


def modes(value: str = "WARN", **changes: str) -> dict[str, str]:
    return {**dict.fromkeys(PARAMETERS, value), **changes}


def test_without_the_stack_set_the_envelope_is_valid_and_has_no_prod_mode(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    portal = Portal(accepted())
    assert run(stack_set(None), portal) == 0
    envelope = portal.envelope()
    assert set(envelope) == {"schema_version", "source", "published_at", "records"}
    assert envelope["schema_version"] == "0.3"
    assert envelope["source"] == "hook"
    assert envelope["published_at"] == "2026-01-15T12:00:00Z"
    assert len(envelope["records"]) == 9
    for record in envelope["records"]:
        assert "prod" not in record["mode"]
        (tmp_path / f"{record['id']}.json").write_text(json.dumps(record), encoding="utf-8")
    assert check_catalog.check(tmp_path) == []
    assert portal.calls[0]["FunctionName"] == "fnc-useast2-ctrlportal-publish-org"
    assert portal.calls[0]["InvocationType"] == "RequestResponse"
    assert capsys.readouterr().out == "records: 9\naccepted: 9\nleft out: 0\nresult: accepted\n"


def test_each_record_gets_its_prod_mode_and_the_log_shows_only_counts(
    capsys: pytest.CaptureFixture[str],
) -> None:
    portal = Portal(accepted())
    deployed = modes(ModeLambda002="FAIL")
    deployed["DataKeyArn"] = PRIVATE
    assert run(stack_set(deployed), portal) == 0
    published = {r["id"]: r["mode"] for r in portal.envelope()["records"]}
    assert published["SC-AWS-LAMBDA-002"] == {"dev": "WARN", "prod": "FAIL"}
    assert published["SC-AWS-S3-005"] == {"dev": "WARN", "prod": "WARN"}
    assert all(mode["prod"] in {"WARN", "FAIL"} for mode in published.values())
    output = capsys.readouterr()
    assert output.out == "records: 9\naccepted: 9\nleft out: 0\nresult: accepted\n"
    assert output.err == ""


@pytest.mark.parametrize(
    ("deployed", "instances", "error_class"),
    [
        (modes(ModeEks002=SENTINEL), ("CURRENT",), "ModeInvalid"),
        ({"ModeS3005": SENTINEL}, ("CURRENT",), "ModeMissing"),
        (modes(SENTINEL), ("CURRENT", "OUTDATED"), "InstanceNotCurrent"),
        (modes(), ("INOPERABLE",), "InstanceNotCurrent"),
        (modes(), (), "NoInstances"),
    ],
)
def test_an_unsure_prod_state_stops_the_job_without_showing_a_mode(
    capsys: pytest.CaptureFixture[str],
    deployed: dict[str, str],
    instances: tuple[str, ...],
    error_class: str,
) -> None:
    portal = Portal(accepted())
    assert run(stack_set(deployed, instances), portal) == 1
    assert portal.calls == []
    output = capsys.readouterr()
    assert output.out == f"records: 9\nresult: rejected\nerror: {error_class}\n"
    assert SENTINEL not in output.out + output.err


@pytest.mark.parametrize("code", ["AccessDenied", "Throttling", "ValidationError"])
def test_another_error_of_the_stack_set_is_never_read_as_not_published(
    capsys: pytest.CaptureFixture[str], code: str
) -> None:
    portal = Portal(accepted())
    assert run(stack_set(None, error=code), portal) == 1
    assert portal.calls == []
    assert capsys.readouterr().out == f"records: 9\nresult: rejected\nerror: {code}\n"


def client_error(code: str, status: int) -> ClientError:
    response: Any = {
        "Error": {"Code": code, "Message": PRIVATE},
        "ResponseMetadata": {"HTTPStatusCode": status},
    }
    return ClientError(response, "Invoke")


def function_error(error_type: str) -> Portal:
    return Portal({"errorType": error_type, "errorMessage": PRIVATE}, FunctionError="Unhandled")


@pytest.mark.parametrize(
    ("portal", "result", "error_class", "counts"),
    [
        (function_error("PublicationRejectedError"), "rejected", "FunctionError", ""),
        (function_error("Sandbox.Timedout"), "unknown", "FunctionError", ""),
        (Portal(client_error("AccessDeniedException", 403)), "rejected",
         "AccessDeniedException", ""),
        (Portal(client_error("ServiceException", 500)), "unknown", "ServiceException", ""),
        (Portal(client_error(PRIVATE, 400)), "rejected", "ClientError", ""),
        (Portal(ReadTimeoutError(endpoint_url=PRIVATE)), "unknown", "ReadTimeoutError", ""),
        (Portal(PRIVATE.encode()), "unknown", "JSONDecodeError", ""),
        (Portal({**accepted(), "status": PRIVATE}), "unknown", "UnexpectedAnswer", ""),
        (Portal({**accepted(), "records": PRIVATE}), "unknown", "UnexpectedAnswer", ""),
        (Portal(accepted(9, 1)), "incomplete", "RecordsLeftOut", "accepted: 9\nleft out: 1\n"),
        (Portal(accepted(8, 0)), "incomplete", "RecordsLeftOut", "accepted: 8\nleft out: 0\n"),
    ],
)  # fmt: skip
def test_a_failure_says_what_may_be_stored_and_never_prints_the_answer(
    capsys: pytest.CaptureFixture[str],
    portal: Portal,
    result: str,
    error_class: str,
    counts: str,
) -> None:
    assert run(stack_set(None), portal) == 1
    output = capsys.readouterr()
    assert output.out == f"records: 9\n{counts}result: {result}\nerror: {error_class}\n"
    assert output.err == ""


def test_a_stack_set_that_is_not_active_stops_the_job(
    capsys: pytest.CaptureFixture[str],
) -> None:
    portal = Portal(accepted())
    assert run(stack_set(modes(), status="DELETED"), portal) == 1
    assert portal.calls == []
    assert capsys.readouterr().out.endswith("result: rejected\nerror: StackSetNotActive\n")


def test_the_mode_parameters_are_those_of_the_member_template() -> None:
    text = TEMPLATE.read_text(encoding="utf-8")
    declared = dict(re.findall(r'"(SC-AWS-[A-Z0-9]+-\d{3})":"\$\{(Mode\w+)\}"', text))
    records = publish_catalog.build_records(RECORDS)
    assert declared == {r["id"]: publish_catalog._parameter_name(r["id"]) for r in records}


def test_a_lost_answer_is_not_sent_a_second_time(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "fake")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_MAX_ATTEMPTS", "5")
    _, portal = publish_catalog.aws_clients()
    sent: list[object] = []

    def time_out(**event: Any) -> None:
        sent.append(event["request"])
        raise ReadTimeoutError(endpoint_url="https://example.invalid")

    portal.meta.events.register("before-send.lambda.Invoke", time_out)
    with pytest.raises(ReadTimeoutError):
        portal.invoke(FunctionName="example", Payload=b"{}")
    assert len(sent) == 1


def test_an_unexpected_error_shows_only_its_class(capsys: pytest.CaptureFixture[str]) -> None:
    def clients() -> tuple[Any, Any]:
        raise RuntimeError(PRIVATE)

    assert publish_catalog.main(clients) == 1
    output = capsys.readouterr()
    assert output.out == "records: 9\nresult: rejected\nerror: RuntimeError\n"
    assert output.err == ""


def test_a_request_over_6_mb_is_not_sent(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    portal = Portal(accepted())
    monkeypatch.setattr(publish_catalog, "MAX_BYTES", 1000)
    assert run(stack_set(None), portal) == 1
    assert portal.calls == []
    assert capsys.readouterr().out == "records: 9\nresult: rejected\nerror: RequestTooLarge\n"
    assert publish_catalog.MAX_BYTES == 1000


def test_a_record_that_breaks_the_contract_stops_before_any_call(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    shutil.copytree(RECORDS, tmp_path, dirs_exist_ok=True)
    (tmp_path / "SC-AWS-S3-005.json").unlink()
    portal = Portal(accepted())
    assert run(stack_set(None), portal, tmp_path) == 1
    assert portal.calls == []
    assert capsys.readouterr().out == "result: rejected\nerror: InvalidCatalog\n"


def test_the_clients_are_pinned_to_the_region_of_the_stack_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
    cloudformation, portal = publish_catalog.aws_clients()
    assert cloudformation.meta.region_name == portal.meta.region_name == "us-east-2"
    assert portal.meta.config.retries["total_max_attempts"] == 1

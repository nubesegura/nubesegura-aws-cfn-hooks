"""Sends the catalog of the checked out commit to the controls portal (publish-catalog.yml).

The modes of prod are read from the StackSet that deploys them and stay in memory. The log is
public: it holds counts, a result and the class of an error, never a value read from AWS, the
request or the answer of the portal. Results: accepted (every record stored), incomplete (only some
stored), rejected (nothing stored) and unknown (the portal may or may not have stored them).
"""

import json
import re
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

import check_catalog

# A StackSet belongs to one Region: asked in another one it would look as if it did not exist.
REGION = "us-east-2"
# Add-on "cfnhooks-prod" under the naming rule of the StackSets deployer.
STACK_SET = "stks-useast2-accounts-addon-cfnhooks-prod-org"
CALL_AS = "DELEGATED_ADMIN"
FUNCTION = "fnc-useast2-ctrlportal-publish-org"
MAX_BYTES = 6 * 1024 * 1024
CONTROLS = Path(__file__).resolve().parent.parent / "controls"
_ERROR_CODE = re.compile(r"[A-Za-z][A-Za-z0-9.]{0,63}")

Record = dict[str, Any]
# The CloudFormation and Lambda clients.
Clients = tuple[Any, Any]


class PublicationError(Exception):
    """Stops the publication. It carries only words that are safe to print."""

    def __init__(self, error_class: str, result: str = "rejected") -> None:
        super().__init__(error_class)
        self.result = result


def aws_clients() -> Clients:
    reads = Config(connect_timeout=5, read_timeout=30, retries={"mode": "standard"})
    # One attempt: the answer of a publication that may have been stored is not repeated blindly.
    send = Config(connect_timeout=5, read_timeout=60, retries={"total_max_attempts": 1})
    return (
        boto3.client("cloudformation", region_name=REGION, config=reads),
        boto3.client("lambda", region_name=REGION, config=send),
    )


def build_records(directory: Path) -> list[Record]:
    if check_catalog.check(directory):
        raise PublicationError("InvalidCatalog")
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("*.json"))]


def _parameter_name(control_id: str) -> str:
    """Name of the mode parameter in templates/member.yaml: SC-AWS-RDS-003 is ModeRds003."""
    service, number = control_id.split("-")[2:]
    return f"Mode{service.capitalize()}{number}"


def read_prod_modes(cloudformation: Any, control_ids: list[str]) -> dict[str, str] | None:
    """The deployed mode of each control, or None when there is no prod StackSet."""
    request = {"StackSetName": STACK_SET, "CallAs": CALL_AS}
    try:
        stack_set = cloudformation.describe_stack_set(**request)["StackSet"]
    except ClientError as error:
        if error.response["Error"]["Code"] == "StackSetNotFoundException":
            return None
        raise
    if stack_set["Status"] != "ACTIVE":
        raise PublicationError("StackSetNotActive")
    pages = cloudformation.get_paginator("list_stack_instances").paginate(**request)
    statuses = [instance["Status"] for page in pages for instance in page["Summaries"]]
    if not statuses:
        raise PublicationError("NoInstances")
    if set(statuses) != {"CURRENT"}:
        raise PublicationError("InstanceNotCurrent")
    deployed = {p["ParameterKey"]: p["ParameterValue"] for p in stack_set["Parameters"]}
    modes = {}
    for control_id in control_ids:
        value = deployed.get(_parameter_name(control_id))
        if value is None:
            raise PublicationError("ModeMissing")
        if value not in ("WARN", "FAIL"):
            raise PublicationError("ModeInvalid")
        modes[control_id] = value
    return modes


def build_envelope(
    records: list[Record], prod_modes: dict[str, str] | None, published_at: datetime
) -> Record:
    if prod_modes is not None:
        records = [
            {**r, "mode": {**r["mode"], "prod": prod_modes[r["id"]]}}
            if "prod" in r["environments"]
            else r
            for r in records
        ]
    return {
        "schema_version": "0.3",
        "source": "hook",
        "published_at": published_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "records": records,
    }


def publish(portal: Any, envelope: Record) -> None:
    """Invoke the portal and print its counts; raise unless it stored every record."""
    event = {"kind": "catalog", "document": envelope}
    payload = json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_BYTES:
        raise PublicationError("RequestTooLarge")
    try:
        response = portal.invoke(
            FunctionName=FUNCTION, InvocationType="RequestResponse", Payload=payload
        )
        answer = json.loads(response["Payload"].read())
    except ClientError as error:
        # The service refused the request: the function did not run.
        status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 500)
        result = "rejected" if 400 <= status < 500 else "unknown"
        raise PublicationError(_error_class(error), result) from None
    except Exception as error:
        # Sent, or partly sent, without a readable answer: a read timeout, for example.
        raise PublicationError(_error_class(error), "unknown") from None
    _check_answer(response, answer, len(envelope["records"]))


def _check_answer(response: Record, answer: object, sent: int) -> None:
    fields = answer if isinstance(answer, dict) else {}
    if response.get("FunctionError"):
        # Only the portal's own rejection stores nothing; a crash or a timeout may come later.
        refused = fields.get("errorType") == "PublicationRejectedError"
        raise PublicationError("FunctionError", "rejected" if refused else "unknown")
    accepted, left_out = fields.get("records"), fields.get("records_left_out")
    counted = type(accepted) is int and type(left_out) is int
    if fields.get("status") != "published" or not counted:
        raise PublicationError("UnexpectedAnswer", "unknown")
    print(f"accepted: {accepted}")
    print(f"left out: {left_out}")
    if left_out or accepted != sent:
        raise PublicationError("RecordsLeftOut", "incomplete")


def _error_class(error: Exception) -> str:
    """A name for the log: never the message, which can quote a value or an ARN."""
    if isinstance(error, PublicationError):
        return str(error)
    if isinstance(error, ClientError):
        code = str(error.response.get("Error", {}).get("Code", ""))
        if _ERROR_CODE.fullmatch(code):
            return code
    return type(error).__name__


def main(
    clients: Callable[[], Clients] = aws_clients,
    directory: Path = CONTROLS,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> int:
    try:
        records = build_records(directory)
        print(f"records: {len(records)}")
        cloudformation, portal = clients()
        prod_modes = read_prod_modes(cloudformation, [r["id"] for r in records])
        publish(portal, build_envelope(records, prod_modes, clock()))
    # Everything is caught: a traceback in a public log could show what was read.
    except Exception as error:
        # Any other failure happens before the portal is invoked.
        result = error.result if isinstance(error, PublicationError) else "rejected"
        print(f"result: {result}")
        print(f"error: {_error_class(error)}")
        return 1
    print("result: accepted")
    return 0


if __name__ == "__main__":
    sys.exit(main())

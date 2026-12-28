"""Lists, adds and removes the exceptions of the hooks. See docs/runbooks/exceptions.md.

Run it with PYTHONPATH=src/hooks/cfnhooks/src: the key of an exception, the normalization of stack
names and the accepted values are the ones of the function that reads the table.

Every write is shown, confirmed, recorded in the audit log and only then applied, on condition
that the record is still the one that was shown. A write that then fails gets a second audit record.
What the hooks obey in a record is its key and its expiry, so those are what is shown.
"""

import argparse
import json
import re
import sys
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from functools import partial
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from cfnhooks.adapters.outbound.dynamodb_exceptions import expiry_day
from cfnhooks.domain import safe, stack_name
from cfnhooks.domain.control import TagControl
from cfnhooks.domain.registry import discover
from cfnhooks.domain.request import MAX_EXCEPTION_DAYS, ExceptionKey, beyond_limit
from cfnhooks.domain.result import EvaluationError

# The central part: names and Region of templates/central.yaml.
CENTRAL_REGION = "us-east-2"
TABLE = "tb-useast2-cfnhooks-exceptions-org"
AUDIT_LOG_GROUP = "/cfnhooks/org/exceptions-audit"
LOADER_ROLE = "iamr-useast2-cfnhooks-loader-org"
# Where the hooks are deployed: an exception of another Region would never be read.
REGIONS = frozenset({"us-east-1", "us-east-2", "us-west-2"})

_DAYS_KEPT_AFTER_EXPIRY = 30
_MAX_REASON = 500
_WILDCARDS = frozenset("*?")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_SSO_SESSION = re.compile(
    r"arn:(aws[a-z-]*):sts::([0-9]{12}):assumed-role/AWSReservedSSO_[\w+=,.@-]+/([\w+=,.@-]{2,64})"
)
# The parts of a record that repeat its key, and the ones only its attributes hold.
_KEY_FIELDS = ("control_id", "region", "stack_name", "scope", "logical_id")
# An existing record is replaced or removed only while its attributes are as they were shown.
_ATTRIBUTES = ("reason", "expires_on", "created_by", "created_at")
_AWS = Config(connect_timeout=5, read_timeout=10, retries={"mode": "standard", "max_attempts": 3})

Item = dict[str, dict[str, Any]]
Ask = Callable[[str], str]
Clock = Callable[[], datetime]


class RejectedError(Exception):
    """A request that is not carried out. The message is safe to show."""


@dataclass(frozen=True)
class Session:
    """The clients of the loader role and the person who uses it."""

    dynamodb: Any
    logs: Any
    author: str


def _code(error: BotoCoreError | ClientError) -> str:
    """The operation and code of an AWS error, never its text: it can hold names and ARNs."""
    if isinstance(error, ClientError):
        code = str(error.response.get("Error", {}).get("Code", ""))
        return f"{error.operation_name}: {safe.shown(code, safe.AWS_CODE)}"
    return type(error).__name__


def loader_identity(sts: Any) -> tuple[str, str, str]:
    """Return the ARN of the loader role, the session name to use and the author."""
    match = _SSO_SESSION.fullmatch(sts.get_caller_identity()["Arn"])
    author = match.group(3).split("@")[0] if match else ""
    if not match or not author:
        raise RejectedError("the profile is not an SSO session with a user name")
    partition, account, session_name = match.groups()
    return f"arn:{partition}:iam::{account}:role/{LOADER_ROLE}", session_name, author


def connect(profile: str) -> Session:
    """Assume the loader role for one hour from the SSO session of the profile."""
    source = boto3.Session(profile_name=profile, region_name=CENTRAL_REGION)
    sts = source.client("sts", config=_AWS)
    role_arn, session_name, author = loader_identity(sts)
    credentials = sts.assume_role(
        RoleArn=role_arn, RoleSessionName=session_name, DurationSeconds=3600
    )["Credentials"]
    assumed = boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
        region_name=CENTRAL_REGION,
    )
    return Session(
        assumed.client("dynamodb", config=_AWS), assumed.client("logs", config=_AWS), author
    )


def _checked(value: str, pattern: re.Pattern[str], what: str) -> str:
    if _WILDCARDS & set(value):
        raise RejectedError(f"wildcard in the {what}: every part of an exception is exact")
    if not pattern.fullmatch(value):
        raise RejectedError(f"the {what} is not valid")
    return value


def exception_key(arguments: argparse.Namespace) -> ExceptionKey:
    """Validate the parts of the key and normalize the stack name as the hooks do."""
    controls = {control.spec.control_id: control for control in discover()}
    control_id = arguments.control
    if _WILDCARDS & set(control_id):
        raise RejectedError("wildcard in the control: every part of an exception is exact")
    if control_id not in controls:
        raise RejectedError(f"unknown control; the controls are {', '.join(sorted(controls))}")
    account = _checked(arguments.account, safe.ACCOUNT_ID, "account")
    region = _checked(arguments.region, safe.REGION, "Region")
    if region not in REGIONS:
        raise RejectedError(
            f"the hooks are not in that Region; they are in {', '.join(sorted(REGIONS))}"
        )
    name = _checked(arguments.stack, safe.STACK_NAME, "stack name")
    logical_id = arguments.logical_id
    if isinstance(controls[control_id], TagControl):
        if logical_id is not None:
            raise RejectedError(f"{control_id} covers the complete stack: do not give --logical-id")
    elif logical_id is None:
        raise RejectedError(f"{control_id} is judged per resource: it needs --logical-id")
    else:
        _checked(logical_id, safe.LOGICAL_ID, "logical ID")
    return ExceptionKey(
        control_id, account, region, stack_name.without_stack_set_id(name), logical_id
    )


def _expiry(value: str, today: date) -> date:
    try:
        if not _DAY.fullmatch(value):
            raise ValueError
        day = date.fromisoformat(value)
    except ValueError:
        raise RejectedError("the expiry is not a date written as YYYY-MM-DD") from None
    if day < today:
        raise RejectedError("the expiry is in the past")
    if beyond_limit(day, today):
        raise RejectedError(f"the expiry is more than {MAX_EXCEPTION_DAYS} days ahead")
    return day


def _reason(value: str) -> str:
    reason = value.strip()
    if not reason or len(reason) > _MAX_REASON or not reason.isprintable():
        raise RejectedError(f"the reason must be one line of 1 to {_MAX_REASON} characters")
    return reason


def _table_key(key: ExceptionKey) -> Item:
    return {"account_id": {"S": key.account_id}, "exception_key": {"S": key.sort_key}}


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def new_item(key: ExceptionKey, reason: str, expires: date, author: str, now: datetime) -> Item:
    delete_after = datetime.combine(expires, time(), UTC) + timedelta(
        days=_DAYS_KEPT_AFTER_EXPIRY + 1
    )
    values = {
        "control_id": key.control_id,
        "region": key.region,
        "stack_name": key.stack_name,
        "scope": "stack" if key.logical_id is None else "resource",
        "source": "hook",
        "reason": reason,
        "expires_on": expires.isoformat(),
        "created_at": _stamp(now),
        "created_by": author,
    }
    if key.logical_id is not None:
        values["logical_id"] = key.logical_id
    item = _table_key(key) | {name: {"S": value} for name, value in values.items()}
    return item | {"expires_ttl": {"N": str(int(delete_after.timestamp()))}}


def _plain(item: Item | None) -> dict[str, Any] | None:
    if item is None:
        return None
    return {name: next(iter(value.values())) for name, value in item.items()}


def _text(value: object) -> str:
    """Make a stored value safe for a terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(value))


def _key_fields(item: Item) -> dict[str, str] | None:
    """What the key says, or None for a key the hooks never build."""
    parts = item["exception_key"]["S"].split("#")
    if len(parts) != 4:
        return None
    region, name, control_id, last = parts
    fields = {"control_id": control_id, "region": region, "stack_name": name}
    if last == "-":
        return fields | {"scope": "stack"}
    return fields | {"scope": "resource", "logical_id": last}


def _expiry_of(item: Item) -> date | None:
    """The last day as the hooks read it, or None when they cannot."""
    try:
        return expiry_day(item)
    except EvaluationError:
        return None


def _problems(item: Item, today: date) -> list[str]:
    """Why a record is not what its attributes say, or is not in force."""
    key = _key_fields(item)
    values = _plain(item) or {}
    problems = []
    if key is None:
        problems.append("the hooks never ask for this key")
    else:
        problems += [
            f"the attribute {name} says {values[name]}: the hooks obey the key"
            for name in _KEY_FIELDS
            if name in values and values[name] != key.get(name)
        ]
    expires = _expiry_of(item)
    if expires is None:
        problems.append("expires_on is not a date: the hooks treat this record as a table error")
    elif beyond_limit(expires, today):
        problems.append(
            f"expires_on is more than {MAX_EXCEPTION_DAYS} days ahead: not in force, "
            "the hooks ignore it"
        )
    return problems


def _show(item: Item, today: date) -> None:
    values = _plain(item) or {}
    print(f"  key: {_text(values['exception_key'])}")
    print(f"  account_id: {_text(values['account_id'])}")
    for name, value in (_key_fields(item) or {}).items():
        print(f"  {name}: {_text(value)}")
    for name in _ATTRIBUTES:
        if name in values:
            invalid = name == "expires_on" and _expiry_of(item) is None
            print(f"  {name}: {_text(values[name])}{' (NOT VALID)' if invalid else ''}")
    for problem in _problems(item, today):
        print(f"  PROBLEM: {_text(problem)}")


def _condition(shown: Item | None) -> dict[str, Any]:
    """The write applies only if the record is still the one that was shown."""
    if shown is None:
        return {"ConditionExpression": "attribute_not_exists(account_id)"}
    parts, names, values = ["attribute_exists(account_id)"], {}, {}
    for index, attribute in enumerate(_ATTRIBUTES):
        names[f"#{index}"] = attribute
        if attribute in shown:
            parts.append(f"#{index} = :{index}")
            values[f":{index}"] = shown[attribute]
        else:
            parts.append(f"attribute_not_exists(#{index})")
    condition: dict[str, Any] = {
        "ConditionExpression": " AND ".join(parts),
        "ExpressionAttributeNames": names,
    }
    if values:
        condition["ExpressionAttributeValues"] = values
    return condition


def _audit(session: Session, now: datetime, record: Mapping[str, Any]) -> str:
    """Write one audit record. Return why the log did not keep it, or an empty string."""
    stream = f"{now:%Y/%m/%d}/{uuid.uuid4().hex}"
    # An attribute of an unexpected type, such as bytes, is recorded as its representation.
    message = json.dumps(record, default=repr)
    try:
        session.logs.create_log_stream(logGroupName=AUDIT_LOG_GROUP, logStreamName=stream)
        response = session.logs.put_log_events(
            logGroupName=AUDIT_LOG_GROUP,
            logStreamName=stream,
            logEvents=[{"timestamp": int(now.timestamp() * 1000), "message": message}],
        )
    except (BotoCoreError, ClientError) as error:
        return _code(error)
    if response.get("rejectedLogEventsInfo"):
        return "the log rejected it: check the clock of this computer"
    return ""


def _write_failed(
    session: Session, clock: Clock, record_id: str, error: BotoCoreError | ClientError
) -> str:
    """Record that an audited write failed and return what to tell the operator."""
    code = _code(error)
    if code.endswith(": ConditionalCheckFailedException"):
        message = "the record changed after it was shown (or this write was already applied): "
        message += "run list"
    else:
        message = f"the write failed and may or may not be applied: run list ({code})"
    now = clock()
    failure = {
        "action": "failed",
        "of": record_id,
        "code": code,
        "at": now.isoformat(),
        "by": session.author,
    }
    if why := _audit(session, now, failure):
        message += (
            f". The failure could not be recorded either ({why}): the audit record {record_id} "
            "reads like a change that was made, note by hand that it failed"
        )
    return message


def _apply(
    session: Session,
    ask: Ask,
    clock: Clock,
    action: str,
    previous: Item | None,
    new: Item | None,
    write: Callable[[], object],
) -> None:
    """Confirm, audit and write, in this order."""
    try:
        reply = ask(f'Type "{action}" to confirm: ')
    except EOFError:
        reply = ""
    if reply.strip() != action:
        raise RejectedError("not confirmed: nothing was written")
    now = clock()
    if new is not None:
        # The record is created when it is confirmed, not when the command started.
        new["created_at"] = {"S": _stamp(now)}
    record = {
        "id": uuid.uuid4().hex,
        "action": action,
        "at": now.isoformat(),
        "by": session.author,
        "previous": _plain(previous),
        "new": _plain(new),
    }
    if why := _audit(session, now, record):
        raise RejectedError(
            f"the audit record could not be written, so nothing was written to the table ({why})"
        )
    try:
        write()
    except (BotoCoreError, ClientError) as error:
        raise RejectedError(_write_failed(session, clock, str(record["id"]), error)) from None
    print("Done. The hooks can take a moment to see the change.")


def _existing(session: Session, key: ExceptionKey) -> Item | None:
    response = session.dynamodb.get_item(TableName=TABLE, Key=_table_key(key), ConsistentRead=True)
    item: Item | None = response.get("Item")
    return item


def _warn_about_the_name(given: str, key: ExceptionKey) -> None:
    if given != key.stack_name:
        print(f"Stack name {given} is stored as {key.stack_name}, the name the hooks look up.")
    if stack_name.looks_nested(key.stack_name):
        print(
            "WARNING: this name ends like the one of a nested stack. The hooks remove that ending "
            "from nested stacks: for one of them, give its full name without that ending."
        )


def add(
    session: Session, ask: Ask, clock: Clock, key: ExceptionKey, reason: str, expires: date
) -> None:
    previous = _existing(session, key)
    now = clock()
    item = new_item(key, reason, expires, session.author, now)
    if previous is None:
        action = "add"
        print("New exception:")
    else:
        action = "replace"
        print("An exception with this key ALREADY EXISTS. It is now:")
        _show(previous, now.date())
        print("It will be replaced by:")
    # created_at is set when the change is confirmed, so it is not shown yet.
    shown = {name: value for name, value in item.items() if name != "created_at"}
    _show(shown, now.date())
    condition = _condition(previous)
    write = partial(session.dynamodb.put_item, TableName=TABLE, Item=item, **condition)
    _apply(session, ask, clock, action, previous, item, write)


def remove(session: Session, ask: Ask, clock: Clock, key: ExceptionKey) -> None:
    previous = _existing(session, key)
    if previous is None:
        raise RejectedError("there is no such exception: nothing was written")
    print("This exception will be removed:")
    _show(previous, clock().date())
    condition = _condition(previous)
    write = partial(session.dynamodb.delete_item, TableName=TABLE, Key=_table_key(key), **condition)
    _apply(session, ask, clock, "remove", previous, None, write)


def list_exceptions(session: Session, now: datetime, account: str | None) -> None:
    operation, query = "scan", {"TableName": TABLE, "ConsistentRead": True}
    if account is not None:
        operation = "query"
        query["KeyConditionExpression"] = "account_id = :account"
        query["ExpressionAttributeValues"] = {":account": {"S": account}}
    pages = session.dynamodb.get_paginator(operation).paginate(**query)
    items = [item for page in pages for item in page["Items"]]
    items.sort(key=lambda item: (item["account_id"]["S"], item["exception_key"]["S"]))
    for item in items:
        expires = _expiry_of(item)
        if _problems(item, now.date()):
            print("CHECK THIS RECORD, see PROBLEM below:")
        elif expires is not None and expires < now.date():
            print("EXPIRED, no longer applies:")
        else:
            print("Exception:")
        _show(item, now.date())
    print(f"{len(items)} exception(s).")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Exceptions of the hooks.", allow_abbrev=False)
    parser.add_argument("--profile", required=True, help="SSO profile of Shared Services")
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list", allow_abbrev=False)
    listing.add_argument("--account", help="only the exceptions of this account")
    for command in ("add", "remove"):
        sub = commands.add_parser(command, allow_abbrev=False)
        sub.add_argument("--control", required=True, help="control ID")
        sub.add_argument("--account", required=True, help="account of the stack")
        sub.add_argument("--region", required=True, help="Region of the stack")
        sub.add_argument("--stack", required=True, help="stack name; it need not exist yet")
        sub.add_argument("--logical-id", help="resource; not for the tag controls")
        if command == "add":
            sub.add_argument("--expires", required=True, help="last day, YYYY-MM-DD (UTC)")
            sub.add_argument("--reason", required=True)
    return parser


def _run(
    arguments: argparse.Namespace,
    connect: Callable[[str], Session],
    ask: Ask,
    clock: Clock,
) -> None:
    """Validate everything before the first call to AWS."""
    if arguments.command == "list":
        account = arguments.account
        if account is not None:
            _checked(account, safe.ACCOUNT_ID, "account")
        list_exceptions(connect(arguments.profile), clock(), account)
        return
    key = exception_key(arguments)
    if arguments.command == "add":
        expires = _expiry(arguments.expires, clock().date())
        reason = _reason(arguments.reason)
        _warn_about_the_name(arguments.stack, key)
        add(connect(arguments.profile), ask, clock, key, reason, expires)
    else:
        _warn_about_the_name(arguments.stack, key)
        remove(connect(arguments.profile), ask, clock, key)


def main(
    argv: Sequence[str] | None = None,
    *,
    connect: Callable[[str], Session] = connect,
    ask: Ask = input,
    now: Clock = lambda: datetime.now(UTC),
) -> int:
    arguments = _parser().parse_args(argv)
    try:
        _run(arguments, connect, ask, now)
    except RejectedError as rejection:
        print(f"Rejected: {rejection}", file=sys.stderr)
        return 1
    except (BotoCoreError, ClientError) as error:
        print(
            f"AWS error, nothing was written: {_code(error)}. If the session expired, sign in "
            "again with: aws sso login --profile <profile>",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted: run list to see the state.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""The only place where concrete adapters are chosen."""

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cache
from typing import Any

import boto3
from botocore.config import Config

from cfnhooks.adapters.inbound.hook_event import handle
from cfnhooks.adapters.outbound.aws_reads import (
    AwsReads,
    AwsStacks,
    without_region_redirects,
)
from cfnhooks.adapters.outbound.dynamodb_exceptions import DynamoDbExceptions
from cfnhooks.adapters.outbound.json_log import JsonLog
from cfnhooks.adapters.outbound.no_exceptions import NoExceptions
from cfnhooks.adapters.outbound.sns_notifier import SnsNotifier
from cfnhooks.adapters.outbound.system_clock import SystemClock
from cfnhooks.adapters.outbound.template_reader import TemplateReader, fetch_s3
from cfnhooks.application.budget import Budget
from cfnhooks.application.error_limit import ErrorEmailLimiter
from cfnhooks.application.ports.ports import Clock, ExceptionStore
from cfnhooks.application.use_cases.evaluate import Engine
from cfnhooks.config.settings import (
    exceptions_table,
    read_settings,
    topic,
    web_acl_parameter,
)
from cfnhooks.domain.registry import discover

_CONNECT_SECONDS = 1
_READ_SECONDS = 2
_EMAIL_READ_SECONDS = 1
# CloudFront web ACLs, and the parameter with the organization's, live in this Region.
_GLOBAL_REGION = "us-east-1"


@dataclass(frozen=True)
class Clients:
    ec2: Any
    cloudformation: Any
    sns: Any
    dynamodb: Any
    rds: Any
    eks: Any
    # Returns the client of a Region; "" is the Region of the function.
    s3: Callable[[str], Any]
    ssm: Any
    fetch: Callable[[str, Budget], bytes] = fetch_s3


def _client(service: str, region: str, read_seconds: int) -> Any:
    config = Config(
        connect_timeout=_CONNECT_SECONDS,
        read_timeout=read_seconds,
        retries={"total_max_attempts": 1, "mode": "standard"},
    )
    return boto3.client(service, region_name=region, config=config)


def aws_clients(region: str, topic_region: str, table_region: str) -> Clients:
    @cache
    def s3(bucket_region: str) -> Any:
        client = _client("s3", bucket_region or region, _READ_SECONDS)
        return without_region_redirects(client)

    return Clients(
        ec2=_client("ec2", region, _READ_SECONDS),
        cloudformation=_client("cloudformation", region, _READ_SECONDS),
        sns=_client("sns", topic_region or region, _EMAIL_READ_SECONDS),
        dynamodb=_client("dynamodb", table_region or region, _READ_SECONDS),
        rds=_client("rds", region, _READ_SECONDS),
        eks=_client("eks", region, _READ_SECONDS),
        s3=s3,
        ssm=_client("ssm", _GLOBAL_REGION, _READ_SECONDS),
    )


def build_handler(
    environ: Mapping[str, str], *, clients: Clients | None = None, clock: Clock | None = None
) -> Callable[[object, Any], dict[str, str]]:
    # SDK messages can quote requests and responses, which may hold secrets.
    for name in ("boto3", "botocore", "urllib3"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    topic_arn, topic_region = topic(environ)
    table_arn, table_region = exceptions_table(environ)
    region = environ.get("AWS_REGION", "")
    clients = clients or aws_clients(region, topic_region, table_region)
    clock = clock or SystemClock()
    budget = Budget(clock)
    # A deployment without the table has no value. A value that is not valid is a table that
    # does not answer: every finding then says so.
    exceptions: ExceptionStore = NoExceptions()
    if environ.get("EXCEPTIONS_TABLE_ARN"):
        exceptions = DynamoDbExceptions(clients.dynamodb, table_arn, budget, clock)
    reads = AwsReads(
        clients.ec2,
        clients.rds,
        eks=clients.eks,
        s3=clients.s3,
        ssm=clients.ssm,
        web_acl_parameter=web_acl_parameter(environ),
        budget=budget,
        clock=clock,
    )
    engine = Engine(
        settings=read_settings(environ),
        controls=discover(),
        reads=reads,
        exceptions=exceptions,
        stacks=AwsStacks(clients.cloudformation, budget, clock),
        templates=TemplateReader(clients.cloudformation, budget, clock, clients.fetch),
        notifier=SnsNotifier(clients.sns, topic_arn),
        log=JsonLog(),
        budget=budget,
        limiter=ErrorEmailLimiter(clock),
        clock=clock,
    )

    def handler(event: object, context: Any) -> dict[str, str]:
        reads.function_arn = context.invoked_function_arn
        return handle(engine, event, context.invoked_function_arn)

    return handler

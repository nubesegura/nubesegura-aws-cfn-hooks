"""Writes cfnhooks/domain/tag_types.py from the schemas of the pinned cfn-lint. No network.

Run after changing the cfn-lint version: python scripts/generate_tag_types.py
It stops when the installed cfn-lint is not the one of requirements-dev.lock.
A test fails when the module differs from what this script generates.
"""

import json
import re
import sys
from importlib.metadata import PackageNotFoundError, version
from importlib.util import find_spec
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
_PACKAGE = _ROOT / "src/hooks/cfnhooks/src/cfnhooks"
MODULE = _PACKAGE / "domain/tag_types.py"
LOCK = _ROOT / "requirements-dev.lock"
REGIONS = ("us-east-1", "us-east-2", "us-west-2")
# Properties that hold the tags of the resource itself, when it has no "Tags". Other names with
# "Tag" in them hold the tags of something else.
OTHER_NAMES = (
    "AccessPointTags",
    "BackupPlanTags",
    "BackupVaultTags",
    "BotAliasTags",
    "BotTags",
    "FileSystemTags",
    "FrameworkTags",
    "HealthCheckTags",
    "HostedZoneTags",
    "IdentityPoolTags",
    "ReportPlanTags",
    "ResourceTags",
    "TagSpecifications",
    "TieringConfigurationTags",
    "UserPoolTags",
    "UserPoolTagsAtCreate",
)
# Assumption A6 of the requirements: the schema declares nothing about tags, or declares that the
# type accepts none, although it has a property with one of those names. Read on 2026-12-22 from
# the public schemas of us-east-2. The schemas of cfn-lint keep a "tagging" declaration for most
# types; this script does not read it, so the list is kept by hand.
DECLARED_UNTAGGABLE = """
AWS::AppMesh::GatewayRoute
AWS::AppMesh::Mesh
AWS::AppMesh::Route
AWS::AppMesh::VirtualGateway
AWS::AppMesh::VirtualNode
AWS::AppMesh::VirtualRouter
AWS::AppMesh::VirtualService
AWS::Budgets::Budget
AWS::CloudFront::StreamingDistribution
AWS::DataZone::Project
AWS::DirectoryService::SimpleAD
AWS::EC2::EC2Fleet
AWS::EC2::LaunchTemplate
AWS::EC2::SpotFleet
AWS::ECR::RepositoryCreationTemplate
AWS::ElastiCache::SecurityGroup
AWS::FSx::FileSystem
AWS::Forecast::Dataset
AWS::FraudDetector::Detector
AWS::FraudDetector::EventType
AWS::Glue::CustomEntityType
AWS::Glue::DevEndpoint
AWS::Greengrass::ConnectorDefinition
AWS::Greengrass::CoreDefinition
AWS::Greengrass::DeviceDefinition
AWS::Greengrass::FunctionDefinition
AWS::Greengrass::Group
AWS::Greengrass::LoggerDefinition
AWS::Greengrass::ResourceDefinition
AWS::Greengrass::SubscriptionDefinition
AWS::IAM::VirtualMFADevice
AWS::MediaLive::Channel
AWS::NimbleStudio::Studio
AWS::QLDB::Ledger
AWS::RDS::DBSecurityGroup
AWS::Redshift::ClusterSecurityGroup
AWS::ResilienceHubV2::ScoringConfiguration
AWS::RoboMaker::Fleet
AWS::RoboMaker::Robot
AWS::RoboMaker::RobotApplication
AWS::RoboMaker::SimulationApplication
AWS::SageMaker::Device
AWS::SageMaker::DeviceFleet
AWS::SageMaker::ExperimentTrialComponent
AWS::SageMaker::MonitoringSchedule
AWS::WorkSpaces::Workspace
AWS::WorkspacesInstances::Volume
"""


def _pinned_version() -> str:
    """Return the cfn-lint version of the lock, and stop when another one is installed."""
    found = re.search(r"(?m)^cfn-lint==([^\s\\;]+)", LOCK.read_text(encoding="utf-8"))
    if found is None:
        raise SystemExit(f"{LOCK.name} does not pin cfn-lint")
    pinned = found[1]
    try:
        installed = version("cfn-lint")
    except PackageNotFoundError:
        installed = "none"
    if installed != pinned:
        raise SystemExit(
            f"cfn-lint {pinned} is required, as in {LOCK.name}; installed: {installed}. "
            "Use the environment of scripts/ci_local.sh (.venv)."
        )
    return pinned


def _schemas() -> dict[str, list[dict[str, Any]]]:
    found = find_spec("cfnlint")
    if found is None or found.origin is None:
        raise SystemExit("cfn-lint is not installed")
    base = Path(found.origin).parent / "data/schemas"
    types: dict[str, list[dict[str, Any]]] = {}
    for region in REGIONS:
        index = json.loads((base / f"providers/{region}.json").read_text(encoding="utf-8"))
        for name, file in index.items():
            path = base / "resources" / (file if file.endswith(".json") else f"{file}.json")
            types.setdefault(name, []).append(json.loads(path.read_text(encoding="utf-8")))
    return types


def _definition(schema: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        node = schema["definitions"][node["$ref"].rsplit("/", 1)[-1]]
    return node


def _is_wrapped(schema: dict[str, Any]) -> bool:
    """True when "Tags" is an object whose "Items" is the list."""
    node = schema.get("properties", {}).get("Tags")
    if node is None:
        return False
    items = _definition(schema, node).get("properties", {}).get("Items")
    return items is not None and _definition(schema, items).get("type") == "array"


def _block(name: str, names: list[str]) -> list[str]:
    return [f"{name} = frozenset(", "    {", *(f'        "{n}",' for n in names), "    }", ")"]


def render() -> str:
    pinned = _pinned_version()
    declared = set(DECLARED_UNTAGGABLE.split())
    taggable: set[str] = set()
    untaggable = set(declared)
    properties: dict[str, str] = {}
    wrapped: dict[str, str] = {}
    for name, schemas in _schemas().items():
        if not name.startswith("AWS::") or name in declared:
            continue
        names = {key for schema in schemas for key in schema.get("properties", {})}
        if "Tags" in names:
            taggable.add(name)
            if any(map(_is_wrapped, schemas)):
                wrapped[name] = "Items"
            continue
        other = sorted(names.intersection(OTHER_NAMES))
        if len(other) > 1:
            raise SystemExit(f"{name} has more than one tag property: {other}")
        if other:
            taggable.add(name)
            properties[name] = other[0]
        else:
            untaggable.add(name)
    lines = [
        '"""Which resource types accept tags, and where each one keeps them.',
        "",
        "Generated by scripts/generate_tag_types.py. Do not edit.",
        f"Source: cfn-lint {pinned}, schemas of {', '.join(REGIONS)}.",
        '"""',
        "",
        "# A type in neither set is newer than the schemas: it is ignored and logged.",
        *_block("TAGGABLE", sorted(taggable)),
        "",
        "# Types that accept no tags, or whose schema declares nothing about them.",
        *_block("UNTAGGABLE", sorted(untaggable)),
        "",
        '# Types that keep their tags in a property other than "Tags".',
        "TAG_PROPERTIES = {",
        *(f'    "{name}": "{key}",' for name, key in sorted(properties.items())),
        "}",
        "",
        '# Types whose "Tags" is an object, with the list under this key.',
        "WRAPPED_TAGS = {",
        *(f'    "{name}": "{key}",' for name, key in sorted(wrapped.items())),
        "}",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    MODULE.write_bytes(render().encode())
    return 0


if __name__ == "__main__":
    sys.exit(main())

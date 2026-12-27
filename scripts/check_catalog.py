"""Checks that every control has a record that meets the contract (schema 0.3)."""

import json
import sys
from pathlib import Path
from typing import Any

from cfnhooks.domain.control import ControlSpec
from cfnhooks.domain.modes import Target
from cfnhooks.domain.registry import discover

_FIELDS = {
    "schema_version", "id", "title", "description", "prevents", "engines", "environments",
    "regions", "mode", "security_hub", "coverage", "resources", "examples",
}  # fmt: skip
_TOOLS = {"cloudformation", "terraform"}
_SEVERITIES = {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _is_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _shape_errors(record: dict[str, Any]) -> list[str]:
    errors = []
    if record["schema_version"] != "0.3":
        errors.append("schema_version must be 0.3")
    errors += [f"{f} is empty" for f in ("title", "description", "prevents") if
               not _is_text(record[f])]  # fmt: skip
    if record["engines"] != ["hook"]:
        errors.append("engines must be [hook]")
    if not set(record["regions"]) <= {"us-east-1", "us-east-2", "us-west-2"}:
        errors.append("unknown Region")
    if record["mode"] not in ({}, {"dev": "WARN"}):
        errors.append("mode may only publish dev as WARN; the prod mode is never written here")
    hub = record["security_hub"]
    if hub is not None and (
        set(hub) != {"control", "severity"} or hub["severity"] not in _SEVERITIES
    ):
        errors.append("security_hub is not valid")
    coverage = record["coverage"]
    if set(coverage) != _TOOLS or not all(isinstance(v, bool) for v in coverage.values()):
        errors.append("coverage must give a boolean per tool")
    for tool in sorted(_TOOLS):
        resource = record["resources"].get(tool, {})
        if set(resource) != {"type", "logical_id", "required_properties"}:
            errors.append(f"resources.{tool} is not complete")
        example = record["examples"].get(tool, {})
        if set(example) != {"compliant", "non_compliant"} or not all(
            map(_is_text, example.values())
        ):
            errors.append(f"examples.{tool} needs compliant and non_compliant snippets")
    return errors


def _module_errors(record: dict[str, Any], spec: ControlSpec) -> list[str]:
    hub = record["security_hub"]
    # A stack hook names its target "STACK"; the record names the resource type.
    types = {"AWS::CloudFormation::Stack"} if spec.target is Target.STACK else spec.resource_types
    pairs = {
        "title": record["title"] == spec.title,
        "environments": set(record["environments"]) == set(spec.environments),
        "severity": hub is None or hub.get("severity") == spec.severity,
        "resource type": record["resources"]["cloudformation"].get("type") in types,
    }
    return [f"{name} differs from the module" for name, same in pairs.items() if not same]


def _record_errors(record: object, specs: dict[str, ControlSpec]) -> list[str]:
    if not isinstance(record, dict) or set(record) != _FIELDS:
        return ["the fields are not exactly those of the contract"]
    spec = specs.get(str(record["id"]))
    try:
        errors = _shape_errors(record)
        if spec is None:
            return [*errors, "no control module has this ID"]
        return errors + _module_errors(record, spec)
    except AttributeError, KeyError, TypeError:
        return ["a field has the wrong type"]


def check(directory: Path) -> list[str]:
    specs = {control.spec.control_id: control.spec for control in discover()}
    errors: list[str] = []
    seen: set[str] = set()
    for path in sorted(directory.glob("*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            errors.append(f"{path.stem}: not valid JSON")
            continue
        control_id = str(record.get("id")) if isinstance(record, dict) else path.stem
        if control_id in seen:
            errors.append(f"{path.stem}: repeated ID {control_id}")
        elif control_id != path.stem:
            errors.append(f"{path.stem}: the file name and the ID differ")
        seen.add(control_id)
        errors += [f"{path.stem}: {error}" for error in _record_errors(record, specs)]
    errors += [f"{control_id}: no record" for control_id in sorted(specs.keys() - seen)]
    return errors


def main() -> int:
    errors = check(Path(__file__).resolve().parent.parent / "controls")
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

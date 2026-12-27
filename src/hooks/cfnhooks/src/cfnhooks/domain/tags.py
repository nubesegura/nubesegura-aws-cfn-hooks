"""Which resources of a template lack a tag key (requirement 4).

A template holds expressions, not values. Only a literal or a parameter is judged, and only
Equals, Not, And, Or and Condition are solved. Whatever else decides an answer leaves the
resource "not resolved", which is never a finding.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cfnhooks.domain.result import EvaluationError, Reason
from cfnhooks.domain.tag_types import TAG_PROPERTIES, TAGGABLE, UNTAGGABLE, WRAPPED_TAGS

_MASKED = "****"
_SSM_TYPE = "AWS::SSM::Parameter::Value<"
_NO_VALUE = {"Ref": "AWS::NoValue"}
_MAX_DEPTH = 20


@dataclass(frozen=True)
class Parameter:
    """A parameter of the stack. Resolved is the value behind an SSM parameter name."""

    value: str
    resolved: str | None = None


@dataclass(frozen=True)
class Judgment:
    """Logical IDs that lack the key, and those where it cannot be told."""

    lacking: tuple[str, ...]
    unresolved: tuple[str, ...]
    # Logical ID and type of the AWS resources whose type is not in the schemas. Ignored.
    unknown: tuple[tuple[str, str], ...] = ()


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _is_expression(value: object) -> bool:
    if not isinstance(value, Mapping) or len(value) != 1:
        return False
    name = str(next(iter(value)))
    return name in ("Ref", "Condition") or name.startswith("Fn::")


def _text(value: object) -> str | None:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value) if isinstance(value, str | int | float) else None


class _Template:
    def __init__(
        self,
        template: Mapping[str, Any],
        parameters: Mapping[str, Parameter],
        pseudo: Mapping[str, str],
    ) -> None:
        self._declared = _mapping(template.get("Parameters"))
        self._conditions = _mapping(template.get("Conditions"))
        self._parameters = parameters
        self._pseudo = pseudo
        self._solved: dict[str, bool | None] = {}

    def is_hidden(self, name: str) -> bool:
        no_echo = _mapping(self._declared.get(name)).get("NoEcho")
        parameter = self._parameters.get(name)
        return str(no_echo).lower() == "true" or (
            parameter is not None and parameter.value == _MASKED
        )

    def value(self, node: object) -> str | None:
        """Return the text of a literal or a parameter, or None when it cannot be told."""
        if not _is_expression(node):
            return _text(node)
        name = _mapping(node).get("Ref")
        if not isinstance(name, str):
            return None
        if name in self._pseudo:
            return self._pseudo[name]
        parameter = self._parameters.get(name)
        if parameter is None or name not in self._declared or self.is_hidden(name):
            return None
        kind = str(_mapping(self._declared[name]).get("Type"))
        return parameter.resolved if kind.startswith(_SSM_TYPE) else parameter.value

    def condition(self, name: str, depth: int = 0) -> bool | None:
        if name not in self._solved:
            # Set first, so that a condition that refers to itself stays unknown.
            self._solved[name] = None
            self._solved[name] = self._solve(self._conditions.get(name), depth)
        solved: bool | None = self._solved[name]
        return solved

    def _solve(self, node: object, depth: int) -> bool | None:
        if depth > _MAX_DEPTH or not isinstance(node, Mapping) or len(node) != 1:
            return None
        ((operator, operand),) = node.items()
        if operator == "Condition":
            return self.condition(str(operand), depth + 1)
        if not isinstance(operand, list) or not operand:
            return None
        if operator == "Fn::Equals" and len(operand) == 2:
            left, right = (None if item is None else self.value(item) for item in operand)
            return None if left is None or right is None else left == right
        results = [self._solve(item, depth + 1) for item in operand]
        if operator == "Fn::Not":
            return None if results[0] is None else not results[0]
        if operator in ("Fn::And", "Fn::Or"):
            decisive = bool(operator == "Fn::Or")
            if decisive in results:
                return decisive
            return None if None in results else not decisive
        return None

    def _entries(self, tags: object) -> list[tuple[object, object]] | None:
        """Return key and value of each tag, or None when the whole list is an expression."""
        if tags is None or tags == _NO_VALUE:
            return []
        if _is_expression(tags):
            return None
        if isinstance(tags, Mapping):
            return list(tags.items())
        if not isinstance(tags, list):
            return None
        entries: list[tuple[object, object]] = []
        for item in tags:
            if item == _NO_VALUE:
                continue
            if _is_expression(item) or not isinstance(item, Mapping):
                entries.append((item, None))
            else:
                entries.append((item.get("Key"), item.get("Value")))
        return entries

    def has_tag(self, kind: str, properties: object, key: str) -> bool | None:
        if properties is None:
            return False
        if _is_expression(properties) or not isinstance(properties, Mapping):
            return None
        name = TAG_PROPERTIES.get(kind, "Tags")
        tags = properties.get(name)
        if name == "TagSpecifications" and isinstance(tags, list):
            groups = [self.has_tag("", item, key) for item in tags]
            return True if True in groups else None if None in groups else False
        if kind in WRAPPED_TAGS and isinstance(tags, Mapping) and not _is_expression(tags):
            tags = tags.get(WRAPPED_TAGS[kind])
        entries = self._entries(tags)
        if entries is None:
            return None
        unknown = False
        for entry_key, value in entries:
            found = self.value(entry_key)
            if found is None:
                unknown = True
            # A hidden or computed value counts as present; an empty one does not.
            elif found == key and self.value(value) != "":
                return None if self._is_computed(value) else True
        return None if unknown else False

    def _is_computed(self, node: object) -> bool:
        if not _is_expression(node):
            return False
        name = _mapping(node).get("Ref")
        hidden = isinstance(name, str) and name in self._parameters and self.is_hidden(name)
        return not hidden and self.value(node) is None


def judge(
    template: Mapping[str, Any],
    parameters: Mapping[str, Parameter],
    pseudo: Mapping[str, str],
    key: str,
) -> Judgment:
    """Look at every resource known to accept tags that the operation will create."""
    resources = template.get("Resources")
    if not isinstance(resources, Mapping):
        raise EvaluationError(Reason.TEMPLATE)
    solver = _Template(template, parameters, pseudo)
    lacking: list[str] = []
    unresolved: list[str] = []
    unknown: list[tuple[str, str]] = []
    for logical_id, resource in resources.items():
        kind = resource.get("Type") if isinstance(resource, Mapping) else None
        if not isinstance(kind, str):
            raise EvaluationError(Reason.TEMPLATE)
        if not kind.startswith("AWS::") or kind in UNTAGGABLE:
            continue
        condition = resource.get("Condition")
        created = True if condition is None else solver.condition(str(condition))
        if created is False:
            continue
        if kind not in TAGGABLE:
            unknown.append((str(logical_id), kind))
            continue
        has = solver.has_tag(kind, resource.get("Properties"), key)
        if has is None or (has is False and created is None):
            unresolved.append(str(logical_id))
        elif has is False:
            lacking.append(str(logical_id))
    return Judgment(tuple(lacking), tuple(unresolved), tuple(unknown))

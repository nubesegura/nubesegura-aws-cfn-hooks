"""What a control is."""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from cfnhooks.domain.modes import Env, Target
from cfnhooks.domain.result import Verdict


class AccountReads(Protocol):
    """Read-only facts of the account. Failures raise EvaluationError."""

    def subnet_zones(self, subnet_ids: Sequence[str]) -> Mapping[str, str]:
        """Return the availability zone ID of each subnet."""
        ...


@dataclass(frozen=True)
class ControlSpec:
    control_id: str
    title: str
    severity: str
    environments: frozenset[Env]
    target: Target
    resource_types: frozenset[str]
    finding_reason: str
    remediation: str
    evidence_pattern: re.Pattern[str]


@dataclass(frozen=True)
class Control:
    spec: ControlSpec
    evaluate: Callable[[Mapping[str, Any], AccountReads], Verdict]


@dataclass(frozen=True)
class TagControl:
    """A tag of the complete stack. The engine reads the stack once for all of them."""

    spec: ControlSpec
    tag_key: str


AnyControl = Control | TagControl

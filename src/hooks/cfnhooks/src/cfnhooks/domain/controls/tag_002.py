"""SC-AWS-TAG-002: the stack, or every resource that accepts tags, has the tag project-name."""

import re

from cfnhooks.domain.control import ControlSpec, TagControl
from cfnhooks.domain.modes import Env, Target

_KEY = "project-name"

CONTROL = TagControl(
    ControlSpec(
        control_id="SC-AWS-TAG-002",
        title="Stacks should carry the project-name tag",
        severity="LOW",
        environments=frozenset({Env.DEV, Env.PROD}),
        target=Target.STACK,
        resource_types=frozenset({"STACK"}),
        finding_reason=(
            "The stack lacks the tag and at least one resource that accepts tags does not have it."
        ),
        remediation=(
            "Add the tag project-name, with the name of the project, to the stack or to every "
            "resource that accepts tags."
        ),
        evidence_pattern=re.compile(_KEY),
    ),
    _KEY,
)

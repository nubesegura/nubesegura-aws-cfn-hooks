"""SC-AWS-TAG-001: the stack, or every resource that accepts tags, has the tag repo-name."""

import re

from cfnhooks.domain.control import ControlSpec, TagControl
from cfnhooks.domain.modes import Env, Target

_KEY = "repo-name"

CONTROL = TagControl(
    ControlSpec(
        control_id="SC-AWS-TAG-001",
        title="Stacks should carry the repo-name tag",
        severity="LOW",
        environments=frozenset({Env.DEV, Env.PROD}),
        target=Target.STACK,
        resource_types=frozenset({"STACK"}),
        finding_reason=(
            "The stack lacks the tag and at least one resource that accepts tags does not have it."
        ),
        remediation=(
            "Add the tag repo-name, with the name of the repository, to the stack or to every "
            "resource that accepts tags."
        ),
        evidence_pattern=re.compile(_KEY),
    ),
    _KEY,
)

"""Kubernetes versions as templates write them."""

import re

from cfnhooks.domain.control import AccountReads
from cfnhooks.domain.result import Compliant, Finding, Verdict

VERSION = re.compile(r"[0-9]{1,2}\.[0-9]{1,3}")
# A number with a single decimal may have lost a zero: 1.30 and 1.3 are the same number.
_EXACT_NUMBER = re.compile(r"[0-9]{1,2}\.[0-9]{2,3}")


def version_text(value: object) -> str | None:
    """Return the version the template names, or None when it cannot be told."""
    if isinstance(value, float):
        value = repr(value)
        return value if _EXACT_NUMBER.fullmatch(value) else None
    return value if isinstance(value, str) and VERSION.fullmatch(value) else None


def support_verdict(version: str, reads: AccountReads) -> Verdict:
    return Compliant() if version in reads.eks_standard_versions() else Finding(version)

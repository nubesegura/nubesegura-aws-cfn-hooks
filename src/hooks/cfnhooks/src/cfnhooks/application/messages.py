"""The only builder of answers and emails. It accepts typed results, never event data."""

from collections.abc import Sequence
from dataclasses import dataclass

from cfnhooks.domain.control import ControlSpec
from cfnhooks.domain.result import Reason, Subject

_SUBJECT_LIMIT = 100
_ANSWER_LIMIT = 4000
_RESOURCE_LIMIT = 10
ALL_PASSED = "All applicable controls passed."


@dataclass(frozen=True)
class Email:
    subject: str
    body: str


@dataclass(frozen=True)
class FindingResult:
    spec: ControlSpec
    evidence: str
    parent_unknown: bool = False


@dataclass(frozen=True)
class TagFinding:
    spec: ControlSpec
    tag_key: str
    resources: tuple[str, ...]


@dataclass(frozen=True)
class Failure:
    """A control, or the engine when the control ID is empty, that hit an error."""

    reason: Reason
    control_id: str = ""
    aws_code: str = ""


def _email(subject: str, lines: Sequence[str]) -> Email:
    return Email(subject[:_SUBJECT_LIMIT], "\n".join(lines) + "\n")


def _location(subject: Subject) -> list[str]:
    return [
        f"Account: {subject.account_id}",
        f"Region: {subject.region}",
        f"Stack: {subject.stack}",
        f"Resource: {subject.logical_id} ({subject.resource_type})",
    ]


def _note(finding: FindingResult) -> str:
    if finding.parent_unknown:
        return " (parent stack unknown: exceptions were searched with the full stack name)"
    return ""


def finding_email(
    subject: Subject, finding: FindingResult, stopped: bool, portal_url: str
) -> Email:
    spec = finding.spec
    lines = [
        f"Control: {spec.control_id} - {spec.title}",
        f"Severity: {spec.severity}",
        *_location(subject),
        f"Reason: {spec.finding_reason} Evidence: {finding.evidence}{_note(finding)}",
        f"Operation stopped: {'yes' if stopped else 'no'}",
        f"How to correct: {spec.remediation}",
    ]
    if portal_url:
        lines.append(f"Details: {portal_url.rstrip('/')}/controls/{spec.control_id}")
    return _email(f"[cfnhooks] {spec.control_id} finding in {subject.stack}", lines)


def _affected(findings: Sequence[TagFinding]) -> str:
    """The first resources that lack any of the missing tags, in the order of the template."""
    names = list(dict.fromkeys(name for finding in findings for name in finding.resources))
    shown = ", ".join(names[:_RESOURCE_LIMIT])
    rest = len(names) - _RESOURCE_LIMIT
    return f"{shown} and {rest} more" if rest > 0 else shown


def tag_email(
    subject: Subject, findings: Sequence[TagFinding], stopped: bool, portal_url: str
) -> Email:
    """One email for the stack, whatever the number of missing tags."""
    lines = [f"Control: {f.spec.control_id} - {f.spec.title}" for f in findings]
    lines += [
        f"Severity: {', '.join(dict.fromkeys(f.spec.severity for f in findings))}",
        *_location(subject),
        f"Missing tags: {', '.join(f.tag_key for f in findings)}",
        f"Affected resources: {_affected(findings)}",
        f"Reason: {findings[0].spec.finding_reason}",
        f"Operation stopped: {'yes' if stopped else 'no'}",
    ]
    lines += [f"How to correct: {f.spec.remediation}" for f in findings]
    if portal_url:
        base = portal_url.rstrip("/")
        lines += [f"Details: {base}/controls/{f.spec.control_id}" for f in findings]
    ids = " ".join(f.spec.control_id for f in findings)
    return _email(f"[cfnhooks] {ids} finding in {subject.stack}", lines)


def error_email(subject: Subject, failures: Sequence[Failure], suppressed: int) -> Email:
    lines = ["The hook could not do part of its work.", *_location(subject)]
    for failure in failures:
        code = f" AWS error code: {failure.aws_code}" if failure.aws_code else ""
        lines.append(f"Control: {failure.control_id or 'engine'} Reason: {failure.reason}{code}")
    lines.append(f"Suppressed since the last email: {suppressed}")
    return _email(f"[cfnhooks] execution error in {subject.stack}", lines)


def answer_message(
    findings: Sequence[FindingResult],
    failures: Sequence[Failure],
    tags: Sequence[TagFinding] = (),
    passed: str = ALL_PASSED,
) -> str:
    parts = [
        f"COULD NOT EVALUATE {failure.control_id or 'engine'}: {failure.reason}"
        for failure in failures
    ]
    parts += [
        f"{f.spec.control_id}: {f.spec.finding_reason} Evidence: {f.evidence}{_note(f)}. "
        f"How to correct: {f.spec.remediation}"
        for f in findings
    ]
    parts += [
        f"{f.spec.control_id}: {f.spec.finding_reason} Missing tag: {f.tag_key}. "
        f"Resources: {_affected([f])}. How to correct: {f.spec.remediation}"
        for f in tags
    ]
    return " | ".join(parts)[:_ANSWER_LIMIT] if parts else passed

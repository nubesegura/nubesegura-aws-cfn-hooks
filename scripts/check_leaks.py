"""Fails when a file that can be committed holds what must not be published.

Account, organization, organizational unit and root IDs, email addresses, and a control set to
FAIL outside the tests: dev never uses FAIL, so such a line states a prod mode.
"""

import re
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

# Obviously fake identifiers that tests and samples may use.
FAKE_ACCOUNTS = frozenset({"000000000000", "111111111111", "123456789012"})
FAKE_DOMAINS = frozenset({"example.com", "example.org", "example.net", "example.invalid"})

FAKE_ORG_IDS = frozenset({"o-0000000000", "ou-0000-00000000", "r-0000"})

_ORG_IDS = {
    "organization ID": re.compile(r"(?<![A-Za-z0-9-])o-[a-z0-9]{10,32}(?![A-Za-z0-9-])"),
    "organizational unit ID": re.compile(
        r"(?<![A-Za-z0-9-])ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}(?![A-Za-z0-9-])"
    ),
    "root ID": re.compile(r"(?<![A-Za-z0-9-])r-[a-z0-9]{4}(?![A-Za-z0-9-])"),
}
# A short gap between the name of a control and FAIL, so that prose does not match.
_PROD_MODE = re.compile(
    r"(?:Mode(?:S3005|Rds003|Lambda002|Eks002|Eks003|Cloudfront002|Cloudfront003|Tag001|Tag002)"
    r"|SC-AWS-[A-Z0-9]+-[0-9]{3})"
    r"(?:,\s*ParameterValue=|[\s\"':=]{1,6})FAIL\b"
)
_ACCOUNT = re.compile(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})")


def _kinds(line: str, in_tests: bool) -> list[str]:
    kinds = []
    if set(_ACCOUNT.findall(line)) - FAKE_ACCOUNTS:
        kinds.append("account ID")
    if {domain.lower() for domain in _EMAIL.findall(line)} - FAKE_DOMAINS:
        kinds.append("email address")
    kinds += [k for k, p in _ORG_IDS.items() if set(p.findall(line)) - FAKE_ORG_IDS]
    if not in_tests and _PROD_MODE.search(line):
        kinds.append("prod mode")
    return kinds


def scan(paths: Iterable[Path]) -> list[str]:
    """Return one line per finding, without repeating the value found."""
    findings: list[str] = []
    for path in paths:
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        lines = data.decode("utf-8", errors="replace").splitlines()
        findings += [
            f"{path}:{number}: {kind}"
            for number, line in enumerate(lines, 1)
            for kind in _kinds(line, "tests" in path.parts)
        ]
    return findings


def main() -> int:
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],  # noqa: S607
        capture_output=True,
        check=True,
        text=True,
    )
    findings = scan(Path(name) for name in listed.stdout.split("\0") if name)
    for finding in findings:
        print(finding)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())

"""Template checks that cfn-lint does not make. Usage: check_templates.py [directory]"""

import base64
import pathlib
import re
import sys

from package_tool import CONFIG, config_hash

SECURITY = ["S3005", "Rds003", "Lambda002", "Eks002", "Eks003", "Cloudfront002", "Cloudfront003"]
MODES = [*SECURITY, "Tag001", "Tag002"]
LIMIT = 51_200


def member_errors(text: str) -> list[str]:
    errors = []
    rules = re.search(r"(?ms)^Rules:\n(.*?)^(?=\S)", text)
    body = rules[1] if rules else ""
    if "RuleCondition: !Equals [!Ref EnvType, dev]" not in body:
        errors.append("no rule for dev")
    for name in MODES:
        block = re.search(rf"(?m)^  Mode{name}:\n((?:    .*\n)+)", text)
        if block is None or "AllowedValues: [WARN, FAIL]" not in block[1] or "Default:" in block[1]:
            errors.append(f"Mode{name}: missing, open or with a default")
        if f"Assert: !Equals [!Ref Mode{name}, WARN]" not in body:
            errors.append(f"Mode{name}: dev with FAIL is not rejected")
        if f"${{Mode{name}}}" not in "".join(re.findall(r"(?m)^      Description: !Sub .*$", text)):
            errors.append(f"Mode{name}: not in the version description")
    defaults = dict(
        re.findall(
            r'(?m)^  (PackageHash|PackageCodeSha256):\n(?:    .*\n)*?    Default: "(.*)"$', text
        )
    )
    try:
        encoded = base64.b64encode(bytes.fromhex(defaults.get("PackageHash", "?"))).decode()
    except ValueError:
        encoded = None
    if encoded is None or encoded != defaults.get("PackageCodeSha256"):
        errors.append(
            "PackageHash and PackageCodeSha256 do not match: run scripts/package.sh --release"
        )
    found = CONFIG.search(text)
    if found is None or found[1] != config_hash(text):
        errors.append("stale configuration hash: run scripts/package.sh")
    return errors


def main(directory: pathlib.Path) -> int:
    errors = [
        f"{path.name}: over {LIMIT} bytes"
        for path in sorted(directory.glob("*.yaml"))
        if path.stat().st_size >= LIMIT
    ]
    member = (directory / "member.yaml").read_text(encoding="utf-8")
    errors += [f"member.yaml: {error}" for error in member_errors(member)]
    # The workflow that installs in dev must give the nine modes, all WARN.
    workflow = directory.parent / ".github/workflows/member-dev.yml"
    if workflow.exists():
        text = workflow.read_text(encoding="utf-8")
        missing = [name for name in MODES if f"Mode{name}=WARN" not in text]
        errors += [f"member-dev.yml: Mode{name} is not WARN" for name in missing]
        errors += [
            f"member-dev.yml: {name} is not passed from the template"
            for name in ("PackageHash", "PackageCodeSha256")
            if f'"{name}=$(default_of {name})"' not in text
        ]
    for error in errors:
        print(f"ERROR {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "templates")))

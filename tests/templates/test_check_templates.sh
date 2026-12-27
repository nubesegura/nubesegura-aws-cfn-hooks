#!/usr/bin/env bash
# Each template check must fail on a copy with one defect.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

lint() {
  if command -v cfn-lint >/dev/null; then cfn-lint "$@"; else
    uvx "$(grep -o '^cfn-lint==[0-9.]*' "$root/requirements-dev.lock")" "$@"
  fi
}

fresh() {
  rm -rf "$work/templates"
  cp -r "$root/templates" "$work/templates"
}

# expect <message> <sed expression>
expect() {
  fresh
  sed -i "$2" "$work/templates/member.yaml"
  if output="$(python3 -B "$root/scripts/check_templates.py" "$work/templates")"; then
    echo "FAIL: no error for: $1"
    exit 1
  fi
  if ! grep -qF "$1" <<<"$output"; then
    echo "FAIL: expected '$1', got: $output"
    exit 1
  fi
}

fresh
python3 -B "$root/scripts/check_templates.py" "$work/templates"
expect "stale configuration hash" 's/MemorySize: 512/MemorySize: 1024/'
expect "ModeTag002: missing" '/^  ModeTag002:$/,+2d'
expect "ModeRds003: dev with FAIL" '/Assert: !Equals \[!Ref ModeRds003, WARN\]/,+1d'
expect "over 51200 bytes" "\$a # $(printf 'x%.0s' {1..52000})"

expect "do not match" '/^  PackageHash:$/,/Default:/s/Default: ".*"/Default: "1111111111111111111111111111111111111111111111111111111111111111"/'

# The tag controls change mode together. Evaluates the !Equals conditions and assertions of Rules.
fresh
python3 -B - "$work/templates/member.yaml" <<'PY'
import re, sys

rules = re.search(r"(?ms)^Rules:\n(.*?)^(?=\S)", open(sys.argv[1], encoding="utf-8").read())[1]
equals = r"!Equals \[(!Ref \w+|\w+), (!Ref \w+|\w+)\]"

# Any other way of writing a condition or an assertion fails, so none is silently ignored.
placeholder = '- Assert: !Not [!Equals [!Ref PackageHash, "' + "0" * 64 + '"]]'
unread = [
    line.strip()
    for line in rules.splitlines()
    if re.search(r"(RuleCondition|Assert)[\"' ]*:", line)
    and not re.fullmatch(r" *(- Assert|RuleCondition): " + equals, line)
    and line.strip() != placeholder
]
if unread:
    sys.exit(f"FAIL: the rule test cannot read {unread}")


def accepted(env, first, second):
    values = {"!Ref EnvType": env, "!Ref ModeTag001": first, "!Ref ModeTag002": second}
    # The other modes stay in WARN.
    holds = lambda pair: len({values.get(w, "WARN" if w[0] == "!" else w) for w in pair}) == 1
    for rule in re.split(r"(?m)^  (?=\w+:$)", rules):
        condition = re.search("RuleCondition: " + equals, rule)
        if condition and not holds(condition.groups()):
            continue
        if not all(map(holds, re.findall("Assert: " + equals, rule))):
            return False
    return True


cases = {
    ("dev", "WARN", "WARN"): True,
    ("prod", "WARN", "WARN"): True,
    ("prod", "FAIL", "FAIL"): True,
    ("prod", "FAIL", "WARN"): False,
    ("prod", "WARN", "FAIL"): False,
}
wrong = [case for case, expected in cases.items() if accepted(*case) is not expected]
sys.exit(f"FAIL: wrong verdict of Rules for {wrong}" if wrong else 0)
PY

# The dev workflow must pass the package hashes.
fresh
mkdir -p "$work/.github/workflows"
# The expression is literal text of the workflow.
# shellcheck disable=SC2016
sed 's/"PackageHash=$(default_of PackageHash)"//' "$root/.github/workflows/member-dev.yml" \
  >"$work/.github/workflows/member-dev.yml"
if output="$(python3 -B "$root/scripts/check_templates.py" "$work/templates")" ||
  ! grep -qF "PackageHash is not passed" <<<"$output"; then
  echo "FAIL: a workflow without the package hash was accepted"
  exit 1
fi
rm -rf "$work/.github"

# A release refuses a stray file inside the package.
mkdir -p "$work/release/scripts" "$work/release/src/hooks/cfnhooks/src/cfnhooks"
cp "$root/scripts/package_tool.py" "$work/release/scripts/"
touch "$work/release/src/hooks/cfnhooks/src/cfnhooks/notes.txt"
if output="$(python3 -B "$work/release/scripts/package_tool.py" release-check 2>&1)" ||
  ! grep -qF "notes.txt" <<<"$output"; then
  echo "FAIL: a stray file in the package was accepted"
  exit 1
fi

fresh
sed -i 's/RetentionInDays: 90/RetentionInDays: ninety/' "$work/templates/member.yaml"
if lint "$work/templates/member.yaml" >/dev/null; then
  echo "FAIL: cfn-lint accepted a wrong property value"
  exit 1
fi

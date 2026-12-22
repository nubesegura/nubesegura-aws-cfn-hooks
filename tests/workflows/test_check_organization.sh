#!/usr/bin/env bash
# The check of the organization values, with fake identifiers. They are built from pieces so that the leak check
# does not take them for real ones.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/.github/scripts/check_organization.sh"

o=o- r=r- u=ou-
org="${o}fakeorg000" other="${o}fakeorg111"
base="$org/${r}fk00/${u}fk00-parent00"
one="$base/${u}fk00-target01/*" two="$base/${u}fk00-target02/*"

run() { ORG_ID="$1" ORG_PATHS="$2" bash "$script" 2>&1; }

run "$org" "$one,$two" >/dev/null || {
  echo "FAIL: the good value was rejected"
  exit 1
}

# rejected <case> <expected message> <ORG_ID> <ORG_PATHS>
rejected() {
  local output token
  if output="$(run "$3" "$4")"; then
    echo "FAIL: accepted: $1"
    exit 1
  fi
  if ! grep -qF "$2" <<<"$output"; then
    echo "FAIL: $1: expected '$2', got: $output"
    exit 1
  fi
  while read -r token; do
    if [[ ${#token} -ge 4 ]] && grep -qF -- "$token" <<<"$output"; then
      echo "FAIL: $1: the output holds part of the value"
      exit 1
    fi
  done < <(tr ',/ ' '\n' <<<"$3,$4")
}

form="each path of ORG_PATHS must be"
rejected "one OU level" "$form" "$org" "$org/${r}fk00/${u}fk00-target01/*,$two"
rejected "three OU levels" "$form" "$org" "$base/${u}fk00-middle00/${u}fk00-target01/*,$two"
rejected "no trailing /*" "$form" "$org" "${one%/\*},$two"
rejected "a space" "spaces or line breaks" "$org" "$one, $two"
rejected "a line break" "spaces or line breaks" "$org" "$one,$two"$'\n'
rejected "one path" "exactly two paths" "$org" "$one"
rejected "three paths" "exactly two paths" "$org" "$one,$two,$one"
rejected "repeated path" "repeats the same path" "$org" "$one,$one"
rejected "other organization" "start with ORG_ID" "$org" "$one,$other/${two#*/}"
rejected "different root" "different roots" "$org" "$one,${two/${r}fk00/${r}fk99}"
rejected "different parent" "different parent OUs" "$org" "$one,${two/parent00/parent99}"
rejected "wrong ORG_ID" "not an organization ID" "${r}fk00" "$one,$two"
rejected "empty paths" "ORG_PATHS is empty" "$org" ""
rejected "empty ORG_ID" "ORG_ID is empty" "" "$one,$two"

# The deployment workflow runs the check, unaltered and once, before it gets credentials. The whole step is compared,
# so an added `if`, `continue-on-error` or `|| true` fails too.
workflow="$root/.github/workflows/infra-deploy.yml"
expected="$(
  cat <<'STEP'
      - name: Check the organization values
        env:
          ORG_ID: ${{ secrets.ORG_ID }}
          ORG_PATHS: ${{ secrets.ORG_PATHS }}
        run: bash .github/scripts/check_organization.sh
STEP
)"
step="$(awk '/^      - /{found = /- name: Check the organization values$/} found && !/^[[:space:]]*(#|$)/' "$workflow")"
mentions="$(grep -c 'check_organization' "$workflow" || true)"
if [[ $step != "$expected" || $mentions != 1 ]]; then
  echo "FAIL: infra-deploy.yml must call the check once, in its own unaltered step"
  exit 1
fi
check="$(grep -n 'check_organization' "$workflow" | cut -d: -f1)"
credentials="$(grep -n -m1 'uses: aws-actions/configure-aws-credentials' "$workflow" | cut -d: -f1 || true)"
if [[ -z $credentials || $check -ge $credentials ]]; then
  echo "FAIL: infra-deploy.yml does not check the values before the credentials"
  exit 1
fi
echo "organization values: OK"

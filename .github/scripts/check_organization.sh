#!/usr/bin/env bash
# Checks the organization values (environment ORG_ID and ORG_PATHS) before they reach any policy: a wrong value
# would leave the topic and the package buckets closed to the hooks, or open to other accounts.
# The logs are public: no message holds a value.
set -euo pipefail
export LC_ALL=C

fail() {
  echo "::error::$1"
  exit 1
}

org=${ORG_ID-}
paths=${ORG_PATHS-}
[[ -n $org ]] || fail "ORG_ID is empty"
[[ -n $paths ]] || fail "ORG_PATHS is empty"
[[ $org$paths != *[[:space:]]* ]] || fail "ORG_ID and ORG_PATHS must not hold spaces or line breaks"
[[ $org =~ ^o-[a-z0-9]{10,32}$ ]] || fail "ORG_ID is not an organization ID"
[[ $paths =~ ^[^,]+,[^,]+$ ]] || fail "ORG_PATHS must hold exactly two paths separated by one comma"

first=${paths%,*}
second=${paths#*,}
[[ $first != "$second" ]] || fail "ORG_PATHS repeats the same path"

ou='ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}'
form="^o-[a-z0-9]{10,32}/r-[0-9a-z]{4,32}/$ou/$ou/\*$"
for path in "$first" "$second"; do
  [[ $path =~ $form ]] || fail "each path of ORG_PATHS must be o-<id>/r-<id>/ou-<parent>/ou-<target>/*"
  [[ $path == "$org"/* ]] || fail "each path of ORG_PATHS must start with ORG_ID"
done

IFS=/ read -r _ first_root first_parent _ <<<"$first"
IFS=/ read -r _ second_root second_parent _ <<<"$second"
[[ $first_root == "$second_root" ]] || fail "the two paths of ORG_PATHS have different roots"
[[ $first_parent == "$second_parent" ]] || fail "the two paths of ORG_PATHS have different parent OUs"
echo "Organization values: OK"

#!/usr/bin/env bash
# Builds .aws-sam/package/function.zip, prints its hashes and refreshes the configuration hash of the member
# template. --release also writes the package hashes into the template (the release pull request).
set -euo pipefail
cd "$(dirname "$0")/.."

package=.aws-sam/package/function.zip
template=templates/member.yaml

if [[ ${1:-} == --release ]]; then python3 scripts/package_tool.py release-check; fi
python3 scripts/package_tool.py config-hash "$template"
python3 scripts/package_tool.py build "$package"
if [[ ${1:-} == --release ]]; then
  python3 scripts/package_tool.py hashes "$package" "$template"
else
  python3 scripts/package_tool.py hashes "$package"
fi

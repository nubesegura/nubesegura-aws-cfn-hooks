#!/usr/bin/env bash
# Every check of the CI, for Linux. Run: bash scripts/ci_local.sh
set -euo pipefail
cd "$(dirname "$0")/.."

uv venv --quiet --allow-existing --python 3.15 .venv
uv pip sync --quiet --python .venv/bin/python --require-hashes requirements-dev.lock
# shellcheck disable=SC1091
source .venv/bin/activate
export PYTHONPATH=src/hooks/cfnhooks/src

step() { printf '\n== %s\n' "$*"; "$@"; }

step ruff check .
step ruff format --check .
step mypy
step lint-imports
step pytest -q --cov --cov-report=term
step python scripts/check_catalog.py
# No template uses a transform, so cfn-lint covers them and sam validate is not needed.
if [[ -f scripts/check_templates.sh ]]; then
  step bash scripts/check_templates.sh
elif compgen -G 'templates/*.yaml' >/dev/null; then
  step cfn-lint templates/*.yaml
fi
step bash tests/workflows/test_check_organization.sh
step python scripts/check_leaks.py

printf '\nAll checks passed.\n'

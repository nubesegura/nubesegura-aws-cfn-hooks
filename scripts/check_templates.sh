#!/usr/bin/env bash
# cfn-lint, size, stale configuration hash, modes; then the negative test of each of these checks.
set -euo pipefail
cd "$(dirname "$0")/.."

lint() {
  if command -v cfn-lint >/dev/null; then cfn-lint "$@"; else
    uvx "$(grep -o '^cfn-lint==[0-9.]*' requirements-dev.lock)" "$@"
  fi
}

lint templates/*.yaml
python3 -B scripts/check_templates.py templates
bash tests/templates/test_check_templates.sh
echo "templates: OK"

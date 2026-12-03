#!/usr/bin/env bash
# Static checks, identical locally and in CI (.github/workflows/ci.yml, job "lint"):
#   ruff (syntax errors + pyflakes, target Python 3.8), shellcheck (severity warning),
#   openspec validate --all --strict, YAML parse of .github/.
#
#   tests/lint.sh                       # skips a tool that is not installed, with a note
#   PQC_CI_NO_SKIP=1 tests/lint.sh      # a missing tool is an error (CI)
#
# Tools: pip install -r tests/requirements-lint.txt; shellcheck from your package manager;
# Node.js >= 22.20 for npx (OpenSpec CLI, pinned below).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

OPENSPEC_VERSION=2.1.1   # >= 2 weeks old when pinned; needs Node.js >= 22.20
export OPENSPEC_TELEMETRY=0
rc=0

missing() {
  if [[ "${PQC_CI_NO_SKIP:-}" == 1 ]]; then
    echo "FAIL  $1: not installed" >&2; rc=1
  else
    echo "SKIP  $1: not installed"
  fi
}

step() {  # step <name> <command...>
  local name=$1; shift
  if "$@"; then echo "ok    $name"; else echo "FAIL  $name" >&2; rc=1; fi
}

if command -v ruff >/dev/null; then
  step ruff ruff check --quiet .
else
  missing ruff
fi

if command -v shellcheck >/dev/null; then
  # *.sh plus extensionless files whose first line is a sh/bash shebang
  scripts=()
  while IFS= read -r f; do
    if [[ "$f" == *.sh ]] || { [[ "$f" != *.* ]] && head -n1 -- "$f" | grep -qE '^#!(/usr)?/bin/(env )?(ba)?sh'; }; then
      scripts+=("$f")
    fi
  done < <(git ls-files)
  step "shellcheck (${#scripts[@]} scripts)" shellcheck -S warning "${scripts[@]}"
else
  missing shellcheck
fi

if command -v npx >/dev/null; then
  step openspec npx -y "@fission-ai/openspec@${OPENSPEC_VERSION}" validate --all --strict --no-interactive
else
  missing "npx (OpenSpec CLI)"
fi

if python3 -c 'import yaml' 2>/dev/null; then
  step "yaml (.github)" python3 - <<'PY'
import pathlib, sys, yaml
bad = 0
for p in sorted(pathlib.Path(".github").rglob("*.y*ml")):
    try:
        yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        print("%s: %s" % (p, e), file=sys.stderr)
        bad += 1
sys.exit(1 if bad else 0)
PY
else
  missing "PyYAML"
fi

exit $rc

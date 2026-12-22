#!/usr/bin/env bash
# Strict case-insensitive substring guard rejecting any residual legacy name
# across tracked text files (allowlisting only legal/changelog/sync/this script).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

# Filter out only the exact ci-code.yml invocation line calling this script.
HITS="$(git grep -inI 'moss' -- . \
  ':(exclude)LICENSE' \
  ':(exclude)NOTICE' \
  ':(exclude)CHANGELOG.md' \
  ':(exclude).github/workflows/upstream-sync.yml' \
  ':(exclude)hack/check-no-moss-refs.sh' \
  | grep -vE '^\.github/workflows/ci-code\.yml:[0-9]+:[[:space:]]*run: \./hack/check-no-moss-refs\.sh$' \
  || true)"

if [[ -n "${HITS}" ]]; then
  echo "${HITS}"
  echo "error: forbidden legacy substring found above (see DAB-741)" >&2
  exit 1
fi
echo "check-no-moss-refs.sh: PASSED (0 hits)"

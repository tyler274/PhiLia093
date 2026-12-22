#!/usr/bin/env bash
# Run unbounded Verus SMT proofs under formal/verus/*.rs.
#
# Uses VERUS_BIN if set, otherwise looks up the cached Verus binary under
# ~/.cache/moss-verus/0.2026.12.13.c2ee748/verus-x86-linux/verus.
# Explicitly sets RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu (overridable
# via VERUS_RUSTUP_TOOLCHAIN) so Verus runs with its matching rustc even when
# PhiLia093 pins rust-toolchain.toml to 1.99.1.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERUS_DIR="${ROOT_DIR}/formal/verus"
VERUS_BIN="${VERUS_BIN:-${HOME}/.cache/moss-verus/0.2026.12.13.c2ee748/verus-x86-linux/verus}"
VERUS_RUSTUP_TOOLCHAIN="${VERUS_RUSTUP_TOOLCHAIN:-1.100.1-x86_64-unknown-linux-gnu}"

if [[ ! -x "${VERUS_BIN}" ]]; then
  echo "run-verus.sh: Verus binary not found or not executable: ${VERUS_BIN}" >&2
  echo "run-verus.sh: set VERUS_BIN=/path/to/verus to override." >&2
  exit 1
fi

mapfile -t VERUS_FILES < <(find "${VERUS_DIR}" -maxdepth 2 -name '*.rs' | sort)
if [[ "${#VERUS_FILES[@]}" -eq 0 ]]; then
  echo "run-verus.sh: no .rs files found under ${VERUS_DIR}" >&2
  exit 1
fi

FAILURES=0
for f in "${VERUS_FILES[@]}"; do
  # Reject explicit proof escapes (assume/admit/unsafe) outside comments.
  if grep -nE '(^|[^A-Za-z0-9_])(assume|admit|unsafe)([^A-Za-z0-9_]|$)' "${f}" \
    | grep -vE '^[0-9]+:[[:space:]]*//' | grep -q .; then
    echo "run-verus.sh: forbidden token (assume/admit/unsafe) in ${f}" >&2
    FAILURES=$((FAILURES + 1))
    continue
  fi
  echo "=== Verus: ${f#"${ROOT_DIR}/"} ==="
  if ! RUSTUP_TOOLCHAIN="${VERUS_RUSTUP_TOOLCHAIN}" "${VERUS_BIN}" "${f}"; then
    FAILURES=$((FAILURES + 1))
  fi
done

if [[ "${FAILURES}" -ne 0 ]]; then
  echo "run-verus.sh: FAILED (${FAILURES} file(s))" >&2
  exit 1
fi
echo "run-verus.sh: PASSED (${#VERUS_FILES[@]} file(s), toolchain=${VERUS_RUSTUP_TOOLCHAIN})"

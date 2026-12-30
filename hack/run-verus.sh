#!/usr/bin/env bash
# Run unbounded Verus SMT proofs under formal/verus/*.rs.
#
# Uses VERUS_BIN if set, otherwise looks up the cached Verus binary under
# ${VERUS_CACHE_DIR:-${HOME}/.cache/elysia-verus}/0.2026.12.13.c2ee748/verus-x86-linux/verus,
# downloading and SHA-256-verifying the pinned release archive if absent.
# Explicitly sets RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu (overridable
# via VERUS_RUSTUP_TOOLCHAIN) so Verus runs with its matching rustc even when
# PhiLia093 pins rust-toolchain.toml to 1.99.1.
set -euo pipefail

VERUS_TAG="release/0.2026.12.13.c2ee748"
VERUS_ARCHIVE="verus-0.2026.12.13.c2ee748-x86-linux.zip"
VERUS_SHA256="89abcab3d7c28414c3f6b8a438e67a5d1f45d4432e67a6f565130be60d76e865"
VERUS_URL="https://github.com/verus-lang/verus/releases/download/${VERUS_TAG}/${VERUS_ARCHIVE}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERUS_DIR="${ROOT_DIR}/formal/verus"
CACHE_DIR="${VERUS_CACHE_DIR:-${HOME}/.cache/elysia-verus}"
INSTALL_DIR="${CACHE_DIR}/0.2026.12.13.c2ee748"
VERUS_BIN="${VERUS_BIN:-${INSTALL_DIR}/verus-x86-linux/verus}"
VERUS_RUSTUP_TOOLCHAIN="${VERUS_RUSTUP_TOOLCHAIN:-1.100.1-x86_64-unknown-linux-gnu}"

if [[ ! -x "${VERUS_BIN}" ]]; then
  mkdir -p "${CACHE_DIR}"
  ARCHIVE_PATH="${CACHE_DIR}/${VERUS_ARCHIVE}"
  if [[ ! -f "${ARCHIVE_PATH}" ]]; then
    echo "run-verus.sh: downloading ${VERUS_ARCHIVE}..."
    curl -fL --retry 3 -o "${ARCHIVE_PATH}.tmp" "${VERUS_URL}"
    mv "${ARCHIVE_PATH}.tmp" "${ARCHIVE_PATH}"
  fi
  echo "run-verus.sh: verifying SHA-256 of ${VERUS_ARCHIVE}..."
  echo "${VERUS_SHA256}  ${ARCHIVE_PATH}" | sha256sum -c -
  rm -rf "${INSTALL_DIR}"
  mkdir -p "${INSTALL_DIR}"
  if command -v unzip >/dev/null 2>&1; then
    unzip -q -o "${ARCHIVE_PATH}" -d "${INSTALL_DIR}"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -m zipfile -e "${ARCHIVE_PATH}" "${INSTALL_DIR}"
  else
    echo "run-verus.sh: neither unzip nor python3 available to extract ${ARCHIVE_PATH}" >&2
    exit 1
  fi
  chmod +x "${VERUS_BIN}" "${INSTALL_DIR}/verus-x86-linux/z3" "${INSTALL_DIR}/verus-x86-linux/rust_verify" || true
fi

if command -v rustup >/dev/null 2>&1; then
  if ! rustup toolchain list | grep -q "^${VERUS_RUSTUP_TOOLCHAIN}"; then
    echo "run-verus.sh: installing rustup toolchain ${VERUS_RUSTUP_TOOLCHAIN}..."
    rustup toolchain install "${VERUS_RUSTUP_TOOLCHAIN}"
  fi
fi

mapfile -t VERUS_FILES < <(
  {
    if [[ -d "${VERUS_DIR}" ]]; then
      find "${VERUS_DIR}" -maxdepth 2 -name '*.rs'
    fi
    if [[ -d "${ROOT_DIR}/crates" ]]; then
      find "${ROOT_DIR}/crates" -path "${ROOT_DIR}/crates/xtask/*" -prune -o -path '*/proofs/verus/*.rs' -print
    fi
  } | sort -u
)
if [[ "${#VERUS_FILES[@]}" -eq 0 ]]; then
  echo "run-verus.sh: no .rs proof files found under formal/verus/ or crates/*/proofs/verus/" >&2
  exit 1
fi

FAILURES=0
for f in "${VERUS_FILES[@]}"; do
  # Reject explicit proof escapes (assume/admit/external_body/unsafe/axiom) outside comments.
  if grep -nE '(^|[^A-Za-z0-9_])(assume|admit|external_body|unsafe|axiom)([^A-Za-z0-9_]|$)' "${f}" \
    | grep -vE '^[0-9]+:[[:space:]]*//' | grep -q .; then
    echo "run-verus.sh: forbidden token (assume/admit/external_body/unsafe/axiom) in ${f}" >&2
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

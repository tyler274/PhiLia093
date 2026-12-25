#!/usr/bin/env bash
# Proof-hygiene and formal-verification ratchet for PhiLia093 against
# formal/proof-ratchet.json (schema philia093-proof-ratchet/v2).
#
# Checks floors (Verus, Kani, Loom, Lean, host tests, pure-safe %) and
# ceilings (Verus escapes, Kani assume, Lean escapes, ungated Loom imports,
# TCB %, UEFI unsafe tokens).
# Pass --update to lock in upward gains (refuses regressions without --allow-relax).
# Pass --self-test to run scripts/test_proof_ratchet.py offline.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY_ARGS=()

for arg in "$@"; do
  case "${arg}" in
    --self-test)
      exec python3 -W error -B "${ROOT_DIR}/scripts/test_proof_ratchet.py" -v
      ;;
    --update|--allow-relax)
      PY_ARGS+=("${arg}")
      ;;
    -h|--help)
      sed -n '2,9p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "proof-ratchet.sh: unknown argument: ${arg}" >&2
      exit 2
      ;;
  esac
done

exec python3 -W error -B "${ROOT_DIR}/scripts/proof_ratchet.py" --repo-root "${ROOT_DIR}" "${PY_ARGS[@]}"

#!/usr/bin/env bash
# Proof-hygiene ratchet for PhiLia093 against formal/proof-ratchet.json.
#
# Checks that Verus proof fns, Kani harnesses, Loom tests, Lean theorems, and
# host unit tests never regress below recorded baselines.
# Pass --update to lock in upward gains.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RATCHET_FILE="${ROOT_DIR}/formal/proof-ratchet.json"
UPDATE=0

for arg in "$@"; do
  case "${arg}" in
    --update) UPDATE=1 ;;
    -h|--help)
      sed -n '2,6p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "proof-ratchet.sh: unknown argument: ${arg}" >&2
      exit 2
      ;;
  esac
done

count_matches() {
  local pattern="$1"
  shift
  local n
  n="$(grep -rnE "${pattern}" "$@" 2>/dev/null | wc -l | tr -d ' ')"
  echo "${n}"
}

KANI_NOW="$(count_matches '#\[kani::proof\]' "${ROOT_DIR}/crates")"
LOOM_NOW="$(count_matches 'loom::model' "${ROOT_DIR}/crates")"
HOST_TESTS_NOW="$(count_matches '#\[test\]' "${ROOT_DIR}/crates")"
VERUS_NOW="$(count_matches '^[[:space:]]*(pub[[:space:]]+)?proof[[:space:]]+fn[[:space:]]+' "${ROOT_DIR}/formal/verus")"
LEAN_NOW="$(count_matches '^theorem[[:space:]]+' "${ROOT_DIR}/formal/lean")"

if [[ "${UPDATE}" -eq 1 ]]; then
  cat > "${RATCHET_FILE}" <<EOF
{
  "schema": "philia093-proof-ratchet/v1",
  "verus_proof_fns": ${VERUS_NOW},
  "kani_harnesses": ${KANI_NOW},
  "loom_tests": ${LOOM_NOW},
  "lean_theorems": ${LEAN_NOW},
  "host_tests": ${HOST_TESTS_NOW}
}
EOF
  echo "proof-ratchet.sh: updated ${RATCHET_FILE} (verus=${VERUS_NOW}, kani=${KANI_NOW}, loom=${LOOM_NOW}, lean=${LEAN_NOW}, host_tests=${HOST_TESTS_NOW})"
  exit 0
fi

if [[ ! -f "${RATCHET_FILE}" ]]; then
  echo "proof-ratchet.sh: missing ${RATCHET_FILE}" >&2
  exit 1
fi

read_floor() {
  local key="$1"
  awk -F: -v k="\"${key}\"" '$1 ~ k { gsub(/[^0-9]/, "", $2); print $2; exit }' "${RATCHET_FILE}"
}

VERUS_MIN="$(read_floor verus_proof_fns)"
KANI_MIN="$(read_floor kani_harnesses)"
LOOM_MIN="$(read_floor loom_tests)"
LEAN_MIN="$(read_floor lean_theorems)"
HOST_MIN="$(read_floor host_tests)"

echo "=== PhiLia093 Proof Ratchet ==="
printf '  verus_proof_fns: %d (floor %d)\n' "${VERUS_NOW}" "${VERUS_MIN}"
printf '  kani_harnesses:  %d (floor %d)\n' "${KANI_NOW}" "${KANI_MIN}"
printf '  loom_tests:      %d (floor %d)\n' "${LOOM_NOW}" "${LOOM_MIN}"
printf '  lean_theorems:   %d (floor %d)\n' "${LEAN_NOW}" "${LEAN_MIN}"
printf '  host_tests:      %d (floor %d)\n' "${HOST_TESTS_NOW}" "${HOST_MIN}"

FAIL=0
check_floor() {
  local name="$1" now="$2" min="$3"
  if [[ "${now}" -lt "${min}" ]]; then
    echo "FAIL  ${name} regressed: ${now} < ${min}" >&2
    FAIL=1
  elif [[ "${now}" -gt "${min}" ]]; then
    echo "NOTE  ${name} rose: ${min} -> ${now}"
  fi
}

check_floor verus_proof_fns "${VERUS_NOW}" "${VERUS_MIN}"
check_floor kani_harnesses "${KANI_NOW}" "${KANI_MIN}"
check_floor loom_tests "${LOOM_NOW}" "${LOOM_MIN}"
check_floor lean_theorems "${LEAN_NOW}" "${LEAN_MIN}"
check_floor host_tests "${HOST_TESTS_NOW}" "${HOST_MIN}"

if [[ "${FAIL}" -ne 0 ]]; then
  exit 1
fi
echo "proof-ratchet.sh: PASSED"

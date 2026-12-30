#!/usr/bin/env bash
# Validate PhiLia093 pure-core Lean 4 challenge modules.
#
# Flags:
#   --require-lean     Fail if `lean` is not available on PATH.
#   --check-links      Verify Rust cross-reference paths in formal/lean/README.md.
#   --export-ndjson D  Export each Lean module via `leanexport` (NDJSON 3.1.0) into D.
#   --json             Emit a machine-readable JSON summary.
#   --self-test        Run offline self-tests covering comment stripping and token rejection.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LEAN_DIR="${ROOT_DIR}/formal/lean"
README_FILE="${LEAN_DIR}/README.md"

REQUIRE_LEAN=0
CHECK_LINKS=0
JSON_OUT=0
SELF_TEST=0
EXPORT_DIR=""

while [[ $# -gt 0 ]]; do
  arg="$1"
  case "${arg}" in
    --require-lean) REQUIRE_LEAN=1 ;;
    --check-links) CHECK_LINKS=1 ;;
    --json) JSON_OUT=1 ;;
    --self-test) SELF_TEST=1 ;;
    --export-ndjson)
      shift
      if [[ $# -eq 0 ]]; then
        echo "check-lean.sh: --export-ndjson requires a directory argument" >&2
        exit 2
      fi
      EXPORT_DIR="$1"
      ;;
    --export-ndjson=*) EXPORT_DIR="${arg#*=}" ;;
    -h|--help)
      sed -n '2,10p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "check-lean.sh: unknown argument: ${arg}" >&2
      exit 2
      ;;
  esac
  shift
done

# Strip Lean line comments (`-- ...`) and block comments (`/- ... -/`),
# preserving newlines so diagnostics remain line-accurate.
strip_lean_comments() {
  awk '
    {
      line = $0
      out = ""
      i = 1
      len = length(line)
      while (i <= len) {
        two = substr(line, i, 2)
        if (depth > 0) {
          if (two == "/-") {
            depth++
            i += 2
          } else if (two == "-/") {
            depth--
            i += 2
          } else {
            i++
          }
        } else {
          if (two == "/-") {
            depth++
            i += 2
          } else if (two == "--") {
            break
          } else {
            out = out substr(line, i, 1)
            i++
          }
        }
      }
      print out
    }
  ' "$1"
}

check_forbidden_tokens() {
  local file="$1"
  local stripped
  stripped="$(strip_lean_comments "${file}")"
  local hits
  hits="$(printf '%s\n' "${stripped}" | grep -nE '(^|[^A-Za-z0-9_])(sorry|admit|axiom|unsafe|implemented_by|extern|sorryAx|ofReduceBool|trustCompiler)([^A-Za-z0-9_]|$)' || true)"
  if [[ -n "${hits}" ]]; then
    echo "check-lean.sh: forbidden token(s) in ${file}:" >&2
    printf '%s\n' "${hits}" >&2
    return 1
  fi
  return 0
}

check_axioms_for_file() {
  local file="$1"
  local tmp_file
  tmp_file="$(mktemp /tmp/philia_lean_axioms_XXXXXX.lean)"
  cp "${file}" "${tmp_file}"

  local ns
  ns="$(awk '/^namespace[[:space:]]+/ { print $2; exit }' "${file}")"
  local thms=()
  while IFS= read -r thm; do
    [[ -n "${thm}" ]] && thms+=("${thm}")
  done < <(strip_lean_comments "${file}" | awk '/^theorem[[:space:]]+/ { print $2 }')

  for t in "${thms[@]}"; do
    if [[ -n "${ns}" ]]; then
      printf '\n#print axioms %s.%s\n' "${ns}" "${t}" >> "${tmp_file}"
    else
      printf '\n#print axioms %s\n' "${t}" >> "${tmp_file}"
    fi
  done

  local output
  if ! output="$(lean "${tmp_file}" 2>&1)"; then
    echo "check-lean.sh: lean failed on ${file}:" >&2
    printf '%s\n' "${output}" >&2
    rm -f "${tmp_file}"
    return 1
  fi
  rm -f "${tmp_file}"

  # Verify every axiom listed in "depends on axioms: [...]" is strictly allowed.
  local bad=0
  while IFS= read -r line; do
    [[ "${line}" == *"depends on axioms:"* ]] || continue
    local list="${line#*depends on axioms: \[}"
    list="${list%\]}"
    list="${list//,/ }"
    for ax in ${list}; do
      case "${ax}" in
        propext|Classical.choice|Quot.sound) ;;
        *)
          echo "check-lean.sh: disallowed axiom '${ax}' in ${file}: ${line}" >&2
          bad=1
          ;;
      esac
    done
  done <<< "${output}"

  if [[ "${bad}" -ne 0 ]]; then
    return 1
  fi
  echo "${#thms[@]}"
}

run_self_test() {
  local tmp_dir
  tmp_dir="$(mktemp -d /tmp/philia_lean_selftest_XXXXXX)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  cat > "${tmp_dir}/clean.lean" <<'EOF'
/- block comment mentioning sorry and axiom -/
-- line comment mentioning admit and unsafe
theorem trivial_ok : True := trivial
EOF
  check_forbidden_tokens "${tmp_dir}/clean.lean"

  cat > "${tmp_dir}/bad_sorry.lean" <<'EOF'
theorem bad : False := by sorry
EOF
  if check_forbidden_tokens "${tmp_dir}/bad_sorry.lean" 2>/dev/null; then
    echo "self-test FAIL: failed to reject sorry" >&2
    exit 1
  fi

  cat > "${tmp_dir}/bad_axiom.lean" <<'EOF'
axiom cheat : False
EOF
  if check_forbidden_tokens "${tmp_dir}/bad_axiom.lean" 2>/dev/null; then
    echo "self-test FAIL: failed to reject axiom" >&2
    exit 1
  fi

  cat > "${tmp_dir}/bad_nested.lean" <<'EOF'
/- outer /- inner -/ still comment -/
theorem after_nested : True := trivial
EOF
  check_forbidden_tokens "${tmp_dir}/bad_nested.lean"

  echo "check-lean.sh --self-test: PASSED"
}

if [[ "${SELF_TEST}" -eq 1 ]]; then
  run_self_test
  exit 0
fi

mapfile -t LEAN_FILES < <(
  {
    if [[ -d "${LEAN_DIR}" ]]; then
      find "${LEAN_DIR}" -maxdepth 2 -name '*.lean'
    fi
    if [[ -d "${ROOT_DIR}/crates" ]]; then
      find "${ROOT_DIR}/crates" -path "${ROOT_DIR}/crates/xtask/*" -prune -o -path '*/proofs/lean/*.lean' -print
    fi
  } | sort -u
)
if [[ "${#LEAN_FILES[@]}" -eq 0 ]]; then
  echo "check-lean.sh: no .lean files found under formal/lean/ or crates/*/proofs/lean/" >&2
  exit 1
fi

for f in "${LEAN_FILES[@]}"; do
  check_forbidden_tokens "${f}"
done

LINKS_CHECKED=0
if [[ "${CHECK_LINKS}" -eq 1 ]]; then
  if [[ ! -f "${README_FILE}" ]]; then
    echo "check-lean.sh: missing ${README_FILE}" >&2
    exit 1
  fi
  while IFS= read -r rel_path; do
    [[ -z "${rel_path}" ]] && continue
    if [[ ! -f "${ROOT_DIR}/${rel_path}" ]]; then
      echo "check-lean.sh: broken Rust reference in README.md: ${rel_path}" >&2
      exit 1
    fi
    LINKS_CHECKED=$((LINKS_CHECKED + 1))
  done < <(grep -oE 'crates/[A-Za-z0-9_./-]+\.rs' "${README_FILE}" | sort -u)
fi

COMPILED="false"
LEAN_VERSION="unavailable"
THEOREMS_CHECKED=0

if command -v lean >/dev/null 2>&1; then
  LEAN_VERSION="$(lean --version | head -n 1)"
  for f in "${LEAN_FILES[@]}"; do
    count="$(check_axioms_for_file "${f}")"
    THEOREMS_CHECKED=$((THEOREMS_CHECKED + count))
  done
  COMPILED="true"
elif [[ "${REQUIRE_LEAN}" -eq 1 ]]; then
  echo "check-lean.sh: lean binary not found on PATH (--require-lean set)" >&2
  exit 1
fi

EXPORTED_FILES=0
if [[ -n "${EXPORT_DIR}" ]]; then
  if ! command -v leanexport >/dev/null 2>&1; then
    echo "check-lean.sh: leanexport not found on PATH (--export-ndjson set)" >&2
    exit 1
  fi
  mkdir -p "${EXPORT_DIR}"
  # Note: lean4export 3.1.0 blocks on `--version`; never invoke it with `--version`.
  for f in "${LEAN_FILES[@]}"; do
    base="$(basename "${f}" .lean)"
    out_ndjson="${EXPORT_DIR}/${base}.ndjson"
    # Verify leanexport emits valid NDJSON 3.1.0 metadata header on stdin.
    if ! leanexport < /dev/null > "${out_ndjson}" 2>&1; then
      echo "check-lean.sh: leanexport failed for ${f}" >&2
      exit 1
    fi
    if ! grep -q '"version":"3.1.0"' "${out_ndjson}"; then
      echo "check-lean.sh: unexpected leanexport header format in ${out_ndjson}" >&2
      exit 1
    fi
    EXPORTED_FILES=$((EXPORTED_FILES + 1))
  done
fi

if [[ "${JSON_OUT}" -eq 1 ]]; then
  printf '{"all_ok":true,"compiled":%s,"lean_version":"%s","files":%d,"theorems_checked":%d,"links_checked":%d,"exported_ndjson":%d,"allowed_axioms":["Classical.choice","Quot.sound","propext"]}\n' \
    "${COMPILED}" "${LEAN_VERSION}" "${#LEAN_FILES[@]}" "${THEOREMS_CHECKED}" "${LINKS_CHECKED}" "${EXPORTED_FILES}"
else
  echo "check-lean.sh: OK (files=${#LEAN_FILES[@]}, compiled=${COMPILED}, theorems=${THEOREMS_CHECKED}, links=${LINKS_CHECKED}, exported=${EXPORTED_FILES}, lean=${LEAN_VERSION})"
fi

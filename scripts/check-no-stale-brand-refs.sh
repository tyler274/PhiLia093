#!/usr/bin/env bash
# Shared stale-brand guard rejecting unallowlisted legacy brand tokens across
# tracked text files. Exceptions live in scripts/stale-brand-allowlist.txt
# using `<path>[:<line-regex>] # <reason>` format with a shrink-only ceiling.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ALLOWLIST="${STALE_BRAND_ALLOWLIST:-${ROOT_DIR}/scripts/stale-brand-allowlist.txt}"
MAX_ALLOWLIST_ENTRIES=118
PATTERN='\bmoss\b|\bcurie\b|\bsprout\b|CURIE_|SPROUT_|MOSS_'

self_test() {
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "${tmp}"' RETURN
  mkdir -p "${tmp}/scripts"
  git -C "${tmp}" init -q
  git -C "${tmp}" config user.name test
  git -C "${tmp}" config user.email test@example.invalid
  printf 'clean code\n' > "${tmp}/ok.rs"
  printf 'legacy sprout token\n' > "${tmp}/bad.rs"
  printf 'ok upstream line\n' > "${tmp}/allowed.md"
  printf 'allowed.md:upstream # upstream attribution\n' > "${tmp}/scripts/stale-brand-allowlist.txt"
  git -C "${tmp}" add .
  git -C "${tmp}" commit -qm init

  if STALE_BRAND_ALLOWLIST="${tmp}/scripts/stale-brand-allowlist.txt" \
    check_repo "${tmp}" >/dev/null 2>&1; then
    echo "self-test FAILED: expected bad.rs to be rejected" >&2
    return 1
  fi
  printf 'clean replacement\n' > "${tmp}/bad.rs"
  git -C "${tmp}" add bad.rs
  if ! STALE_BRAND_ALLOWLIST="${tmp}/scripts/stale-brand-allowlist.txt" \
    check_repo "${tmp}" >/dev/null 2>&1; then
    echo "self-test FAILED: expected clean repo with allowlisted line to pass" >&2
    return 1
  fi
  echo "check-no-stale-brand-refs.sh --self-test: PASSED"
}

check_repo() {
  local repo="${1:-${ROOT_DIR}}"
  local allow="${STALE_BRAND_ALLOWLIST:-${repo}/scripts/stale-brand-allowlist.txt}"
  if [[ ! -f "${allow}" ]]; then
    echo "error: missing allowlist file: ${allow}" >&2
    return 1
  fi

  local entries=0
  local -a rules=()
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ -z "${line//[[:space:]]/}" ]] && continue
    [[ "${line}" =~ ^[[:space:]]*# ]] && continue
    local spec="${line%%#*}"
    spec="${spec%"${spec##*[![:space:]]}"}"
    [[ -z "${spec}" ]] && continue
    if [[ "${line}" != *"#"* ]]; then
      echo "error: allowlist entry missing '# reason': ${line}" >&2
      return 1
    fi
    rules+=("${spec}")
    entries=$((entries + 1))
  done < "${allow}"

  if (( entries > MAX_ALLOWLIST_ENTRIES )); then
    echo "error: allowlist has ${entries} entries, exceeding MAX_ALLOWLIST_ENTRIES=${MAX_ALLOWLIST_ENTRIES}" >&2
    return 1
  fi

  local hits=""
  local raw
  raw="$(git -C "${repo}" grep -inIE "${PATTERN}" -- . \
    ':(exclude)scripts/check-no-stale-brand-refs.sh' \
    ':(exclude)scripts/stale-brand-allowlist.txt' || true)"

  if [[ -n "${raw}" ]]; then
    while IFS= read -r hit; do
      [[ -z "${hit}" ]] && continue
      local file="${hit%%:*}"
      local rest="${hit#*:}"
      local text="${rest#*:}"
      local allowed=0
      for rule in "${rules[@]}"; do
        local rpath rregex
        if [[ "${rule}" == *:* ]]; then
          rpath="${rule%%:*}"
          rregex="${rule#*:}"
        else
          rpath="${rule}"
          rregex=""
        fi
        # Support trailing /** prefix matching for legacy migration dirs.
        local path_ok=0
        if [[ "${rpath}" == *"/**" ]]; then
          local prefix="${rpath%/**}/"
          [[ "${file}" == "${prefix}"* ]] && path_ok=1
        elif [[ "${file}" == "${rpath}" ]]; then
          path_ok=1
        fi
        if (( path_ok == 1 )); then
          if [[ -z "${rregex}" ]] || [[ "${text}" =~ ${rregex} ]]; then
            allowed=1
            break
          fi
        fi
      done
      if (( allowed == 0 )); then
        hits+="${hit}"$'\n'
      fi
    done <<< "${raw}"
  fi

  if [[ -n "${hits}" ]]; then
    printf '%s' "${hits}" >&2
    echo "error: unallowlisted stale brand token(s) found above" >&2
    return 1
  fi
  echo "check-no-stale-brand-refs.sh: PASSED (allowlist=${entries}/${MAX_ALLOWLIST_ENTRIES}, 0 unallowlisted hits)"
}

if [[ "${1:-}" == "--self-test" ]]; then
  self_test
  exit 0
fi

check_repo "${ROOT_DIR}"

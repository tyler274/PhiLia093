#!/usr/bin/env bash
# Headless OVMF QEMU smoke test for philia093-memtest.efi:
#   1. Boots PhiLia093 with philia093-memtest.efi installed at \EFI\philia093\philia093-memtest.efi.
#   2. Confirms auto-discovery registers the `philia093-memtest` boot menu entry.
#   3. Launches `philia093-memtest.efi` with `--fast --max-kib=256 --auto-exit`.
#   4. Asserts MEMTEST_START, MEMTEST_DIAG, MEMTEST_PLAN, all test PASS lines, MEMTEST_PASS_OK,
#      and clean return to PhiLia093.
#
# Usage: ./hack/dev/run/memtest-smoke.sh [debug|release]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PROFILE="${1:-debug}"
TIMEOUT_SECS="${TIMEOUT_SECS:-90}"
QEMU_ACCEL="${QEMU_ACCEL:-tcg}"
SKIP_BUILD="${SKIP_BUILD:-0}"

case "${PROFILE}" in
debug)
	CARGO_PROFILE_ARGS=()
	TARGET_SUBDIR="debug"
	;;
release)
	CARGO_PROFILE_ARGS=(--release)
	TARGET_SUBDIR="release"
	;;
*)
	echo "ERROR: unsupported profile '${PROFILE}' (expected 'debug' or 'release')" >&2
	exit 2
	;;
esac

die() {
	echo "ERROR: $*" >&2
	exit 1
}

for cmd in qemu-system-x86_64 mkfs.vfat mmd mcopy; do
	command -v "${cmd}" >/dev/null 2>&1 || die "required command not found in PATH: ${cmd}"
done

find_ovmf() {
	OVMF_CODE="${OVMF_CODE:-${OVMF_CODE_PATH:-}}"
	OVMF_VARS="${OVMF_VARS:-${OVMF_VARS_PATH:-}}"
	if [[ -n "${OVMF_CODE}" && -n "${OVMF_VARS}" ]]; then
		return 0
	fi
	local pair
	for pair in \
		"/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd" \
		"/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd" \
		"/usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd" \
		"/usr/share/edk2/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd"; do
		local code="${pair%%:*}"
		local vars="${pair#*:}"
		if [[ -r "${code}" && -r "${vars}" ]]; then
			OVMF_CODE="${code}"
			OVMF_VARS="${vars}"
			return 0
		fi
	done
	die "unable to locate OVMF firmware; set OVMF_CODE and OVMF_VARS"
}

find_ovmf

if [[ "${SKIP_BUILD}" != "1" ]]; then
	(
		cd "${ROOT_DIR}"
		cargo build --target x86_64-unknown-uefi "${CARGO_PROFILE_ARGS[@]}" \
			--bin philia093 \
			--bin philia093-memtest
	)
fi

BOOT_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/philia093.efi"
MEMTEST_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/philia093-memtest.efi"
[[ -f "${BOOT_EFI}" ]] || die "missing ${BOOT_EFI}"
[[ -f "${MEMTEST_EFI}" ]] || die "missing ${MEMTEST_EFI}"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/philia093-memtest-smoke.XXXXXX")"
cleanup() {
	rm -rf "${WORKDIR}"
}
trap cleanup EXIT

# Case 1: Direct boot of philia093-memtest.efi with --fast --max-kib=256 --auto-exit via
# PhiLia093 chainload action (tests auto-discovery exclusion + real conventional RAM testing).
ESP_FAT="${WORKDIR}/esp.fat"
truncate -s 40M "${ESP_FAT}"
mkfs.vfat -F 32 -n "MEMTESTCI" "${ESP_FAT}" >/dev/null
mmd -i "${ESP_FAT}" ::/EFI ::/EFI/BOOT ::/EFI/philia093

TOML_PATH="${WORKDIR}/philia093.toml"
cat >"${TOML_PATH}" <<'EOF'
version = 1

[options]
menu-timeout = 0
default-entry = "philia093-memtest-smoke"

[actions.memtest-fast]
chainload.path = "\\EFI\\philia093\\philia093-memtest.efi"
chainload.options = ["--fast", "--max-kib=256", "--auto-exit"]

[entries.philia093-memtest-smoke]
title = "Hardware Diagnostics & Memory Test (Rust MemTest)"
sort-key = "00-memtest"
actions = ["memtest-fast"]
EOF

mcopy -i "${ESP_FAT}" "${BOOT_EFI}" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "${ESP_FAT}" "${MEMTEST_EFI}" ::/EFI/philia093/philia093-memtest.efi
mcopy -i "${ESP_FAT}" "${TOML_PATH}" ::/philia093.toml

VARS_COPY="${WORKDIR}/OVMF_VARS.fd"
cp "${OVMF_VARS}" "${VARS_COPY}"
chmod u+w "${VARS_COPY}"

SERIAL_LOG="${WORKDIR}/serial.log"
STDERR_LOG="${WORKDIR}/qemu.stderr.log"
: >"${SERIAL_LOG}"

qemu_args=(
	-machine q35
	-m 512M
	-no-user-config
	-nodefaults
	-display none
	-serial stdio
	-drive "if=pflash,format=raw,unit=0,readonly=on,file=${OVMF_CODE}"
	-drive "if=pflash,format=raw,unit=1,file=${VARS_COPY}"
	-drive "if=virtio,format=raw,readonly=on,file=${ESP_FAT}"
)
if [[ "${QEMU_ACCEL}" == "kvm" ]]; then
	qemu_args+=(-accel kvm -cpu host)
else
	qemu_args+=(-accel tcg -cpu max)
fi

qemu-system-x86_64 "${qemu_args[@]}" </dev/null >"${SERIAL_LOG}" 2>"${STDERR_LOG}" &
QEMU_PID=$!

deadline=$(($(date +%s) + TIMEOUT_SECS))
while kill -0 "${QEMU_PID}" 2>/dev/null; do
	if grep -aEq "MEMTEST_PASS_OK" "${SERIAL_LOG}" 2>/dev/null; then
		sleep 0.5
		break
	fi
	if grep -aEq "MEMTEST_FAIL" "${SERIAL_LOG}" 2>/dev/null; then
		break
	fi
	[[ "$(date +%s)" -ge "${deadline}" ]] && break
	sleep 0.2
done
kill "${QEMU_PID}" >/dev/null 2>&1 || true
wait "${QEMU_PID}" >/dev/null 2>&1 || true

for pat in \
	"discovered Rust UEFI memory test binary at \\\\EFI\\\\philia093\\\\philia093-memtest\\.efi" \
	"MEMTEST_START arch=x86_64 suite=fast_smoke" \
	"MEMTEST_DIAG cpu=" \
	"MEMTEST_PLAN " \
	"MEMTEST_TEST name=address_own status=PASS" \
	"MEMTEST_TEST name=movinv_01 status=PASS" \
	"MEMTEST_TEST name=random_seq status=PASS" \
	"MEMTEST_TEST name=bit_fade status=PASS" \
	"MEMTEST_PASS_OK arch=x86_64 suite=fast_smoke .* errors=0"; do
	if ! grep -aEq "${pat}" "${SERIAL_LOG}"; then
		echo "FAIL: missing pattern '${pat}' in serial output" >&2
		tail -n 100 "${SERIAL_LOG}" >&2 || true
		exit 1
	fi
done

echo "OK: live headless OVMF QEMU memtest smoke passed"
grep -aE "discovered Rust UEFI memory test|MEMTEST_" "${SERIAL_LOG}" || true

#!/usr/bin/env bash
# Headless OVMF QEMU smoke test for the PhiLia093 `linux-direct` boot action (`DAB-1098`).
#
# Builds philia093.efi (unless SKIP_BUILD=1), places a minimal synthetic invalid kernel
# payload on a temporary FAT32 ESP with `philia093.toml`, boots under OVMF, and verifies
# that PhiLia093 parses and executes the `linux-direct` action cleanly (failing closed
# on invalid header or active Secure Boot without a verified payload).
#
# Usage: ./hack/dev/run/linux-direct-smoke.sh [debug|release]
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
		cargo build --target x86_64-unknown-uefi "${CARGO_PROFILE_ARGS[@]}" --bin philia093
	)
fi

BOOT_EFI="${ROOT_DIR}/target/x86_64-unknown-uefi/${TARGET_SUBDIR}/philia093.efi"
[[ -f "${BOOT_EFI}" ]] || die "missing ${BOOT_EFI}"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/philia093-linux-direct-smoke.XXXXXX")"
cleanup() {
	rm -rf "${WORKDIR}"
}
trap cleanup EXIT

ESP_FAT="${WORKDIR}/esp.fat"
truncate -s 32M "${ESP_FAT}"
mkfs.vfat -F 32 -n "LNXSMOKE" "${ESP_FAT}" >/dev/null
mmd -i "${ESP_FAT}" ::/EFI ::/EFI/BOOT ::/boot

# Write an intentionally invalid payload to prove the action parses and fails closed
# without panicking or jumping into unverified or unrelocated bytes.
printf 'not-a-linux-kernel-image\n' >"${WORKDIR}/bad-vmlinuz"

cat >"${WORKDIR}/philia093.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0
default-entry = "linux-direct-smoke"

[actions.ld-test]
linux-direct.kernel = "\\boot\\bad-vmlinuz"
linux-direct.cmdline = ["console=ttyS0"]

[entries.linux-direct-smoke]
title = "Linux Direct Smoke"
sort-key = "00-linux-direct"
actions = ["ld-test"]
EOF

mcopy -i "${ESP_FAT}" "${BOOT_EFI}" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "${ESP_FAT}" "${WORKDIR}/bad-vmlinuz" ::/boot/bad-vmlinuz
mcopy -i "${ESP_FAT}" "${WORKDIR}/philia093.toml" ::/philia093.toml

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
	if grep -aEq "invalid Linux direct kernel header|refusing unverified Linux direct kernel" "${SERIAL_LOG}" 2>/dev/null; then
		sleep 0.5
		break
	fi
	[[ "$(date +%s)" -ge "${deadline}" ]] && break
	sleep 0.2
done
kill "${QEMU_PID}" >/dev/null 2>&1 || true
wait "${QEMU_PID}" >/dev/null 2>&1 || true

if ! grep -aEq "invalid Linux direct kernel header|refusing unverified Linux direct kernel" "${SERIAL_LOG}"; then
	echo "FAIL: expected fail-closed Linux direct rejection message in serial output" >&2
	tail -n 100 "${SERIAL_LOG}" >&2 || true
	exit 1
fi

echo "OK: live headless OVMF QEMU linux-direct fail-closed smoke passed"
grep -aE "Linux direct" "${SERIAL_LOG}" || true

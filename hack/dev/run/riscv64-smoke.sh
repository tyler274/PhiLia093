#!/usr/bin/env bash
# Headless RISC-V UEFI & OFW DeviceTree smoke harness for PhiLia093.
#
# Always runs the pure-safe `philia093-bls` OFW DeviceTree `/chosen` and
# `mem_rsvmap` integration tests on the host. When `riscv64gc-unknown-uefi` is
# installed in rustup, also checks cross-compilation of the UEFI-free core
# crates; when `qemu-system-riscv64` and `RISCV_VIRT_CODE.fd` firmware are
# available, boots a minimal `virt` machine and checks for serial output.
#
# Usage: hack/dev/run/riscv64-smoke.sh [debug|release]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${0}")/../../.." && pwd)"
cd "${REPO_ROOT}"

PROFILE="${1:-debug}"
TARGET="riscv64gc-unknown-uefi"
TIMEOUT_SECS="${RISCV64_SMOKE_TIMEOUT:-30}"

if [ "${PROFILE}" = "release" ]; then
	CARGO_PROFILE_FLAG="--release"
	PROFILE_DIR="release"
else
	CARGO_PROFILE_FLAG=""
	PROFILE_DIR="debug"
fi

# 1. Always validate pure-safe RISC-V / OFW DeviceTree handoff invariants on the host.
cargo test --locked -p philia093-bls --lib ofw_dt
cargo test --locked -p philia093-bls --test m10f_integration
echo "PASS: host RISC-V/OFW DeviceTree validation suite"

# 2. Check whether the RISC-V UEFI target is installed.
if ! rustup target list --installed | grep -qx "${TARGET}"; then
	echo "SKIP: rustup target '${TARGET}' not installed (host OFW DT validation passed)"
	exit 0
fi

if [ "${SKIP_BUILD:-0}" != "1" ]; then
	# shellcheck disable=SC2086
	cargo check --locked --target "${TARGET}" ${CARGO_PROFILE_FLAG} \
		-p philia093 -p philia093-bls -p philia093-config -p philia093-menu-core
	echo "PASS: ${TARGET} core crate check"
fi

# 3. Optional QEMU virt smoke when RISC-V EDK2 firmware and binary are present.
EFI_BIN="target/${TARGET}/${PROFILE_DIR}/philia093.efi"
if [ ! -f "${EFI_BIN}" ]; then
	echo "SKIP: ${EFI_BIN} not built (core crate check passed)"
	exit 0
fi

if ! command -v qemu-system-riscv64 >/dev/null 2>&1; then
	echo "SKIP: qemu-system-riscv64 not installed on host (build verified: ${EFI_BIN})"
	exit 0
fi

FIRMWARE="${QEMU_RISCV_FIRMWARE:-}"
if [ -z "${FIRMWARE}" ]; then
	for cand in \
		/usr/share/edk2/riscv/RISCV_VIRT_CODE.fd \
		/usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd; do
		if [ -f "${cand}" ]; then
			FIRMWARE="${cand}"
			break
		fi
	done
fi

if [ -z "${FIRMWARE}" ] || [ ! -f "${FIRMWARE}" ]; then
	echo "SKIP: RISCV_VIRT_CODE.fd firmware not found (set QEMU_RISCV_FIRMWARE)"
	exit 0
fi

TMPDIR_SMOKE="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_SMOKE}"' EXIT

ESP_DIR="${TMPDIR_SMOKE}/esp"
mkdir -p "${ESP_DIR}/EFI/BOOT" "${ESP_DIR}/EFI/philia093"
cp "${EFI_BIN}" "${ESP_DIR}/EFI/BOOT/BOOTRISCV64.EFI"
cat >"${ESP_DIR}/EFI/philia093/philia093.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0
EOF

SERIAL_LOG="${TMPDIR_SMOKE}/serial.log"
set +e
timeout "${TIMEOUT_SECS}" qemu-system-riscv64 \
	-M virt \
	-m 1024 \
	-smp 2 \
	-nodefaults \
	-nographic \
	-drive "if=pflash,format=raw,readonly=on,file=${FIRMWARE}" \
	-drive "file=fat:rw:${ESP_DIR},format=raw,media=disk" \
	-serial "file:${SERIAL_LOG}" \
	-monitor none \
	>/dev/null 2>&1
RC=$?
set -e

if grep -qi 'philia' "${SERIAL_LOG}" 2>/dev/null; then
	echo "PASS: ${TARGET} booted under QEMU virt (${FIRMWARE})"
	exit 0
fi

echo "ERROR: riscv64 QEMU boot (rc=${RC}) produced no PhiLia093 banner" >&2
cat "${SERIAL_LOG}" >&2 || true
exit 1

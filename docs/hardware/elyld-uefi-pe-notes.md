# ElyLD (`elyld-pe`) UEFI PE/COFF Linking Notes

This note documents the link-verification boundary between `PhiLia093` and the
pure-Rust `ElyLD` linker (`tyler274/ElyLD`, `crates/elyld-pe`) for both UEFI
targets supported by this workspace (`x86_64-unknown-uefi` and
`aarch64-unknown-uefi`).

## Verification Matrix

| Target | PE/COFF Machine | Status | Notes |
| --- | --- | --- | --- |
| `x86_64-unknown-uefi` | `IMAGE_FILE_MACHINE_AMD64` (`0x8664`) | Verified via `rust-lld`; `elyld-pe` parity tracked in `ElyLD` | Uses COFF relocation validation, `.reloc` base relocations, and `#![forbid(unsafe_code)]` in `elyld-pe`. |
| `aarch64-unknown-uefi` | `IMAGE_FILE_MACHINE_ARM64` (`0xaa64`) | Verified via `rust-lld`; `elyld-pe` parity tracked in `ElyLD` | Shares the same `#![no_std]` UEFI workspace crates and `ElyMalloc` global allocator. |
| `riscv64gc-unknown-uefi` | `IMAGE_FILE_MACHINE_RISCV64` (`0x5064`) | Host OFW DT smoke in `hack/dev/run/riscv64-smoke.sh`; COFF relocation work in `ElyLD` | Full cross-build awaits target installation on the CI runner. |

## Smoke Guidance

To verify `PhiLia093` with `rust-lld` (default):

```sh
cargo +1.99.1 build --locked --target x86_64-unknown-uefi -p philia093-boot
cargo +1.99.1 build --locked --target aarch64-unknown-uefi -p philia093-boot
```

Once `elyld-pe` publishes a release supporting full UEFI subsystem PE32+
emission and `.reloc` tables for `AMD64`, `ARM64`, and `RISCV64`, opt-in linker
smoke runs can pass `RUSTFLAGS="-C linker=elyld"` without modifying default
workspace build settings.

## `PhiLia093#3` Roadmap Checklist Snapshot

- Graphical Elysia boot menu and INSYDE `ConOut` fallback: complete.
- `EFI_RNG_PROTOCOL` seed handoff, UEFI driver autoload, LiveUSB fallback, upstream parity: complete.
- `uki-url` + `.dtbo` (`#38`), Core Isolation/TUF/watchdog (`#39`), `multiboot2` action (`#40`), ZFS rollback submenu / EAC / KARL slot (`#41`), RISC-V OFW DT smoke & stale-brand burn-down (`#42`), `linux-direct` action (`#43`): merged.
- Pure-safe checked ELF64/address-tag segment staging, `linux-direct` staging + 4 KiB page-overlap checks, and `zfs-rollback` generator wiring: delivered in this change (`DAB-1132`).
- Remaining before closing `PhiLia093#3`:
  - Fixed physical-address placement & trampoline finalization in `eficore-abi` for `multiboot2` and `linux-direct`.
  - Live `riscv64gc-unknown-uefi` build + QEMU `virt` boot smoke on a RISC-V-enabled runner.
  - Tagged OIDC `crates.io` publication via `release-publish.yml`.

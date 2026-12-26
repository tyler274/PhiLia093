<p align="center">
  <img src="assets/logo-philia093.png" alt="PhiLia093 logo" width="220" />
</p>

<h1 align="center">PhiLia093</h1>

<p align="center">
  Programmable, formally verified, memory-safe UEFI bootloader in Rust for <code>x86_64</code> and <code>aarch64</code>.
</p>

<p align="center">
  <a href="https://github.com/tyler274/PhiLia093"><img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-blue" alt="Architectures: x86_64 and aarch64" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-green" alt="License: Apache-2.0" /></a>
  <a href="https://crates.io/crates/philia093"><img src="https://img.shields.io/crates/v/philia093.svg" alt="crates.io: philia093" /></a>
</p>

<p align="center">
  <strong>Elysian Systems Stack:</strong>
  <a href="https://github.com/tyler274/Elysia">Elysia</a> |
  <strong>PhiLia093</strong> |
  <a href="https://github.com/tyler274/ElyLD">ElyLD</a> |
  <a href="https://github.com/tyler274/ElyMalloc">ElyMalloc</a> |
  <a href="https://github.com/tyler274/elysian-realm">elysian-realm</a>
</p>

## Overview

PhiLia093 is a `#![no_std]` UEFI bootloader written in Rust with `#![forbid(unsafe_code)]` across its core, configuration, parsing, BLS, menu, ZFS, and bootloader policy crates. Unavoidable firmware FFI is isolated narrowly in `eficore-abi`, `memtest-efi`, and `test-payload`.

### Key Features

- **Configuration and BLS:** Declarative TOML configuration at `\EFI\philia093\philia093.toml`, Boot Loader Specification (BLS) discovery and version sorting, strict mode, dynamic generators, and a graphical/text boot menu (`philia093-menu-core`).
- **Security and Measured Boot:** UEFI Secure Boot, SBAT policy verification, signed vulnerable-driver blocklist (`.vdb`), TPM2 PCR 5/7/11/12 measurements, runtime TUF Secure Boot metadata verification (`tuf_metadata`), `elysian-eac` UKI runtime policy enforcement (`philia093-menu-core::eac_runtime`), Core Isolation hardware probes, resilience watchdog latch, AMD SKINIT DRTM policy, and the fixed 64-byte `PL093HND` handoff ABI (`philia093`) carrying the Boot-Generation KARL/FG-KASLR commitment slot (bytes `48..60`).
- **Boot-on-ZFS:** Read-only OpenZFS pool access (single-disk, mirror, and RAIDZ1) backed by `elysia-zfs` over UEFI BlockIO behind a Stage-1 FAT32 ESP, plus read-only `elysian-rebuild-gen-*` rollback snapshot enumeration and grouped submenu navigation (`philia093-zfs`, `philia093-menu-core::rollback`).
- **Boot Protocols and Platform Support:** EFI-stub chainloading, direct Linux kernel boot (`x86_64` `bzImage` and `arm64` `Image`), Multiboot2 action & handover trampoline (`philia093-multiboot2`, fail-closed prior to segment loading), runtime HTTP/HTTPS `uki-url` loader & `.dtbo` DeviceTree overlay application, RISC-V UEFI / OFW DeviceTree `/chosen` and `mem_rsvmap` validation with host/QEMU smoke (`hack/dev/run/riscv64-smoke.sh`), firmware resilience/driver autoload/removable fallback, and cryptographic `EFI_RNG_PROTOCOL` random seed handoff.
- **Pre-Boot Diagnostics:** `philia093-memtest-efi` provides a pure-Rust UEFI memory test and boot-time hardware diagnostics utility.
- **Formal Verification and CI:** Unbounded Verus SMT proofs (`formal/verus/`, 18 modules on `main` + `w74c`, `119` `proof fn`s, zero `assume`/`admit`/`unsafe`), Loom DPOR concurrency verification (`11` tests), Kani `0.68.0` bounded model checking (`101` harnesses, zero `kani::assume`), Miri strict-provenance Tree Borrows testing, Lean `4.35.0` pure-core certificates (`formal/lean/`, `37` theorems), drop-in `formal/proof-manifest.d/` loader with v2 monotonic ratchet (`#36`, `#52`), and headless OVMF + `swtpm` enforcing Secure Boot CI.
- **NixOS Integration:** `crates/nixos-tool` and `nix/modules/philia093.nix` provide declarative NixOS installation with opt-in activation (`usePhiLia093 = false` by default).

## Quick Start

Place the signed or unsigned binary (`philia093.efi`) on your EFI System Partition and create `\EFI\philia093\philia093.toml`:

```toml
version = 1

[entries.boot-linux]
title = "Boot Linux"
actions = ["boot-linux"]

[actions.boot-linux]
chainload.path = "\\vmlinuz"
chainload.options = ["root=/dev/sda1"]
chainload.linux-initrd = "\\initrd"
```

On systems following the Boot Loader Specification, autoconfiguration discovers entries automatically once a filesystem driver is loaded:

```toml
version = 1

[drivers.ext4]
path = "\\EFI\\philia093\\drivers\\ext4.efi"

[options]
autoconfigure = true
```

## Workspace Crates

| Crate | Path | Purpose |
| --- | --- | --- |
| `philia093-boot` | `crates/boot` | Bootloader entry point, menu, actions, and handoff orchestration |
| `philia093-build` | `crates/build` | Build-time asset and logo downscaling helpers |
| `philia093-config` | `crates/config` | `#![no_std]` TOML configuration schema (`uki-url`, `.dtbo`, ZFS, security, theme) |
| `philia093-eficore` | `crates/eficore` | Pure-safe EFI helpers, ZFS bridge, random seed, `uki-url`, and `.dtbo` |
| `philia093-eficore-abi` | `crates/eficore-abi` | Isolated UEFI ABI and `ElyMalloc` global allocator bindings |
| `philia093-bls` | `crates/bls` | UEFI-free BLS parser, PE/SBAT, `.vdb` blocklist, DRTM, TUF, and OFW DT |
| `philia093-menu-core` | `crates/menu-core` | Pure-safe boot menu layout, theme, and state machine |
| `philia093-memtest-core` | `crates/memtest-core` | Pure-safe memory test planner and pattern generators |
| `philia093-memtest-efi` | `crates/memtest-efi` | Standalone UEFI memory test and hardware diagnostic binary |
| `philia093-multiboot2` | `crates/multiboot2` | Pure-safe Multiboot2 header parser and info-tag builder |
| `philia093-parsing` | `crates/parsing` | Value stamping and template parsing helpers |
| `philia093` | `crates/philia093` | Zero-dependency `#![no_std]` identity, FDT, RNG, and `PL093HND` ABI crate |
| `philia` | `crates/philia` | Re-export facade crate for `philia093` |
| `demiurge` | `crates/demiurge` | Re-export facade crate for `philia093` |
| `philia093-zfs` | `crates/zfs` | Read-only OpenZFS wrapper over `elysia-zfs` |
| `philia093-test-payload` | `crates/test-payload` | Minimal UEFI payload used by headless OVMF smoke tests |
| `philia093-nixos-tool` | `crates/nixos-tool` | Standalone NixOS boot-entry and ESP installer CLI |

## Benchmarks & Recent Security Hardening (Wave 66-67)

Workspace version is `0.1.0-alpha.4`. Measured cold-boot parser and rollback optimizations merged in **`#45`** (`6e213c73`):

| Workload | Before | After | Speedup |
| --- | ---: | ---: | ---: |
| `collect_rollback_envs` (512 snaps, cap 16) | `5,304,828 ns/op` | **`202,484 ns/op`** | **26.20x** (`-96.2%`) |
| `verify_sbat_against_policy` (32 records) | `108,710 ns/op` | **`19,080 ns/op`** | **5.70x** (`-82.4%`) |
| `verify_pe_sbat` (16-sec PE + 32-rec SBAT) | `107,340 ns/op` | **`23,939 ns/op`** | **4.48x** (`-77.7%`) |
| `read_pe` (16 sections) | `5,894 ns/op` | **`4,770 ns/op`** | **1.24x** (`-19.1%`) |

**Purple-Team `PT-3` hardening merged in `#46` (`8be81dea`, `DAB-1162`):**

- **FDT `mem_rsvmap` (`crates/eficore/src/dtbo.rs`):** Enforces full 16-byte `(0, 0)` terminator bounds and triple half-open disjointness (`is_region_triple_disjoint`) against `dt_struct` and `dt_strings`, plus checked `FDT_PROP` offset arithmetic.
- **TUF metadata (`crates/bls/src/tuf_metadata.rs`):** Rejects duplicate authorized `key_id` entries, rejects digestless same-version equivocation (`FreezeOrEquivocation`), enforces strict `is_safe_target_path`, and rejects duplicate signed target paths.
- **Direct Linux boot (`crates/boot/src/linux_direct.rs`):** Rejects `hdr.init_size < hdr.payload_len` and replaces saturating cmdline length math with `checked_add(1)`.

## Documentation

- [Configuration Reference](docs/config.md)
- [TPM2 PCR Policy](docs/security/tpm2-pcr-policy.md)
- [Secure Boot and TPM Audit](docs/security/secure-boot-tpm-audit.md)
- [Elysian EAC UKI Profile](docs/security/elysian-eac-uki-profile.md)
- [Surface Pro 11 (`X1E80100`) Hardware Notes](docs/hardware/surface-pro-11-x1e80100.md)
- [Signed Setup Guides](docs/setup/signed/fedora.md) ([Debian](docs/setup/signed/debian.md), [openSUSE](docs/setup/signed/opensuse.md), [Ubuntu](docs/setup/signed/ubuntu.md))
- [Unsigned Setup Guides](docs/setup/unsigned/generic-linux.md) ([Alpine Edge](docs/setup/unsigned/alpine-edge.md), [Fedora](docs/setup/unsigned/fedora.md), [Windows](docs/setup/unsigned/windows.md))
- [Development Guide](DEVELOPMENT.md) | [Contributing Guide](CONTRIBUTING.md) | [Security Policy](SECURITY.md) | [Code of Conduct](CODE_OF_CONDUCT.md)

## Issues and Sponsorship

- Bug reports and feature requests: [tyler274/PhiLia093/issues](https://github.com/tyler274/PhiLia093/issues)
- Sponsor development: [github.com/sponsors/tyler274](https://github.com/sponsors/tyler274)

## Upstream Attribution

PhiLia093 was originally derived from [Edera Sprout](https://github.com/edera-dev/sprout) and preserves its Apache-2.0 license and copyright notices in [NOTICE](NOTICE) and [LICENSE](LICENSE).

## Stack Status, Unsafe-Code Ratchet & Roadmap (`M23`-`M27`)

Live snapshot synced across all 8 ElyOS stack repositories (`DAB-1453`, baseline `elysian-realm/formal/unsafe-ratchet.json` at `a31c3fe2`):

| Repository | Release / Pin | Subcrate READMEs | `#![forbid(unsafe_code)]` | Unsafe Lines | Missing `SAFETY:` |
| --- | --- | ---: | ---: | ---: | ---: |
| [`Elysia`](https://github.com/tyler274/Elysia) | `master` | `134/134` | `120/134` | `11,242` | `844` |
| [`elysian-realm`](https://github.com/tyler274/elysian-realm) | `main` | `77/77` | `71/77` | `4,371` | `230` |
| [`PhiLia093`](https://github.com/tyler274/PhiLia093) | `v0.1.0-alpha.4` | `17/17` | `13/17` | `466` | `8` |
| [`ElyLD`](https://github.com/tyler274/ElyLD) | `v1.1.3` | `22/22` | `13/22` | `283` | `80` |
| [`ElyMalloc`](https://github.com/tyler274/ElyMalloc) | `v3.8.3` | `13/13` | `1/12` | `16,676` | `1,307` |

*(Companion repos: [`nixos`](https://github.com/tyler274/nixos), [`agent-skills`](https://github.com/tyler274/agent-skills), and [`irontomb`](https://github.com/tyler274/irontomb). Note `ElyMalloc`'s `unsafe-ratchet.json` baseline covers `12` audited crates; all `13` workspace subcrate `Cargo.toml` manifests carry a `README.md`.)*

### 4-Filesystem Matrix (`Elysia`)

| Filesystem | License | Status |
| --- | --- | --- |
| `elysia-zfs` | `MIT OR Apache-2.0` | Primary RW root/data filesystem |
| `fs-xfs` | `MIT OR Apache-2.0` | Active (RW v5 promotion tracked in Wave 76A) |
| `fs-f2fs` | `MIT OR Apache-2.0` | Staged in Wave 77A (`Elysia#175`) |
| `fs-bcachefs` | `MIT OR Apache-2.0` (clean-room; `bcachefs-tools` standalone `GPL-2.0-only`) | Planned in Wave 78A (`DAB-1393`) |

### Milestones (`M23`-`M27`)

- Tracked on the [Elysian Realm Public Roadmap (Project #1)](https://github.com/users/tyler274/projects/1):
  - **`M23`**: Self-hosting fixpoint & multi-host zero-touch redeploy
  - **`M24`**: Cross-vendor CUDA-over-Vulkan AI & GPU conformance
  - **`M25`**: 4-filesystem parity, `xfstests`, and cross-pollination (`elysia-zfs`, `fs-xfs`, `fs-f2fs`, `fs-bcachefs`)
  - **`M26`**: Stack-wide unsafe-code burn-down (`elysia-ostd` hoisting) & continuous ratchets
  - **`M27`**: Pure-Rust forge (`irontomb`/`elygit`), desktop agents (`Skydive`/`Zed`/`ungate`), and Living Book / Whispersync narration

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

# PhiLia093 Roadmap Completion Audit

Traceability: `DAB-1252`, `DAB-586`
Baseline: `tyler274/PhiLia093` `main` (`711c413d`, post-`#48`) plus open PR `#49` (`DAB-276`, HEAD `0ade20ea`).

This document maps every feature and roadmap area advertised in [`../README.md`](../README.md) against verified merged pull requests, commit SHAs, formal verification assets, and remaining hardware-gated or release-gated items.

## Summary

- **Merged feature & security surface:** All core software-side items listed in `README.md` are implemented and merged on `main` across PRs `#9`-`#48`.
- **Open in review:** `#49` (`DAB-276`, HEAD `0ade20ea`) completes pre-boot PCIe BME scrub poison rejection, AMD SKINIT dynamic PCR-17 state machine, and unified VDB/SBAT verification hardening.
- **Remaining non-software / deferred items:**
  1. `[hardware-blocked: DAB-638]` Live Qualcomm Snapdragon X Elite (`X1E80100`, Surface Pro 11) UEFI/OLED/DT hardware boot smoke.
  2. `[hardware-blocked: DAB-638]` Live AMD SKINIT silicon DRTM dynamic PCR-17 trigger and physical TPM2 PCR 5/7/11/12 validation outside `swtpm`.
  3. **Release tag:** Workspace version is `0.0.32` with crates.io metadata prepared (`#30`), and no GitHub Release tag (`v*`) has been cut yet.
  4. **Stale-brand allowlist:** Shrunk from `63 -> 60` in `#47` (`67245039`); remaining 60 entries are intentional compatibility aliases, `sbat.csv`, legacy PCR 12 namespace strings, and test binaries.

## Feature-by-Feature Completion Matrix

| README Area | Feature | Status | Evidence (PR / SHA / Path) |
| --- | --- | --- | --- |
| Configuration & BLS | Declarative TOML config (`\EFI\philia093\philia093.toml`), BLS discovery, version sorting, strict mode | **Done (merged)** | `#27` (`685184f4`), `#31` (`4d242b21`), `#42` (`de64251c`), `crates/config/`, `crates/bls/` |
| Configuration & BLS | Graphical/text boot menu (`philia093-menu-core`) & `zfs-rollback` dynamic generator | **Done (merged)** | `#41` (`e3460be8`), `#44` (`5e279b43`), `crates/menu-core/` |
| Security & Measured Boot | UEFI Secure Boot, SBAT verification, `.vdb` blocklist, TPM2 PCR 5/7/11/12 | **Done (merged)** | `#32` (`1a8bfb39`), `#34` (`ad77c31a`), `#45` (`6e213c73`), `docs/security/tpm2-pcr-policy.md` |
| Security & Measured Boot | Runtime TUF Secure Boot metadata verification (`tuf_metadata`) & PT-3 equivocation/path hardening | **Done (merged)** | `#29` (`734a461d`), `#39` (`9699f9c3`), `#46` (`8be81dea`) |
| Security & Measured Boot | `elysian-eac` UKI runtime policy enforcement (`eac_runtime`) & 64-byte `PL093HND` KARL slot | **Done (merged)** | `#41` (`e3460be8`), `docs/security/elysian-eac-uki-profile.md` |
| Security & Measured Boot | Core Isolation hardware probes & resilience watchdog latch | **Done (merged)** | `#28` (`96637a4e`), `#39` (`9699f9c3`) |
| Security & Measured Boot | Pre-boot PCIe BME scrub poison guard, AMD SKINIT DRTM PCR-17 FSM, unified VDB/SBAT verification | **Open PR (`#49`)** | `#49` (`0ade20ea`, `DAB-276`, `DAB-1213`) |
| Security & Measured Boot | Live silicon AMD SKINIT DRTM trigger & physical TPM2 PCR measurements | **Hardware-gated** | `[hardware-blocked: DAB-638]` |
| Boot-on-ZFS | Read-only OpenZFS access (single-disk, mirror, RAIDZ1) via `elysia-zfs` over UEFI BlockIO | **Done (merged)** | `#15` (`913c0b2c`), `#41` (`e3460be8`), `crates/zfs/` |
| Boot-on-ZFS | `elysian-rebuild-gen-*` rollback snapshot enumeration & submenu (`26.20x` speedup) | **Done (merged)** | `#41` (`e3460be8`), `#44` (`5e279b43`), `#45` (`6e213c73`) |
| Boot Protocols | Direct Linux kernel boot (`x86_64` `bzImage`, `arm64` `Image`) & PT-3 span hardening | **Done (merged)** | `#24` (`75f37858`), `#43` (`2ea2dd4d`), `#46` (`8be81dea`) |
| Boot Protocols | Multiboot2 parser, info-tag builder, checked segment staging & handover trampoline | **Done (merged)** | `#25` (`1a3570a5`), `#40` (`ff1bcf98`), `#44` (`5e279b43`) |
| Boot Protocols | Runtime HTTP/HTTPS `uki-url` loader & `.dtbo` overlay application + PT-3 `mem_rsvmap` disjointness | **Done (merged)** | `#26` (`463220ed`), `#38` (`4a276751`), `#46` (`8be81dea`) |
| Boot Protocols | RISC-V UEFI / OFW DeviceTree validators & host/QEMU smoke (`riscv64-smoke.sh`) | **Done (merged)** | `#29` (`734a461d`), `#42` (`de64251c`) |
| Boot Protocols | Cryptographic `EFI_RNG_PROTOCOL` random seed handoff | **Done (merged)** | `#22` (`eb74f3c9`) |
| Boot Protocols | Surface Pro 11 (`X1E80100`) live hardware boot smoke | **Hardware-gated** | `[hardware-blocked: DAB-638]`, `docs/hardware/surface-pro-11-x1e80100.md` |
| Pre-Boot Diagnostics | Pure-Rust UEFI memory test (`philia093-memtest-efi` + `memtest-core`) | **Done (merged)** | `#17` (`f051bb80`), `#23` (`7f78e433`) |
| Formal Verification & CI | Verus SMT (16 modules on `main`, +1 in `#49`), Kani `0.68.0`, Loom DPOR, Miri Tree Borrows, Lean `4.35.0` | **Done (merged)** | `#19` (`51826669`), `#20` (`0e0bbb64`), `#21` (`5c15571c`), `#33` (`d7aaf881`), `formal/verus/`, `formal/lean/` |
| Formal Verification & CI | Drop-in `formal/proof-manifest.d/` loader & v2 monotonic ratchet | **Done (merged)** | `#36` (`0060055e`), `formal/proof-manifest.d/` |
| Formal Verification & CI | Headless OVMF + `swtpm` enforcing Secure Boot CI & `elyld-pe-smoke` | **Done (merged)** | `#32` (`1a8bfb39`), `#45` (`6e213c73`), `.github/workflows/ci-secureboot.yml` |
| NixOS & Identity | Declarative `philia093-efi` flake package, opt-in module (`usePhiLia093 = false`), facade crates | **Done (merged)** | `#9` (`22ca856c`), `#12` (`da89fbc9`), `nix/modules/philia093.nix`, `crates/nixos-tool/` |
| Branding & Docs | Legacy brand burn-down (`63 -> 60`), Wave 66-67 benchmark & PT-3 README sync | **Done (merged)** | `#35` (`1833992e`), `#47` (`67245039`), `#48` (`711c413d`) |
| Release Engineering | First tagged GitHub Release (`v*`) & crates.io OIDC publish | **Pending** | Workspace at `0.0.32`; `.github/workflows/release-publish.yml` ready |

## Verification Assets on `main` (`711c413d`)

- **Verus SMT modules (16):** `core_isolation_tuf_invariants.rs`, `firmware_resilience_invariants.rs`, `linux_direct_action_invariants.rs`, `linux_direct_boot_invariants.rs`, `loaders_segment_invariants.rs`, `memtest_invariants.rs`, `multiboot2_action_invariants.rs`, `multiboot2_invariants.rs`, `philia093_boot_invariants.rs`, `pt3_redteam_philia_invariants.rs`, `random_seed_invariants.rs`, `riscv_ofw_release_invariants.rs`, `tuf_riscv_dt_invariants.rs`, `uki_url_chainload_policy_invariants.rs`, `uki_url_dtbo_invariants.rs`, `zfs_menu_eac_karl_invariants.rs`.
- **Lean `4.35.0` certificates (3):** `BootOrder.lean`, `EfiPath.lean`, `MemtestRanges.lean`.
- **Cold-boot/parser microbench gains (`#45`, `6e213c73`):** `collect_rollback_envs` `26.20x` (`-96.2%`), `verify_sbat_against_policy` `5.70x` (`-82.4%`), `verify_pe_sbat` `4.48x` (`-77.7%`), `read_pe` `1.24x` (`-19.1%`).

## Remaining Action Items

1. Review and merge `#49` (`DAB-276`, `0ade20ea`) to close the pre-boot PCIe BME scrub, AMD SKINIT PCR-17 FSM, and unified VDB/SBAT software gaps.
2. Execute `[hardware-blocked: DAB-638]` validation on physical Surface Pro 11 (`X1E80100`) and AMD Zen 5 silicon (SKINIT DRTM + hardware TPM2).
3. Cut the first tagged release via `.github/workflows/release-publish.yml` when ready to publish `philia093` on crates.io via OIDC Trusted Publishing.

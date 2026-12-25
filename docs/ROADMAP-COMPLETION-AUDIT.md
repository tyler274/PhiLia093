# PhiLia093 Roadmap Completion Audit

Traceability: `DAB-1252`, `DAB-586`, `DAB-1294`
Baseline: `tyler274/PhiLia093` `main` (`fb274d59`, post-`#49`/`#50`/`#51`/`#52`) plus Wave 74C (`DAB-1294`).

This document maps every feature and roadmap area advertised in [`../README.md`](../README.md) against verified merged pull requests, commit SHAs, formal verification assets, and remaining hardware-gated or release-gated items.

## Summary

- **Merged feature & security surface:** All software-side roadmap items listed in `README.md` are **100% done and merged** on `main` across PRs `#9`-`#52` (including `#49` `da8c81b8`, `#50` `70b14409`, `#51` `8ea6dbf9`, `#52` `fb274d59`).
- **Wave 74C hardening (`DAB-1294`, `DAB-1213`):** Adds hostile ESP TOML size/nesting/NUL caps (`philia093-config`), bounded expansion `try_stamp_values`/`try_build_matrix`/`try_build_variants` (`philia093-parsing`), BLS path traversal/control-byte validation (`philia093-bls`), bounded framebuffer layout & scroll checks (`philia093-menu-core`), and physical copy-range poison/overflow validation (`philia093-eficore-abi`).
- **Remaining non-software / deferred items:**
  1. `[hardware-blocked: DAB-638]` Live Qualcomm Snapdragon X Elite (`X1E80100`, Surface Pro 11) UEFI/OLED/DT hardware boot smoke.
  2. `[hardware-blocked: DAB-638]` Live AMD SKINIT silicon DRTM dynamic PCR-17 trigger and physical TPM2 PCR 5/7/11/12 validation outside `swtpm`.
  3. **Release tag:** Workspace version is `0.0.32` with crates.io metadata prepared (`#30`), and no GitHub Release tag (`v*`) has been cut yet.
  4. **Stale-brand allowlist:** Shrunk from `63 -> 60` in `#47` (`67245039`); remaining 60 entries are intentional compatibility aliases, `sbat.csv`, legacy PCR 12 namespace strings, and test binaries.

## Feature-by-Feature Completion Matrix

| README Area | Feature | Status | Evidence (PR / SHA / Path) |
| --- | --- | --- | --- |
| Configuration & BLS | Declarative TOML config (`\EFI\philia093\philia093.toml`), BLS discovery, version sorting, strict mode | **Done (merged)** | `#27` (`685184f4`), `#31` (`4d242b21`), `#42` (`de64251c`), `crates/config/`, `crates/bls/` |
| Configuration & BLS | Hostile ESP TOML caps, BLS path traversal guard, bounded `parsing` expansion, menu layout bounds | **Wave 74C** | `DAB-1294`, `DAB-1213`, `crates/{config,parsing,bls,menu-core,eficore-abi}/` |
| Configuration & BLS | Graphical/text boot menu (`philia093-menu-core`) & `zfs-rollback` dynamic generator | **Done (merged)** | `#41` (`e3460be8`), `#44` (`5e279b43`), `crates/menu-core/` |
| Security & Measured Boot | UEFI Secure Boot, SBAT verification, `.vdb` blocklist, TPM2 PCR 5/7/11/12 | **Done (merged)** | `#32` (`1a8bfb39`), `#34` (`ad77c31a`), `#45` (`6e213c73`), `docs/security/tpm2-pcr-policy.md` |
| Security & Measured Boot | Runtime TUF Secure Boot metadata verification (`tuf_metadata`) & PT-3 equivocation/path hardening | **Done (merged)** | `#29` (`734a461d`), `#39` (`9699f9c3`), `#46` (`8be81dea`) |
| Security & Measured Boot | `elysian-eac` UKI runtime policy enforcement (`eac_runtime`) & 64-byte `PL093HND` KARL slot | **Done (merged)** | `#41` (`e3460be8`), `docs/security/elysian-eac-uki-profile.md` |
| Security & Measured Boot | Core Isolation hardware probes & resilience watchdog latch | **Done (merged)** | `#28` (`96637a4e`), `#39` (`9699f9c3`) |
| Security & Measured Boot | Pre-boot PCIe BME scrub poison guard, AMD SKINIT DRTM PCR-17 FSM, unified VDB/SBAT verification | **Done (merged)** | `#49` (`da8c81b8`, `DAB-276`, `DAB-1213`) |
| Security & Measured Boot | Live silicon AMD SKINIT DRTM trigger & physical TPM2 PCR measurements | **Hardware-gated** | `[hardware-blocked: DAB-638]` |
| Boot-on-ZFS | Read-only OpenZFS access (single-disk, mirror, RAIDZ1) via `elysia-zfs` over UEFI BlockIO | **Done (merged)** | `#15` (`913c0b2c`), `#41` (`e3460be8`), `#51` (`8ea6dbf9`), `crates/zfs/` |
| Boot-on-ZFS | `elysian-rebuild-gen-*` rollback snapshot enumeration & submenu (`26.20x` speedup, Wave 70H alloc/mirror reuse) | **Done (merged)** | `#41` (`e3460be8`), `#44` (`5e279b43`), `#45` (`6e213c73`), `#51` (`8ea6dbf9`) |
| Boot Protocols | Direct Linux kernel boot (`x86_64` `bzImage`, `arm64` `Image`) & PT-3 span hardening | **Done (merged)** | `#24` (`75f37858`), `#43` (`2ea2dd4d`), `#46` (`8be81dea`) |
| Boot Protocols | Multiboot2 parser, info-tag builder, checked segment staging & handover trampoline | **Done (merged)** | `#25` (`1a3570a5`), `#40` (`ff1bcf98`), `#44` (`5e279b43`) |
| Boot Protocols | Runtime HTTP/HTTPS `uki-url` loader & `.dtbo` overlay application + PT-3 `mem_rsvmap` disjointness | **Done (merged)** | `#26` (`463220ed`), `#38` (`4a276751`), `#46` (`8be81dea`) |
| Boot Protocols | RISC-V UEFI / OFW DeviceTree validators & host/QEMU smoke (`riscv64-smoke.sh`) | **Done (merged)** | `#29` (`734a461d`), `#42` (`de64251c`) |
| Boot Protocols | Cryptographic `EFI_RNG_PROTOCOL` random seed handoff | **Done (merged)** | `#22` (`eb74f3c9`) |
| Boot Protocols | Surface Pro 11 (`X1E80100`) live hardware boot smoke | **Hardware-gated** | `[hardware-blocked: DAB-638]`, `docs/hardware/surface-pro-11-x1e80100.md` |
| Pre-Boot Diagnostics | Pure-Rust UEFI memory test (`philia093-memtest-efi` + `memtest-core`) | **Done (merged)** | `#17` (`f051bb80`), `#23` (`7f78e433`) |
| Formal Verification & CI | Verus SMT (18 modules on `main`, +1 in Wave 74C), Kani `0.68.0`, Loom DPOR, Miri Tree Borrows, Lean `4.35.0` | **Done (merged)** | `#19`-`#21`, `#33`, `#49` (`da8c81b8`), `#51` (`8ea6dbf9`), `#52` (`fb274d59`) |
| Formal Verification & CI | Drop-in `formal/proof-manifest.d/` loader & v2 monotonic ratchet (`107 -> 119` Verus `proof fn`s) | **Done (merged)** | `#36` (`0060055e`), `#52` (`fb274d59`), `formal/proof-manifest.d/` |
| Formal Verification & CI | Headless OVMF + `swtpm` enforcing Secure Boot CI & `elyld-pe-smoke` | **Done (merged)** | `#32` (`1a8bfb39`), `#45` (`6e213c73`), `.github/workflows/ci-secureboot.yml` |
| NixOS & Identity | Declarative `philia093-efi` flake package, opt-in module (`usePhiLia093 = false`), facade crates | **Done (merged)** | `#9` (`22ca856c`), `#12` (`da89fbc9`), `nix/modules/philia093.nix`, `crates/nixos-tool/` |
| Branding & Docs | Legacy brand burn-down (`63 -> 60`), Wave 66-67 benchmark sync, roadmap audit (`#50`) | **Done (merged)** | `#35` (`1833992e`), `#47` (`67245039`), `#48` (`711c413d`), `#50` (`70b14409`) |
| Release Engineering | First tagged GitHub Release (`v*`) & crates.io OIDC publish | **Pending** | Workspace at `0.0.32`; `.github/workflows/release-publish.yml` ready |

## Verification Assets on `main` (`fb274d59`) + Wave 74C

- **Proof-ratchet totals (`formal/proof-ratchet.json`):** `107 -> 119` Verus `proof fn`s (`0` escapes; Wave 74C module verified at `23 verified (0 errors)`), `99 -> 101` Kani harnesses (`0` `kani::assume`), `11` Loom DPOR tests, `37` Lean `4.35.0` theorems (`0` escapes), `404 -> 408` host tests, `90.7%` pure-safe / `9.3%` TCB ceiling, `112` UEFI `unsafe` tokens (unchanged).
- **Verus SMT modules (18 on `main`, +1 in Wave 74C = 19):** `core_isolation_tuf_invariants.rs`, `firmware_resilience_invariants.rs`, `linux_direct_action_invariants.rs`, `linux_direct_boot_invariants.rs`, `loaders_segment_invariants.rs`, `memtest_invariants.rs`, `multiboot2_action_invariants.rs`, `multiboot2_invariants.rs`, `philia093_boot_invariants.rs`, `pt3_redteam_philia_invariants.rs`, `random_seed_invariants.rs`, `riscv_ofw_release_invariants.rs`, `tuf_riscv_dt_invariants.rs`, `uki_url_chainload_policy_invariants.rs`, `uki_url_dtbo_invariants.rs`, `w69f_philia_drtm_sbat_invariants.rs`, `w70h_philia_zfs_perf_invariants.rs`, `zfs_menu_eac_karl_invariants.rs`, plus Wave 74C `w74c_config_bls_menu_invariants.rs`.
- **Lean `4.35.0` certificates (3):** `BootOrder.lean`, `EfiPath.lean`, `MemtestRanges.lean`.
- **Cold-boot/parser microbench gains (`#45`, `6e213c73`):** `collect_rollback_envs` `26.20x` (`-96.2%`), `verify_sbat_against_policy` `5.70x` (`-82.4%`), `verify_pe_sbat` `4.48x` (`-77.7%`), `read_pe` `1.24x` (`-19.1%`).

## Remaining Action Items

1. Execute `[hardware-blocked: DAB-638]` validation on physical Surface Pro 11 (`X1E80100`) and AMD Zen 5 silicon (SKINIT DRTM + hardware TPM2).
2. Cut the first tagged release via `.github/workflows/release-publish.yml` when ready to publish `philia093` on crates.io via OIDC Trusted Publishing.

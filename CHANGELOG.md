# Changelog

All notable changes to the `PhiLia093` UEFI bootloader workspace and published
crates are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.3.0] - 2027-01-02

### Added

- Added checked `Framebuffer::try_copy_from(&mut self, other: &Framebuffer) -> Result<()>`
  in `philia093-eficore` (`#80`, `DAB-3764`).
- Added unit tests and two assume-free Kani harnesses in `philia093-menu-core`
  covering RGB interpolation, scroll-window bounds, and layout centering
  (`#80`, `DAB-3764`).

### Fixed

- Widened `Rgb::lerp` and `lerp_channel` to `i128` to eliminate sign-wrap and
  multiplication overflow, made `scroll_window` overflow-free at `usize::MAX`,
  and tightened `LayoutMetrics::is_centered_within` non-overlap and screen-width
  checks (`#80`, `DAB-3764`).
- Hardened `Framebuffer` clipping (`y >= end_y`), empty-dimension `blit_changes`,
  `blit_region` bounds, and graphical GOP menu `try_compute`, `try_copy_from`,
  and `u128`/`i128` pointer/shape math (`#80`, `DAB-3764`).

### Changed

- Bumped workspace and published crates (`philia093`, `philia`, `demiurge`)
  from `1.2.0` to `1.3.0` per post-`1.0.0` SemVer 2.0.0 policy (`DAB-3479`,
  `DAB-3764`).

## [1.2.0] - 2027-01-02

### Added

- Added pure-safe `#![no_std]` `#![forbid(unsafe_code)]` zero-dependency
  `philia093::tpm2_zfs_unseal` module modeling the TPM 2.0 PCR `0..=7`
  `TPM2_PolicyPCR` ZFS root-pool key-unseal gate aligned with `DAB-169`,
  including constant-time SHA-256 digest comparison, `SecureBootMode`
  enforcement when PCR 7 is bound, `EFI_TCG2_BOOT_HASH_ALG_SHA256` bank
  verification, unit tests, and 3 zero-`kani::assume` Kani harnesses
  (`DAB-3498`, `DAB-3764`).

### Changed

- Bumped workspace and published crates (`philia093`, `philia`, `demiurge`)
  from `1.1.0` to `1.2.0` per post-`1.0.0` SemVer policy (`DAB-3498`,
  `DAB-3764`).

## [1.1.0] - 2027-01-02

### Added

- Added `MenuPalette::meets_wcag_aa`, `MenuPalette::min_contrast_ratio_x100`,
  `LayoutMetrics::is_centered_within`, `HOTKEY_BAR_MAX_COLS`, and
  `MenuState::{is_auto_boot_paused, pause_countdown}` in `philia093-menu-core`
  (`DAB-3770`).
- Added unit tests and zero-`kani::assume` Kani proofs covering WCAG AA/AAA
  contrast across all built-in presets, `1280x800` and HiDPI centering symmetry,
  and auto-boot pause state transitions (`DAB-3770`).

### Changed

- Polished graphical boot menu artwork presentation and comfort feedback:
  concise 61-column ASCII hotkey footer, clearer auto-boot countdown/pause
  status text (`Auto-boot in N s (any key pauses)` / `Paused`), and
  symmetrical champagne-gold and sakura header accent rule (`DAB-3770`).
- Bumped workspace and published crates (`philia093`, `philia`, `demiurge`)
  from `1.0.0` to `1.1.0` per post-`1.0.0` SemVer policy (`DAB-3770`).

## [1.0.0] - 2027-01-02

### Added

- Added pure-safe `#![no_std]` `#![forbid(unsafe_code)]` `riscv64` UEFI/OpenSBI
  handoff contract (`PL093RV6`), memory-map normalization, `PE_MACHINE_RISCV64`
  (`0x5064`), `riscv64` architecture arms, standalone Verus/Lean 4 proofs, and
  Kani harnesses (`#64`, `DAB-3440`).
- Added zero-dep `xtask` and colocated Verus/Lean 4 proofs under
  `crates/**/proofs/` (`#68`).

### Changed

- Promoted workspace and published crates (`philia093`, `philia`, `demiurge`)
  from `0.1.0-alpha.5` to stable `1.0.0` (`DAB-3479`, `DAB-3484`).
- Synced `.agents/skills` to `fb3a66ce` (`#65`, `DAB-3447`).
- Updated issue templates and bumped MB2 ESP image size to `64M` (`#67`,
  `DAB-3498`).
- Aligned `philia093-multiboot2` license to `Apache-2.0` to match the rest of
  the workspace and fenced `zeroize_slice` (`#73`, `DAB-3484`).

### Fixed

- Updated `.github/workflows/{unsafe-ratchet,semver-check,release-publish}.yml`
  manifest paths to `crates/formal/` after `elysian-realm`'s 10-domain split
  (`#69`, `DAB-3498`).
- Switched CRC-32 to a nibble lookup table and added checked `u32` FDT length
  handling (`#71`).
- Zeroized `HandoffPage` memory before freeing on `Drop` in `eficore-abi`
  (`#72`, `DAB-3498`).
- Hardened A/B dual-slot kernel fallback and boot counter (`#75`, `cc96ba90`).
- Enforced 112-byte PE32+ minimum optional header size in
  `validate_slot_pe_header` (`#76`, `fac71fbc`).

## [0.1.0-alpha.5] - 2026-12-27

### Changed

- Bumped workspace version to `0.1.0-alpha.5` (`#63`, `DAB-2091`).
- Synced `.agents/skills` and added drift check CI (`#61`, `#62`, `DAB-1914`).

## [0.1.0-alpha.4] - 2026-12-26

### Added

- Added FPGA bitstream trust-anchor and TPM2 handoff table (`#58`).
- Added 40-char SHA-pinned unsafe ratchet workflow (`#57`, `DAB-1455`).
- Extracted verified `safe_buf` helpers and documented unsafe ABI boundaries (`#55`).

### Fixed

- Replaced `fenix.fromToolchainFile` IFD with locked `rust-manifest` input (`#59`).
- Resolved `DAB-1355` release blockers and aligned workspace to `0.1.0-alpha.4` (`#54`, `DAB-1405`).

### Changed

- Completed subcrate README documentation and synced stack matrix (`#56`, `DAB-1453`).
- Added `.envrc` and `.direnv/` ignore rule (`#60`, `DAB-1637`).
- Hardened config, parsing, BLS, menu, and `eficore-abi` bounds (`#53`, `DAB-1294`).
- Updated `formal/proof-ratchet.json` to live main counts (`#52`, `DAB-1276`).

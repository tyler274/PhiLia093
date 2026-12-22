//! Demiurge alias facade crate re-exporting [`philia093`].
//!
//! This `#![no_std]`, `#![forbid(unsafe_code)]` crate provides the `demiurge`
//! package alias for the PhiLia093 UEFI bootloader identity and handoff contract types
//! (secure boot, Boot-on-ZFS, and core isolation). All items are re-exported directly
//! from [`philia093`].
//!
//! ## Documentation Targets
//!
//! This crate builds without `std` and is documented on `docs.rs` targeting
//! `x86_64-unknown-uefi` and `aarch64-unknown-uefi`.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub use philia093::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexports_philia093_identity_and_handoff_contract() {
        assert_eq!(PHILIA_BOOT_NAME, "PhiLia093");
        let contract = BootHandoffContract::new(BootPoolKind::ZfsBootPool);
        assert_eq!(contract.boot_pool, BootPoolKind::ZfsBootPool);
        assert_eq!(contract.schema_version, PHILIA_HANDOFF_SCHEMA_VERSION);
        assert!(contract.validate().is_ok());
    }
}

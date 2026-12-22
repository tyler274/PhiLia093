//! Safe `EFI_RNG_PROTOCOL` random seed handoff via `LINUX_EFI_RANDOM_SEED_TABLE_GUID`.
//!
//! Implementation lives in [`crate::random_seed`] with fail-closed entropy
//! validation and drop-zeroized temporary buffers.

pub use crate::random_seed::{InstalledRandomSeed, LINUX_EFI_RANDOM_SEED_TABLE_GUID};

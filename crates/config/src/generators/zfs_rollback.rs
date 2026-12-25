//! Configuration for the read-only OpenZFS `elysian-rebuild-gen-*` rollback generator.

use alloc::string::String;
use serde::{Deserialize, Serialize};

/// Default upper bound on generated rollback boot environments.
pub const DEFAULT_ZFS_ROLLBACK_MAX_ENTRIES: usize = 64;

/// Configuration for generating grouped OpenZFS rollback snapshot entries.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ZfsRollbackConfiguration {
    /// OpenZFS pool name to open read-only.
    pub pool: String,
    /// Optional dataset path (defaults to `bootfs` or pool root).
    #[serde(default)]
    pub dataset: Option<String>,
    /// Maximum number of generation snapshots to expose (clamped to 64).
    #[serde(default = "default_max_entries", rename = "max-entries")]
    pub max_entries: usize,
}

fn default_max_entries() -> usize {
    DEFAULT_ZFS_ROLLBACK_MAX_ENTRIES
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::{Error, MapDeserializer};

    #[test]
    fn zfs_rollback_generator_defaults_max_entries_to_64() {
        let map = MapDeserializer::<_, Error>::new(core::iter::once(("pool", "rpool")));
        let cfg = ZfsRollbackConfiguration::deserialize(map).expect("deserialize");
        assert_eq!(cfg.pool, "rpool");
        assert_eq!(cfg.dataset, None);
        assert_eq!(cfg.max_entries, DEFAULT_ZFS_ROLLBACK_MAX_ENTRIES);
    }
}

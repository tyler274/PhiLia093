//! Read-only OpenZFS `elysian-rebuild-gen-*` rollback snapshot discovery.
//!
//! Strictly read-only: enumerates generation snapshots from pool metadata without
//! performing writes, rollbacks, holds, or destroys.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use anyhow::{Context, Result, anyhow};
use elysia_zfs::{BlockDevice, SnapshotInfo, ZfsPool};

use crate::format_zfs_root;

/// Canonical snapshot name prefix emitted by `elysian-rebuild`.
pub const REBUILD_GEN_SNAPSHOT_PREFIX: &str = "elysian-rebuild-gen-";

/// Hard upper bound on rollback boot environments returned to the boot menu.
pub const MAX_ROLLBACK_ENVIRONMENTS: usize = 64;

/// Read-only metadata describing a discovered `elysian-rebuild-gen-*` boot environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackBootEnv {
    /// Parsed monotonically increasing rebuild generation number.
    pub generation: u64,
    /// Short snapshot name (without leading `@`).
    pub snapshot_name: String,
    /// Full OpenZFS snapshot specification (`<pool>[/<dataset>]@<snapshot>`).
    pub dataset_spec: String,
    /// Canonical `zfs:<spec>:/` root URI used by read-only BLS/UKI loaders.
    pub root_uri: String,
    /// Transaction group in which the snapshot was committed.
    pub creation_txg: u64,
    /// Creation timestamp (seconds since Unix epoch, if recorded by ZFS).
    pub creation_time: u64,
    /// Unique OpenZFS dataset GUID for this snapshot.
    pub guid: u64,
}

/// Strictly parses an `elysian-rebuild-gen-<N>` snapshot name, returning `N`.
///
/// Rejects empty suffixes, non-ASCII-digit characters, signs, whitespace, and `u64` overflow.
#[must_use]
pub fn parse_rebuild_generation(snapshot_name: &str) -> Option<u64> {
    let digits = snapshot_name.strip_prefix(REBUILD_GEN_SNAPSHOT_PREFIX)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// Filters, deduplicates, sorts (newest generation first), and bounds `snapshots`
/// into read-only [`RollbackBootEnv`] entries targeting `pool_name` and optional `dataset`.
#[must_use]
pub fn collect_rollback_envs(
    pool_name: &str,
    dataset: Option<&str>,
    snapshots: &[SnapshotInfo],
    max_entries: usize,
) -> Vec<RollbackBootEnv> {
    let limit = max_entries.min(MAX_ROLLBACK_ENVIRONMENTS);
    if limit == 0 {
        return Vec::new();
    }

    let base_spec = match dataset.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ds) => {
            let trimmed = ds.trim_matches('/');
            if trimmed == pool_name
                || trimmed
                    .strip_prefix(pool_name)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                trimmed.to_string()
            } else {
                format!("{}/{}", pool_name, trimmed)
            }
        }
        None => pool_name.to_string(),
    };

    // Filter, sort, dedup, and truncate lightweight Copy candidates BEFORE allocating
    // `snapshot_name`, `dataset_spec`, and `root_uri` Strings for the surviving <= 64 entries.
    let mut candidates: Vec<(&SnapshotInfo, u64)> = snapshots
        .iter()
        .filter_map(|snap| {
            let generation = parse_rebuild_generation(&snap.name)?;
            Some((snap, generation))
        })
        .collect();

    // Sort newest generation first; break ties by highest TXG, then lexical snapshot name.
    candidates.sort_unstable_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.0.creation_txg.cmp(&a.0.creation_txg))
            .then_with(|| a.0.name.cmp(&b.0.name))
    });
    // Keep only the preferred snapshot per generation number.
    candidates.dedup_by_key(|c| c.1);
    candidates.truncate(limit);

    let mut envs = Vec::with_capacity(candidates.len());
    for (snap, generation) in candidates {
        let dataset_spec = format!("{}@{}", base_spec, snap.name);
        let root_uri = format_zfs_root(&dataset_spec);
        envs.push(RollbackBootEnv {
            generation,
            snapshot_name: snap.name.clone(),
            dataset_spec,
            root_uri,
            creation_txg: snap.creation_txg,
            creation_time: snap.creation_time,
            guid: snap.guid,
        });
    }
    envs
}

/// Enumerates read-only `elysian-rebuild-gen-*` snapshots from `pool`.
///
/// Uses `dataset` when specified, otherwise falls back to the pool's `bootfs`
/// property or the pool root dataset.
pub fn enumerate_rollback_boot_envs<D: BlockDevice>(
    pool: &ZfsPool<D>,
    dataset: Option<&str>,
    max_entries: usize,
) -> Result<Vec<RollbackBootEnv>> {
    let base_spec = crate::resolve_dataset_spec(pool, dataset, None)?;
    let rel_dataset = if base_spec == pool.name() {
        ""
    } else {
        base_spec
            .strip_prefix(pool.name())
            .and_then(|s| s.strip_prefix('/'))
            .unwrap_or(&base_spec)
    };
    let snapshots = pool
        .list_snapshots(rel_dataset)
        .map_err(|err| anyhow!("unable to list ZFS snapshots for '{}': {}", base_spec, err))
        .context("read-only rollback enumeration failed")?;
    let ds_opt = if rel_dataset.is_empty() {
        None
    } else {
        Some(rel_dataset)
    };
    Ok(collect_rollback_envs(
        pool.name(),
        ds_opt,
        &snapshots,
        max_entries,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn make_snap(name: &str, txg: u64, time: u64, guid: u64) -> SnapshotInfo {
        SnapshotInfo {
            name: String::from(name),
            dataset_obj: 100 + txg,
            creation_txg: txg,
            creation_time: time,
            guid,
            referenced_bytes: 0,
            unique_bytes: 0,
        }
    }

    #[test]
    fn parses_valid_rebuild_gen_names_strictly() {
        assert_eq!(parse_rebuild_generation("elysian-rebuild-gen-0"), Some(0));
        assert_eq!(parse_rebuild_generation("elysian-rebuild-gen-42"), Some(42));
        assert_eq!(
            parse_rebuild_generation("elysian-rebuild-gen-0007"),
            Some(7)
        );
        assert_eq!(parse_rebuild_generation("elysian-rebuild-gen-"), None);
        assert_eq!(parse_rebuild_generation("elysian-rebuild-gen-+1"), None);
        assert_eq!(parse_rebuild_generation("elysian-rebuild-gen-1a"), None);
        assert_eq!(parse_rebuild_generation("elysian-rebuild-gen- 1"), None);
        assert_eq!(parse_rebuild_generation("snap1"), None);
        assert_eq!(
            parse_rebuild_generation("elysian-rebuild-gen-99999999999999999999999999"),
            None
        );
    }

    #[test]
    fn collects_dedups_sorts_newest_first_and_bounds() {
        let snaps = vec![
            make_snap("manual-backup", 5, 100, 1),
            make_snap("elysian-rebuild-gen-10", 10, 200, 2),
            make_snap("elysian-rebuild-gen-42", 42, 400, 3),
            make_snap("elysian-rebuild-gen-042", 50, 450, 4),
            make_snap("elysian-rebuild-gen-19", 19, 300, 5),
            make_snap("elysian-rebuild-gen-invalid", 99, 999, 6),
        ];

        let envs = collect_rollback_envs("rpool", Some("ROOT/elysia"), &snaps, 10);
        assert_eq!(envs.len(), 3);
        assert_eq!(envs[0].generation, 42);
        assert_eq!(envs[0].creation_txg, 50);
        assert_eq!(envs[0].snapshot_name, "elysian-rebuild-gen-042");
        assert_eq!(
            envs[0].root_uri,
            "zfs:rpool/ROOT/elysia@elysian-rebuild-gen-042:/"
        );
        assert_eq!(envs[1].generation, 19);
        assert_eq!(envs[2].generation, 10);

        let capped = collect_rollback_envs("rpool", None, &snaps, 2);
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[0].generation, 42);
        assert_eq!(capped[0].root_uri, "zfs:rpool@elysian-rebuild-gen-042:/");
        assert_eq!(capped[1].generation, 19);

        assert!(collect_rollback_envs("rpool", None, &snaps, 0).is_empty());
    }

    #[test]
    fn enforces_hard_max_rollback_environments_cap() {
        let mut snaps = Vec::new();
        for g in 0..(MAX_ROLLBACK_ENVIRONMENTS as u64 + 16) {
            snaps.push(make_snap(&format!("elysian-rebuild-gen-{}", g), g, g, g));
        }
        let envs = collect_rollback_envs("rpool", None, &snaps, usize::MAX);
        assert_eq!(envs.len(), MAX_ROLLBACK_ENVIRONMENTS);
        assert_eq!(envs[0].generation, MAX_ROLLBACK_ENVIRONMENTS as u64 + 15);
        assert_eq!(envs[envs.len() - 1].generation, 16);
    }
}

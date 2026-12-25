//! Read-only generator exposing OpenZFS `elysian-rebuild-gen-*` snapshots as a
//! grouped rollback boot-environment submenu.

use crate::context::SproutContext;
use crate::entries::BootableEntry;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use anyhow::{Result, bail};
use eficore::zfs::{MAX_ROLLBACK_ENVIRONMENTS, RollbackBootEnv, enumerate_rollback_boot_envs};
use philia093_config::entries::EntryDeclaration;
use philia093_config::generators::zfs_rollback::ZfsRollbackConfiguration;

/// Shared `sort_name` group key used to collapse rollback snapshots into one submenu.
pub const ZFS_ROLLBACK_GROUP_KEY: &str = "zfs-rollback";

/// Builds grouped read-only [`BootableEntry`] items from already-discovered
/// `elysian-rebuild-gen-*` rollback boot environments.
///
/// The newest generation anchors the submenu group; older generations are marked
/// as secondary profiles so interactive menus expose them under a single rollback
/// submenu without crowding the main entry list.
#[must_use]
pub fn entries_from_rollback_envs(
    context: &Rc<SproutContext>,
    envs: &[RollbackBootEnv],
) -> Vec<BootableEntry> {
    let mut entries = Vec::with_capacity(envs.len());
    for (idx, env) in envs.iter().take(MAX_ROLLBACK_ENVIRONMENTS).enumerate() {
        let mut child_ctx = context.fork();
        child_ctx.set("zfs-root", env.root_uri.clone());
        child_ctx.set("zfs-snapshot", env.snapshot_name.clone());
        child_ctx.set("zfs-generation", format!("{}", env.generation));
        let title = format!(
            "ZFS Rollback Gen {} ({})",
            env.generation, env.snapshot_name
        );
        child_ctx.set("title", title.clone());
        let declaration = EntryDeclaration {
            title: title.clone(),
            ..EntryDeclaration::default()
        };
        let profile = format!("gen-{}", env.generation);
        let name = if idx == 0 {
            String::from(ZFS_ROLLBACK_GROUP_KEY)
        } else {
            format!("{}@{}", ZFS_ROLLBACK_GROUP_KEY, profile)
        };
        let mut entry = BootableEntry::new(name, title, child_ctx.freeze(), declaration);
        if idx > 0 {
            entry.set_id_profile(&profile);
        }
        entries.push(entry);
    }
    entries
}

/// Opens `pool_name` read-only and generates grouped rollback boot-environment entries
/// for up to `max_entries` `elysian-rebuild-gen-*` snapshots on `dataset` (or `bootfs`).
pub fn generate_rollback_entries(
    context: &Rc<SproutContext>,
    pool_name: &str,
    dataset: Option<&str>,
    max_entries: usize,
) -> Result<Vec<BootableEntry>> {
    let pool = eficore::zfs::open_pool(pool_name)?;
    let envs = enumerate_rollback_boot_envs(&pool, dataset, max_entries)?;
    Ok(entries_from_rollback_envs(context, &envs))
}

/// Validates `configuration` and generates grouped read-only rollback entries.
pub fn generate(
    context: Rc<SproutContext>,
    configuration: &ZfsRollbackConfiguration,
) -> Result<Vec<BootableEntry>> {
    let pool = configuration.pool.trim();
    if pool.is_empty() {
        bail!("zfs-rollback generator requires a non-empty pool name");
    }
    let cap = configuration.max_entries.min(MAX_ROLLBACK_ENVIRONMENTS);
    if cap == 0 {
        return Ok(Vec::new());
    }
    generate_rollback_entries(&context, pool, configuration.dataset.as_deref(), cap)
}

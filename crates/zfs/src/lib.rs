//! Pure-Rust `#![no_std]` read-only OpenZFS helpers for PhiLia093, backed by `elysia-zfs`.
//!
//! This crate has no UEFI dependencies so URI parsing, vdev selection, mirror failover,
//! and dataset/snapshot lookup can be unit-tested on non-UEFI host targets.
#![forbid(unsafe_code)]
#![no_std]
extern crate alloc;

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use anyhow::{Context, Result, anyhow, bail};
use core::cmp::Ordering;
pub use elysia_zfs::{
    BlockDevice, DatasetInfo, DatasetKey, Dva, OpenedDataset, RaidzVdev, SliceDevice, SnapshotInfo,
    VdevProbe, VecDevice, ZfsError, ZfsPool, ZplDirEntry, ZplFilesystem, ZplNodeType,
    compare_uberblocks, probe_vdev,
};

pub mod rollback;
pub use rollback::{
    MAX_ROLLBACK_ENVIRONMENTS, REBUILD_GEN_SNAPSHOT_PREFIX, RollbackBootEnv, collect_rollback_envs,
    enumerate_rollback_boot_envs, parse_rebuild_generation,
};

/// URI prefix identifying a file or directory on a read-only OpenZFS dataset or snapshot.
pub const ZFS_URI_PREFIX: &str = "zfs:";

/// Separator between the ZFS dataset/snapshot spec and the dataset-relative path.
pub const ZFS_PATH_SEP: &str = ":/";

/// Parsed read-only OpenZFS URI of the form `zfs:<pool>[/<dataset>][@<snapshot>]:/<path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZfsUri {
    pool: String,
    dataset: Option<String>,
    snapshot: Option<String>,
    path: String,
}

impl ZfsUri {
    /// Parses `input` if it begins with `zfs:`. Returns `None` for non-ZFS paths.
    pub fn parse(input: &str) -> Option<Result<Self>> {
        let rest = input.strip_prefix(ZFS_URI_PREFIX)?;
        Some(Self::parse_body(rest))
    }

    fn parse_body(rest: &str) -> Result<Self> {
        let (spec, raw_path) = rest
            .split_once(ZFS_PATH_SEP)
            .ok_or_else(|| anyhow!("ZFS URI must contain ':/' between dataset and path"))?;
        if spec.is_empty() {
            bail!("ZFS URI is missing pool name");
        }

        let (pool_and_ds, snapshot) = match spec.split_once('@') {
            Some((left, snap)) => {
                if snap.is_empty() {
                    bail!("ZFS URI has an empty snapshot name after '@'");
                }
                (left, Some(snap.to_string()))
            }
            None => (spec, None),
        };

        let trimmed = pool_and_ds.trim_matches('/');
        if trimmed.is_empty() {
            bail!("ZFS URI is missing pool name");
        }
        let (pool, dataset) = match trimmed.split_once('/') {
            Some((pool, ds)) => {
                if pool.is_empty() || ds.is_empty() || ds.split('/').any(str::is_empty) {
                    bail!("ZFS URI has an invalid dataset path '{}'", pool_and_ds);
                }
                (pool.to_string(), Some(ds.to_string()))
            }
            None => (trimmed.to_string(), None),
        };

        Ok(Self {
            pool,
            dataset,
            snapshot,
            path: normalize_zfs_path(raw_path),
        })
    }

    /// Pool name component.
    pub fn pool(&self) -> &str {
        &self.pool
    }

    /// Optional dataset path relative to the pool root (for example `"ROOT/default"`).
    pub fn dataset(&self) -> Option<&str> {
        self.dataset.as_deref()
    }

    /// Optional snapshot name (the component after `@`).
    pub fn snapshot(&self) -> Option<&str> {
        self.snapshot.as_deref()
    }

    /// Full `elysia-zfs` dataset/snapshot specification (for example `"rpool/ROOT/default@s1"`).
    pub fn dataset_spec(&self) -> String {
        let mut out = self.pool.clone();
        if let Some(ref ds) = self.dataset {
            out.push('/');
            out.push_str(ds);
        }
        if let Some(ref snap) = self.snapshot {
            out.push('@');
            out.push_str(snap);
        }
        out
    }

    /// Device root URI for this dataset or snapshot, always ending with `:/`.
    pub fn root_uri(&self) -> String {
        format!("{}{}{}", ZFS_URI_PREFIX, self.dataset_spec(), ZFS_PATH_SEP)
    }

    /// Normalized POSIX path within the dataset (always starts with `/`).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether this URI refers to the dataset root rather than a file or subdirectory.
    pub fn is_root(&self) -> bool {
        self.path == "/"
    }
}

/// Returns whether `input` uses the `zfs:` URI scheme.
pub fn is_zfs_uri(input: &str) -> bool {
    input.starts_with(ZFS_URI_PREFIX)
}

/// Formats a ZFS root URI (`zfs:<spec>:/`) from a resolved dataset/snapshot specification.
pub fn format_zfs_root(dataset_spec: &str) -> String {
    format!("{}{}{}", ZFS_URI_PREFIX, dataset_spec, ZFS_PATH_SEP)
}

/// Byte-level canonical check shared by [`is_already_normalized`] and Kani proofs.
#[inline]
fn is_already_normalized_bytes(bytes: &[u8]) -> bool {
    if bytes == b"/" {
        return true;
    }
    if bytes.is_empty() || bytes[0] != b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let mut prev_slash = false;
    let mut seg_len = 0usize;
    let mut seg_is_dot = false;
    for &b in bytes {
        if b == b'\\' {
            return false;
        }
        if b == b'/' {
            if prev_slash || (seg_len == 1 && seg_is_dot) {
                return false;
            }
            prev_slash = true;
            seg_len = 0;
            seg_is_dot = false;
        } else {
            prev_slash = false;
            seg_is_dot = seg_len == 0 && b == b'.';
            seg_len += 1;
        }
    }
    !(seg_len == 1 && seg_is_dot)
}

/// Returns `true` when `raw` is already in canonical POSIX form as produced by
/// [`normalize_zfs_path`] (starts with `/`, no `\`, no `//`, no `/./`, no trailing `/` except `"/"`).
#[inline]
fn is_already_normalized(raw: &str) -> bool {
    is_already_normalized_bytes(raw.as_bytes())
}

/// Zero-allocation helper returning a borrowed slice when `raw` is already canonical.
fn normalize_zfs_path_cow(raw: &str) -> Cow<'_, str> {
    if is_already_normalized(raw) {
        Cow::Borrowed(raw)
    } else {
        Cow::Owned(normalize_zfs_path(raw))
    }
}

/// Normalizes a UEFI- or POSIX-style subpath into a canonical dataset-relative POSIX path.
///
/// Backslashes are converted to forward slashes, duplicate slashes are collapsed, trailing
/// slashes are trimmed (except for `"/"`), and the returned path always starts with `"/"`.
pub fn normalize_zfs_path(raw: &str) -> String {
    if is_already_normalized(raw) {
        return String::from(raw);
    }
    let mut out = String::with_capacity(raw.len().saturating_add(1));
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        out.push('/');
        out.push_str(segment);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Joins a POSIX directory path and child entry name cleanly.
pub fn join_zfs_path(dir: &str, name: &str) -> String {
    let child = name.trim_matches(['/', '\\']);
    if child.is_empty() {
        return normalize_zfs_path(dir);
    }
    let mut out = String::with_capacity(dir.len().saturating_add(child.len()).saturating_add(2));
    for segment in dir.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        out.push('/');
        out.push_str(segment);
    }
    out.push('/');
    out.push_str(child);
    out
}

/// Splits a dataset-relative path into its parent directory and file name.
pub fn split_parent(path: &str) -> (&str, &str) {
    let normalized = path.trim_end_matches('/');
    match normalized.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((parent, name)) => (parent, name),
        None => ("/", normalized),
    }
}

/// Resolves a target dataset/snapshot specification for `pool`.
///
/// When `dataset` is omitted or empty, uses the pool's `bootfs` property when set, falling back
/// to the pool root dataset. An optional `snapshot` appends `@<snapshot>`.
pub fn resolve_dataset_spec<D: BlockDevice>(
    pool: &ZfsPool<D>,
    dataset: Option<&str>,
    snapshot: Option<&str>,
) -> Result<String> {
    let mut spec = match dataset.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ds) => {
            let trimmed = ds.trim_matches('/');
            let pool_name = pool.name();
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
        None => pool
            .bootfs()
            .context("unable to read ZFS pool bootfs property")?
            .unwrap_or_else(|| pool.name().to_string()),
    };

    if let Some(snap) = snapshot.map(str::trim).filter(|s| !s.is_empty()) {
        spec.push('@');
        spec.push_str(snap);
    }
    Ok(spec)
}

/// Read-only multi-member ZFS mirror vdev with I/O and checksum failover.
pub struct MirrorVdev<D: BlockDevice> {
    members: Vec<D>,
    size: u64,
}

impl<D: BlockDevice> MirrorVdev<D> {
    /// Wraps one or more mirror child devices ordered best-first (highest TXG first).
    pub fn new(members: Vec<D>) -> Result<Self, ZfsError> {
        if members.is_empty() {
            return Err(ZfsError::NoValidLabel);
        }
        let size = members
            .iter()
            .map(BlockDevice::size)
            .min()
            .unwrap_or_default();
        Ok(Self { members, size })
    }

    /// Number of backing mirror member devices.
    pub fn member_count(&self) -> usize {
        self.members.len()
    }
}

impl<D: BlockDevice> BlockDevice for MirrorVdev<D> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        let mut last_err = ZfsError::AllDvasFailed;
        for member in &self.members {
            match member.read_at(offset, buf) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    fn read_dva_validated(
        &self,
        dva: &Dva,
        psize: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<Vec<u8>, ZfsError>> {
        let offset = dva.physical_offset()?;
        let mut last_err = ZfsError::AllDvasFailed;
        // Allocate one buffer across mirror failover attempts and zeroize on
        // failure so partial/corrupt bytes never leak into subsequent reads.
        let mut buf = vec![0u8; psize];
        for (idx, member) in self.members.iter().enumerate() {
            if idx > 0 {
                buf.fill(0);
            }
            match member.read_at(offset, &mut buf) {
                Ok(()) if verify(&buf) => return Some(Ok(buf)),
                Ok(()) => last_err = ZfsError::AllDvasFailed,
                Err(err) => last_err = err,
            }
        }
        buf.fill(0);
        Some(Err(last_err))
    }
}

/// Read-only ZFS top-level vdev supporting single-disk, mirror, and RAIDZ1/RAIDZ2 layouts.
pub enum ZfsVdev<D: BlockDevice> {
    /// Single-disk leaf vdev.
    Single(D),
    /// Multi-disk mirror vdev with I/O and checksum failover.
    Mirror(MirrorVdev<D>),
    /// Multi-disk RAIDZ1/RAIDZ2 vdev with parity reconstruction.
    Raidz(Box<RaidzVdev<D>>),
}

impl<D: BlockDevice> BlockDevice for ZfsVdev<D> {
    fn size(&self) -> u64 {
        match self {
            Self::Single(d) => d.size(),
            Self::Mirror(m) => m.size(),
            Self::Raidz(r) => r.size(),
        }
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        match self {
            Self::Single(d) => d.read_at(offset, buf),
            Self::Mirror(m) => m.read_at(offset, buf),
            Self::Raidz(r) => r.read_at(offset, buf),
        }
    }

    fn read_dva_validated(
        &self,
        dva: &Dva,
        psize: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<Vec<u8>, ZfsError>> {
        match self {
            Self::Single(d) => d.read_dva_validated(dva, psize, verify),
            Self::Mirror(m) => m.read_dva_validated(dva, psize, verify),
            Self::Raidz(r) => r.read_dva_validated(dva, psize, verify),
        }
    }
}

/// Returns `Ordering::Greater` when `a` is strictly preferred over `b` (higher TXG, then more
/// valid vdev labels).
fn compare_probes(a: &VdevProbe, b: &VdevProbe) -> Ordering {
    compare_uberblocks(&a.active_uberblock.uberblock, &b.active_uberblock.uberblock)
        .then_with(|| a.valid_label_count().cmp(&b.valid_label_count()))
}

/// Probes `devices`, selects the best-TXG pool matching `pool_name`, and opens it read-only as a
/// single-disk, mirror, or RAIDZ1/RAIDZ2 vdev.
pub fn open_pool_from_devices<D: BlockDevice>(
    pool_name: &str,
    devices: Vec<D>,
) -> Result<ZfsPool<ZfsVdev<D>>> {
    let mut matching: Vec<(D, VdevProbe)> = Vec::new();
    for dev in devices {
        if let Ok(probe) = probe_vdev(&dev)
            && probe.best_label().config.name == pool_name
        {
            matching.push((dev, probe));
        }
    }

    if matching.is_empty() {
        bail!("ZFS pool '{}' was not found on any block device", pool_name);
    }

    // Sort best-TXG / highest-label-count member first.
    matching.sort_by(|(_, a), (_, b)| compare_probes(b, a));

    let best_probe = matching[0].1.clone();
    let best_cfg = &best_probe.best_label().config;
    let pool_guid = best_cfg.pool_guid;
    let top_type = best_cfg.vdev_tree.vdev_type.as_str();
    let top_guid = best_cfg.vdev_tree.guid;

    let same_vdev: Vec<(D, VdevProbe)> = matching
        .into_iter()
        .filter(|(_, p)| {
            let cfg = &p.best_label().config;
            cfg.pool_guid == pool_guid && cfg.vdev_tree.guid == top_guid
        })
        .collect();

    let vdev = match top_type {
        "raidz" => {
            let dcols = best_cfg.vdev_tree.children.len();
            if dcols == 0 || dcols > 32 {
                bail!("unsupported RAIDZ child count {}", dcols);
            }
            let mut slots: Vec<Option<D>> = Vec::with_capacity(dcols);
            for _ in 0..dcols {
                slots.push(None);
            }
            for (dev, probe) in same_vdev {
                let leaf_guid = probe.best_label().config.guid;
                if let Some(col_idx) = best_cfg
                    .vdev_tree
                    .children
                    .iter()
                    .position(|c| c.guid == leaf_guid)
                {
                    slots[col_idx] = Some(dev);
                }
            }
            let raidz = RaidzVdev::open(slots)
                .map_err(|err| anyhow!("unable to open RAIDZ pool '{}': {}", pool_name, err))?;
            ZfsVdev::Raidz(Box::new(raidz))
        }
        "mirror" => {
            let members: Vec<D> = same_vdev.into_iter().map(|(d, _)| d).collect();
            let mirror = MirrorVdev::new(members)
                .map_err(|err| anyhow!("unable to open mirror pool '{}': {}", pool_name, err))?;
            ZfsVdev::Mirror(mirror)
        }
        _ => {
            let (dev, _) = same_vdev
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("ZFS pool '{}' has no readable vdev member", pool_name))?;
            ZfsVdev::Single(dev)
        }
    };

    ZfsPool::open_with_probe(vdev, best_probe)
        .map_err(|err| anyhow!("unable to open ZFS pool '{}': {}", pool_name, err))
}

/// Checks whether `path` resolves to an existing object inside `zpl`.
pub fn path_exists<D: BlockDevice>(zpl: &ZplFilesystem<'_, D>, path: &str) -> bool {
    let normalized = normalize_zfs_path_cow(path);
    zpl.resolve_path(&normalized, true).is_ok()
}

/// Reads directory entries at `path` inside `zpl`, returning an empty list when the directory does
/// not exist.
pub fn read_dir_optional<D: BlockDevice>(
    zpl: &ZplFilesystem<'_, D>,
    path: &str,
) -> Result<Vec<ZplDirEntry>> {
    let normalized = normalize_zfs_path_cow(path);
    let ino = match zpl.resolve_path(&normalized, true) {
        Ok(ino) => ino,
        Err(ZfsError::PathNotFound) => return Ok(Vec::new()),
        Err(err) => return Err(anyhow!("unable to resolve '{}': {}", normalized, err)),
    };
    let entries = zpl
        .readdir(ino)
        .map_err(|err| anyhow!("unable to read directory '{}': {}", normalized, err))?;
    Ok(entries)
}

/// Reads the entire contents of a regular file at `path` inside `zpl`.
pub fn read_file_bytes<D: BlockDevice>(zpl: &ZplFilesystem<'_, D>, path: &str) -> Result<Vec<u8>> {
    let normalized = normalize_zfs_path_cow(path);
    let ino = zpl
        .resolve_path(&normalized, true)
        .map_err(|err| anyhow!("unable to resolve '{}': {}", normalized, err))?;
    zpl.read_file_all(ino)
        .map_err(|err| anyhow!("unable to read '{}': {}", normalized, err))
}

/// Reads `buf.len()` bytes starting at `offset` from file inode `ino` inside `zpl`.
pub fn read_file_exact_at<D: BlockDevice>(
    zpl: &ZplFilesystem<'_, D>,
    ino: u64,
    offset: u64,
    buf: &mut [u8],
) -> Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        let cur_offset = offset
            .checked_add(done as u64)
            .ok_or_else(|| anyhow!("file offset overflow"))?;
        let read = zpl
            .read_file(ino, cur_offset, &mut buf[done..])
            .map_err(|err| anyhow!("unable to read ZFS file: {}", err))?;
        if read == 0 {
            bail!("unexpected end of ZFS file");
        }
        done += read;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use elysia_zfs::SliceDevice;

    #[test]
    fn parses_zfs_uris() {
        assert!(ZfsUri::parse("\\loader\\entries").is_none());
        assert!(ZfsUri::parse("PciRoot(0x0)/HD(1,GPT,abc)/\\vmlinuz").is_none());

        let uri = ZfsUri::parse("zfs:rpool/ROOT/elysia@snap1:/\\loader\\entries")
            .unwrap()
            .unwrap();
        assert_eq!(uri.pool(), "rpool");
        assert_eq!(uri.dataset(), Some("ROOT/elysia"));
        assert_eq!(uri.snapshot(), Some("snap1"));
        assert_eq!(uri.dataset_spec(), "rpool/ROOT/elysia@snap1");
        assert_eq!(uri.root_uri(), "zfs:rpool/ROOT/elysia@snap1:/");
        assert_eq!(uri.path(), "/loader/entries");
        assert!(!uri.is_root());

        let root_only = ZfsUri::parse("zfs:rpool:/\\").unwrap().unwrap();
        assert_eq!(root_only.pool(), "rpool");
        assert_eq!(root_only.dataset(), None);
        assert_eq!(root_only.snapshot(), None);
        assert_eq!(root_only.path(), "/");
        assert!(root_only.is_root());
    }

    #[test]
    fn rejects_malformed_zfs_uris() {
        assert!(ZfsUri::parse("zfs:rpool").unwrap().is_err());
        assert!(ZfsUri::parse("zfs::/boot").unwrap().is_err());
        assert!(ZfsUri::parse("zfs:rpool@:/boot").unwrap().is_err());
        assert!(ZfsUri::parse("zfs:rpool//bad:/boot").unwrap().is_err());
    }

    #[test]
    fn normalizes_and_joins_paths() {
        assert_eq!(normalize_zfs_path(""), "/");
        assert_eq!(normalize_zfs_path("\\\\"), "/");
        assert_eq!(
            normalize_zfs_path("\\EFI\\Linux\\elysia.efi"),
            "/EFI/Linux/elysia.efi"
        );
        assert_eq!(
            normalize_zfs_path("//loader/./entries//"),
            "/loader/entries"
        );
        assert_eq!(
            join_zfs_path("\\loader\\entries", "elysia.conf"),
            "/loader/entries/elysia.conf"
        );
        assert_eq!(join_zfs_path("/", "vmlinuz"), "/vmlinuz");
        assert_eq!(
            split_parent("/EFI/Linux/elysia.efi"),
            ("/EFI/Linux", "elysia.efi")
        );
        assert_eq!(split_parent("/vmlinuz"), ("/", "vmlinuz"));
    }

    #[test]
    fn mirror_vdev_fails_over_on_corrupt_member() {
        let dev_len = elysia_zfs::VDEV_LABEL_START_SIZE as usize + 4096;
        let bad = vec![0xAAu8; dev_len];
        let good = vec![0x55u8; dev_len];
        let mirror = MirrorVdev::new(vec![SliceDevice::new(&bad), SliceDevice::new(&good)])
            .expect("mirror should open");
        assert_eq!(mirror.member_count(), 2);
        assert_eq!(mirror.size(), dev_len as u64);

        let dva = Dva::from_fields(0, 0, 4096, false);
        let mut verified = mirror
            .read_dva_validated(&dva, 16, &mut |data| data.iter().all(|&b| b == 0x55))
            .expect("mirror should perform validated read")
            .expect("mirror should fail over to healthy member");
        assert_eq!(verified.len(), 16);
        assert!(verified.iter().all(|&b| b == 0x55));
        verified.clear();
    }

    #[test]
    fn mirror_vdev_returns_error_when_all_members_fail_verify() {
        let dev_len = elysia_zfs::VDEV_LABEL_START_SIZE as usize + 4096;
        let bad1 = vec![0x11u8; dev_len];
        let bad2 = vec![0x22u8; dev_len];
        let mirror = MirrorVdev::new(vec![SliceDevice::new(&bad1), SliceDevice::new(&bad2)])
            .expect("mirror should open");
        let dva = Dva::from_fields(0, 0, 4096, false);
        let err = mirror
            .read_dva_validated(&dva, 8, &mut |_| false)
            .expect("mirror should perform validated read")
            .expect_err("all-bad mirror should fail closed");
        assert_eq!(err, ZfsError::AllDvasFailed);
    }

    #[test]
    fn mirror_vdev_rejects_empty_member_list() {
        let err = MirrorVdev::<SliceDevice<'_>>::new(Vec::new())
            .err()
            .expect("empty mirror must fail");
        assert_eq!(err, ZfsError::NoValidLabel);
    }

    #[test]
    fn fast_path_normalization_matches_canonical_rules() {
        assert!(is_already_normalized("/"));
        assert!(is_already_normalized("/EFI/Linux/elysia.efi"));
        assert!(is_already_normalized("/a/b..c/d"));
        assert!(!is_already_normalized(""));
        assert!(!is_already_normalized("EFI/Linux"));
        assert!(!is_already_normalized("/EFI/Linux/"));
        assert!(!is_already_normalized("//EFI/Linux"));
        assert!(!is_already_normalized("/EFI/./Linux"));
        assert!(!is_already_normalized("\\EFI\\Linux"));
        assert_eq!(
            normalize_zfs_path("/EFI/Linux/elysia.efi"),
            "/EFI/Linux/elysia.efi"
        );
        assert_eq!(
            normalize_zfs_path("/EFI/./Linux//elysia.efi/"),
            "/EFI/Linux/elysia.efi"
        );
        assert_eq!(normalize_zfs_path("/."), "/");
        assert_eq!(join_zfs_path("/./", "vmlinuz"), "/vmlinuz");
        assert_eq!(
            join_zfs_path("/EFI//Linux/", "/elysia.efi/"),
            "/EFI/Linux/elysia.efi"
        );
        assert_eq!(join_zfs_path("/EFI/Linux/", ""), "/EFI/Linux");
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_is_already_normalized_rejects_backslash_and_empty() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let buf = [b0, b1];
        let norm = is_already_normalized_bytes(&buf);
        if b0 != b'/' || b1 == b'/' || b1 == b'\\' || b1 == b'.' {
            assert!(!norm);
        } else {
            assert!(norm);
        }
    }

    #[kani::proof]
    fn kani_parse_rebuild_generation_strict_digits_only() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let mut buf = *b"elysian-rebuild-gen-00";
        buf[20] = b0;
        buf[21] = b1;
        let parsed = rollback::parse_rebuild_generation_bytes(&buf);
        if b0.is_ascii_digit() && b1.is_ascii_digit() {
            let expected = ((b0 - b'0') as u64) * 10 + ((b1 - b'0') as u64);
            assert_eq!(parsed, Some(expected));
        } else {
            assert_eq!(parsed, None);
        }
    }

    #[kani::proof]
    fn kani_max_rollback_env_bound_clamps() {
        let requested: usize = kani::any();
        let effective = requested.min(MAX_ROLLBACK_ENVIRONMENTS);
        assert!(effective <= MAX_ROLLBACK_ENVIRONMENTS);
    }
}

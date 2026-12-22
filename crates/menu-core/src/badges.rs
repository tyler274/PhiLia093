//! Entry badge classification for boot menu rows.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Semantic kind of a boot menu entry badge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadgeKind {
    /// Default boot entry (`DEFAULT`).
    Default,
    /// Elysia / Elysian Realm kernel entry (`ELYSIA`).
    Elysia,
    /// NixOS boot entry (`NIXOS`).
    NixOs,
    /// ZFS-backed boot entry (`ZFS`).
    Zfs,
    /// Unified Kernel Image entry (`UKI`).
    Uki,
    /// Read-only `elysian-eac` locked entry (`EAC`).
    EacLocked,
    /// Recovery / rescue / safe-mode entry (`RECOVERY`).
    Recovery,
    /// Interactive UEFI shell entry (`SHELL`).
    Shell,
    /// Hardware diagnostics and Rust memory test entry (`DIAG`).
    Diag,
    /// Boot counter exhausted (`BAD`).
    BadCounter,
    /// Collapsed multi-profile UKI entry group (`+N PROF`).
    Profiles,
}

/// A rendered badge pill shown on the right edge of a boot entry row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryBadge {
    /// Semantic badge kind for tint selection.
    pub kind: BadgeKind,
    /// Short uppercase ASCII label.
    pub label: String,
}

impl EntryBadge {
    /// Constructs a new badge with a static label.
    #[must_use]
    pub fn new(kind: BadgeKind, label: &str) -> Self {
        Self {
            kind,
            label: String::from(label),
        }
    }
}

/// Entry metadata passed to [`classify_badges`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BadgeInput<'a> {
    /// Entry machine name or key.
    pub name: &'a str,
    /// Human-readable entry title.
    pub title: &'a str,
    /// True if this entry is the default boot target.
    pub is_default: bool,
    /// True if this entry's boot counter is exhausted.
    pub is_bad: bool,
    /// True if this entry chainloads a Unified Kernel Image (`.efi`).
    pub is_uki: bool,
    /// True if this entry boots from a ZFS pool.
    pub is_zfs: bool,
    /// True if this entry launches the interactive UEFI shell.
    pub is_shell: bool,
    /// True if `elysian-eac` enforces read-only command lines.
    pub eac_locked: bool,
    /// Number of additional UKI profiles collapsed under this entry.
    pub extra_profile_count: usize,
}

/// Derives up to three compact badges for a boot entry from its metadata.
#[must_use]
pub fn classify_badges(input: BadgeInput<'_>) -> Vec<EntryBadge> {
    let mut out = Vec::new();
    let lower_name = input.name.to_ascii_lowercase();
    let lower_title = input.title.to_ascii_lowercase();
    let contains = |needle: &str| lower_name.contains(needle) || lower_title.contains(needle);

    if input.is_bad {
        out.push(EntryBadge::new(BadgeKind::BadCounter, "BAD"));
    }
    if input.is_default {
        out.push(EntryBadge::new(BadgeKind::Default, "DEF"));
    }
    if input.eac_locked && !input.is_shell {
        out.push(EntryBadge::new(BadgeKind::EacLocked, "EAC"));
    }
    if input.extra_profile_count > 0 {
        out.push(EntryBadge {
            kind: BadgeKind::Profiles,
            label: format!("+{}P", input.extra_profile_count),
        });
    }
    if input.is_shell || contains("shell") {
        out.push(EntryBadge::new(BadgeKind::Shell, "SHELL"));
    } else if contains("memtest") || contains("diagnostic") {
        out.push(EntryBadge::new(BadgeKind::Diag, "DIAG"));
    } else if contains("recovery") || contains("rescue") || contains("debug") {
        out.push(EntryBadge::new(BadgeKind::Recovery, "REC"));
    } else if contains("elysia") || contains("moss") {
        out.push(EntryBadge::new(BadgeKind::Elysia, "ELYSIA"));
    } else if contains("nixos") {
        out.push(EntryBadge::new(BadgeKind::NixOs, "NIXOS"));
    }
    if input.is_zfs || contains("zfs") || contains("rpool") || contains("bpool") {
        out.push(EntryBadge::new(BadgeKind::Zfs, "ZFS"));
    } else if input.is_uki || contains(".efi") {
        out.push(EntryBadge::new(BadgeKind::Uki, "UKI"));
    }

    out.truncate(3);
    out
}

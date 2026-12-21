//! Pure `no_std` policy helpers for UEFI driver autoloading and removable/LiveUSB fallback boot.

use core::cmp::Ordering;

/// Directories scanned for autoloaded UEFI drivers in descending precedence order.
pub const AUTOLOAD_DRIVER_DIRS: &[&str] = &[
    "\\EFI\\philia093\\drivers",
    "\\philia093\\drivers",
    "\\EFI\\sprout\\drivers",
];

/// Hard upper bound on autoloaded UEFI drivers per boot to prevent runaway scans.
pub const MAX_AUTOLOAD_DRIVERS: usize = 64;

/// Standard UEFI removable-media fallback executable paths (without leading drive node).
pub const REMOVABLE_FALLBACK_IMAGE_PATHS: &[&str] = &[
    "\\EFI\\BOOT\\BOOTX64.EFI",
    "\\EFI\\BOOT\\BOOTAA64.EFI",
    "\\EFI\\BOOT\\BOOTIA32.EFI",
    "\\EFI\\BOOT\\BOOTRISCV64.EFI",
];

/// Returns `true` if `name` is a safe `.efi` filename eligible for automatic driver loading.
#[must_use]
pub fn is_autoload_driver_filename(name: &str) -> bool {
    if name.len() < 5 || name.starts_with('.') {
        return false;
    }
    if !name
        .as_bytes()
        .iter()
        .all(|&b| b >= 0x20 && b != 0x7f && b != b'\\' && b != b'/')
    {
        return false;
    }
    if name.contains("..") {
        return false;
    }
    let suffix = &name.as_bytes()[name.len() - 4..];
    suffix.eq_ignore_ascii_case(b".efi")
}

/// Returns the filename component after the final `\` or `/` separator.
#[must_use]
pub fn efi_path_basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Compares two strings for ASCII case-insensitive equality.
#[must_use]
pub fn ascii_eq_ignore_case(a: &str, b: &str) -> bool {
    a.as_bytes().eq_ignore_ascii_case(b.as_bytes())
}

/// Deterministic total ordering by ASCII lowercase bytes, breaking ties with raw bytes.
#[must_use]
pub fn ascii_lowercase_cmp(a: &str, b: &str) -> Ordering {
    for (&ba, &bb) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        let la = ba.to_ascii_lowercase();
        let lb = bb.to_ascii_lowercase();
        match la.cmp(&lb) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    match a.len().cmp(&b.len()) {
        Ordering::Equal => a.as_bytes().cmp(b.as_bytes()),
        ord => ord,
    }
}

/// Returns `true` if `subpath` matches a standard UEFI removable/fallback bootloader path.
#[must_use]
pub fn is_removable_fallback_image_path(subpath: &str) -> bool {
    let trimmed = subpath.trim_start_matches(['\\', '/']);
    REMOVABLE_FALLBACK_IMAGE_PATHS.iter().any(|candidate| {
        let expected = candidate.trim_start_matches('\\');
        if trimmed.len() != expected.len() {
            return false;
        }
        trimmed
            .as_bytes()
            .iter()
            .zip(expected.as_bytes().iter())
            .all(|(&got, &exp)| {
                let norm = if got == b'/' { b'\\' } else { got };
                norm.eq_ignore_ascii_case(&exp)
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_autoload_driver_filenames() {
        assert!(is_autoload_driver_filename("zfs.efi"));
        assert!(is_autoload_driver_filename("Ext4_X64.EFI"));
        assert!(!is_autoload_driver_filename(""));
        assert!(!is_autoload_driver_filename(".efi"));
        assert!(!is_autoload_driver_filename("._hidden.efi"));
        assert!(!is_autoload_driver_filename("readme.txt"));
        assert!(!is_autoload_driver_filename("sub\\drv.efi"));
        assert!(!is_autoload_driver_filename("sub/drv.efi"));
        assert!(!is_autoload_driver_filename("..drv.efi"));
        assert!(!is_autoload_driver_filename("bad\0.efi"));
    }

    #[test]
    fn extracts_basename_and_sorts_deterministically() {
        assert_eq!(
            efi_path_basename("\\EFI\\philia093\\drivers\\zfs.efi"),
            "zfs.efi"
        );
        assert_eq!(efi_path_basename("EFI/sprout/drivers/ext4.EFI"), "ext4.EFI");
        assert_eq!(ascii_lowercase_cmp("B.efi", "a.efi"), Ordering::Greater);
        assert_eq!(ascii_lowercase_cmp("a.efi", "A.EFI"), Ordering::Greater);
        assert!(ascii_eq_ignore_case("ZFS.EFI", "zfs.efi"));
    }

    #[test]
    fn detects_removable_fallback_image_paths() {
        assert!(is_removable_fallback_image_path("\\EFI\\BOOT\\BOOTX64.EFI"));
        assert!(is_removable_fallback_image_path("/efi/boot/bootaa64.efi"));
        assert!(is_removable_fallback_image_path("EFI\\Boot\\BootIa32.efi"));
        assert!(is_removable_fallback_image_path(
            "\\EFI\\BOOT\\BOOTRISCV64.EFI"
        ));
        assert!(!is_removable_fallback_image_path(
            "\\EFI\\philia093\\philia093.efi"
        ));
        assert!(!is_removable_fallback_image_path(
            "\\EFI\\sprout\\sproutx64.efi"
        ));
    }
}

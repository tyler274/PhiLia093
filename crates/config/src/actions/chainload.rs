use alloc::string::String;
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
use serde::{Deserialize, Serialize};

/// The configuration of the chainload action.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct ChainloadConfiguration {
    /// The path to the image to chainload.
    /// This can be a Linux EFI stub (vmlinuz usually) or a standard EFI executable.
    pub path: String,
    /// The options to pass to the image.
    /// The options are concatenated by a space and then passed to the EFI application.
    #[serde(default)]
    pub options: Vec<String>,
    /// An optional path to a Linux initrd.
    /// This uses the `LINUX_EFI_INITRD_MEDIA_GUID` mechanism to load the initrd into the EFI stack.
    /// For Linux, you can also use initrd=\path\to\initrd as an option, but this option is
    /// generally better and safer as it can support additional load options in the future.
    #[serde(default, rename = "linux-initrd")]
    pub linux_initrd: Option<String>,
    /// An optional list of paths to Linux initrds to chain together.
    /// The contents of each initrd are concatenated in order and loaded as a single initrd
    /// using the same mechanism as `linux-initrd`. This cannot be used with `linux-initrd`.
    #[serde(default, rename = "linux-initrd-chain")]
    pub linux_initrd_chain: Vec<String>,
    /// An optional path to a flattened devicetree to give to the image.
    /// It is installed as the devicetree of the machine until the image returns. It is not
    /// used when Secure Boot is enabled, as it can't be verified.
    #[serde(default)]
    pub devicetree: Option<String>,
    /// An optional HTTP/HTTPS URL from which to fetch a Unified Kernel Image (UKI) via
    /// `EFI_HTTP_PROTOCOL`. When set, takes precedence over `path`.
    #[serde(default, rename = "uki-url")]
    pub uki_url: Option<String>,
    /// Optional hex-encoded SHA-256 digest pinning the image fetched from `uki-url`.
    /// Required whenever Secure Boot is enforcing.
    #[serde(default, rename = "uki-sha256")]
    pub uki_sha256: Option<String>,
    /// Explicitly permit cleartext `http://` fetches for `uki-url` (defaults to `false`).
    /// Ignored and rejected whenever Secure Boot is enforcing.
    #[serde(default, rename = "uki-allow-http")]
    pub uki_allow_http: bool,
    /// Ordered list of `.dtbo` DeviceTree overlay paths applied onto `devicetree`
    /// prior to kernel handoff. Refused whenever Secure Boot is enabled or enforcing.
    #[serde(default, rename = "devicetree-overlays")]
    pub devicetree_overlays: Vec<String>,
}

/// Evaluates whether a `uki-url` chainload configuration satisfies Secure Boot and scheme policy.
///
/// Cleartext `http://` is permitted only when `allow_http` is `true` AND Secure Boot is not
/// enforcing. Enforcing Secure Boot also requires a pinned SHA-256 digest.
#[must_use]
pub const fn chainload_uki_url_allowed(
    is_https: bool,
    is_http: bool,
    allow_http: bool,
    secure_boot_enforcing: bool,
    has_sha256: bool,
) -> bool {
    if is_https == is_http {
        return false;
    }
    if is_http && (!allow_http || secure_boot_enforcing) {
        return false;
    }
    if secure_boot_enforcing && !has_sha256 {
        return false;
    }
    true
}

/// Evaluates whether applying `overlay_count` unverified `.dtbo` overlays is allowed under the
/// current Secure Boot state. Refuses overlays when Secure Boot is enabled or enforcing.
#[must_use]
pub const fn chainload_dtbo_allowed(
    secure_boot_enforcing: bool,
    secure_boot_enabled: bool,
    overlay_count: usize,
) -> bool {
    overlay_count == 0 || (!secure_boot_enforcing && !secure_boot_enabled)
}

/// Validates a single `.dtbo` overlay path against traversal (`..`), NUL bytes, and suffix rules.
#[must_use]
pub fn is_valid_overlay_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\0')
        && !path.split(['/', '\\']).any(|seg| seg == "..")
        && path.ends_with(".dtbo")
}

// Low two bits encode lifecycle state; upper 62 bits carry a monotonically
// increasing non-zero generation counter so concurrent fetch-start and finalize
// transitions cannot race or double-commit.
const LATCH_STATE_MASK: u64 = 0b11;
const LATCH_IDLE: u64 = 0;
const LATCH_FETCHING: u64 = 1;
const LATCH_VERIFIED: u64 = 2;
const LATCH_FAILED: u64 = 3;
const LATCH_GEN_SHIFT: u32 = 2;
const LATCH_GEN_MAX: u64 = u64::MAX >> LATCH_GEN_SHIFT;

#[inline]
const fn pack_latch(generation: u64, state: u64) -> u64 {
    (generation << LATCH_GEN_SHIFT) | state
}

#[inline]
const fn next_latch_gen(generation: u64) -> u64 {
    if generation >= LATCH_GEN_MAX {
        1
    } else {
        generation + 1
    }
}

/// Lock-free generation-tagged latch ensuring a single active `uki-url` fetch attempt
/// and at-most-once terminal commit per generation.
pub struct UkiFetchAttemptLatch {
    state_gen: AtomicU64,
}

impl UkiFetchAttemptLatch {
    /// Creates an idle latch starting at generation `1` (`const` outside Loom test builds).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state_gen: AtomicU64::new(pack_latch(1, LATCH_IDLE)),
        }
    }

    /// Creates an idle latch starting at generation `1` under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state_gen: AtomicU64::new(pack_latch(1, LATCH_IDLE)),
        }
    }

    /// Attempts to claim the latch (`IDLE -> FETCHING`), returning its unique generation token.
    pub fn try_begin(&self) -> Option<u64> {
        let observed = self.state_gen.load(Ordering::Acquire);
        if (observed & LATCH_STATE_MASK) != LATCH_IDLE {
            return None;
        }
        let generation = observed >> LATCH_GEN_SHIFT;
        let next = pack_latch(generation, LATCH_FETCHING);
        self.state_gen
            .compare_exchange(observed, next, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| generation)
    }

    /// Commits a terminal fetch outcome (`FETCHING -> VERIFIED` or `FAILED`) for `generation`.
    pub fn try_finish(&self, generation: u64, verified: bool) -> bool {
        let expected = pack_latch(generation, LATCH_FETCHING);
        let terminal = if verified {
            LATCH_VERIFIED
        } else {
            LATCH_FAILED
        };
        let next = pack_latch(generation, terminal);
        self.state_gen
            .compare_exchange(expected, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Resets a terminal (`VERIFIED` or `FAILED`) latch back to `IDLE` with a fresh generation.
    pub fn try_reset(&self, generation: u64) -> Option<u64> {
        let observed = self.state_gen.load(Ordering::Acquire);
        let state = observed & LATCH_STATE_MASK;
        if (observed >> LATCH_GEN_SHIFT) != generation
            || (state != LATCH_VERIFIED && state != LATCH_FAILED)
        {
            return None;
        }
        let next_gen = next_latch_gen(generation);
        let next = pack_latch(next_gen, LATCH_IDLE);
        self.state_gen
            .compare_exchange(observed, next, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| next_gen)
    }

    /// Returns `true` when the latch is currently in the `VERIFIED` state.
    #[must_use]
    pub fn is_verified(&self) -> bool {
        (self.state_gen.load(Ordering::Acquire) & LATCH_STATE_MASK) == LATCH_VERIFIED
    }
}

impl Default for UkiFetchAttemptLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn defaults_leave_uki_url_and_overlays_empty() {
        let cfg = ChainloadConfiguration::default();
        assert_eq!(cfg.uki_url, None);
        assert_eq!(cfg.uki_sha256, None);
        assert!(!cfg.uki_allow_http);
        assert!(cfg.devicetree_overlays.is_empty());
    }

    #[test]
    fn policy_enforces_secure_boot_and_http_opt_in() {
        assert!(chainload_uki_url_allowed(true, false, false, true, true));
        assert!(!chainload_uki_url_allowed(true, false, false, true, false));
        assert!(!chainload_uki_url_allowed(false, true, true, true, true));
        assert!(!chainload_uki_url_allowed(false, true, false, false, true));
        assert!(chainload_uki_url_allowed(false, true, true, false, false));
        assert!(!chainload_uki_url_allowed(false, false, true, false, true));
        assert!(!chainload_uki_url_allowed(true, true, true, false, true));
    }

    #[test]
    fn dtbo_policy_and_path_validation_fail_closed() {
        assert!(chainload_dtbo_allowed(true, true, 0));
        assert!(!chainload_dtbo_allowed(true, true, 1));
        assert!(!chainload_dtbo_allowed(false, true, 2));
        assert!(chainload_dtbo_allowed(false, false, 2));

        assert!(is_valid_overlay_path("\\EFI\\philia093\\dtbo\\board.dtbo"));
        assert!(!is_valid_overlay_path(""));
        assert!(!is_valid_overlay_path("/EFI/../evil.dtbo"));
        assert!(!is_valid_overlay_path("/EFI/philia093/board.dtb"));
        assert!(!is_valid_overlay_path("/EFI/philia093/a\0b.dtbo"));
    }

    #[test]
    fn fetch_latch_transitions_and_rejects_stale_generation() {
        let latch = UkiFetchAttemptLatch::new();
        let gen1 = latch.try_begin().expect("first begin");
        assert_eq!(latch.try_begin(), None);
        assert!(!latch.try_finish(gen1 + 1, true));
        assert!(latch.try_finish(gen1, true));
        assert!(latch.is_verified());
        assert!(!latch.try_finish(gen1, false));
        let gen2 = latch.try_reset(gen1).expect("reset");
        assert_ne!(gen1, gen2);
        assert!(!latch.is_verified());
        assert_eq!(latch.try_begin(), Some(gen2));
    }

    #[test]
    fn chainload_config_holds_new_fields() {
        let cfg = ChainloadConfiguration {
            path: "\\vmlinuz".to_string(),
            uki_url: Some("https://boot.example.org/elysia.efi".to_string()),
            uki_sha256: Some("a".repeat(64)),
            uki_allow_http: false,
            devicetree_overlays: vec!["/EFI/philia093/board.dtbo".to_string()],
            ..Default::default()
        };
        assert_eq!(cfg.devicetree_overlays.len(), 1);
        assert!(cfg.uki_sha256.is_some());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_enforcing_sb_rejects_http_and_missing_sha256() {
        let allow_http: bool = kani::any();
        let has_sha256: bool = kani::any();
        assert!(!chainload_uki_url_allowed(
            false, true, allow_http, true, has_sha256
        ));
        assert!(!chainload_uki_url_allowed(
            true, false, allow_http, true, false
        ));
    }

    #[kani::proof]
    fn kani_http_requires_explicit_opt_in_and_non_enforcing_sb() {
        let enforcing: bool = kani::any();
        let has_sha256: bool = kani::any();
        assert!(!chainload_uki_url_allowed(
            false, true, false, enforcing, has_sha256
        ));
        if chainload_uki_url_allowed(false, true, true, enforcing, has_sha256) {
            assert!(!enforcing);
        }
    }

    #[kani::proof]
    fn kani_enforcing_or_enabled_sb_rejects_dtbo_overlays() {
        let count: usize = kani::any();
        if count > 0 {
            assert!(!chainload_dtbo_allowed(true, false, count));
            assert!(!chainload_dtbo_allowed(false, true, count));
            assert!(!chainload_dtbo_allowed(true, true, count));
        } else {
            assert!(chainload_dtbo_allowed(true, true, 0));
        }
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_uki_fetch_latch_single_winner() {
        loom::model(|| {
            let latch = Arc::new(UkiFetchAttemptLatch::new());
            let l1 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.try_begin());
            let l2 = Arc::clone(&latch);
            let t2 = thread::spawn(move || l2.try_begin());

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1.is_some(), r2.is_some());
        });
    }

    #[test]
    fn loom_uki_fetch_latch_single_finalize() {
        loom::model(|| {
            let latch = Arc::new(UkiFetchAttemptLatch::new());
            let generation = latch.try_begin().unwrap();
            let l1 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.try_finish(generation, true));
            let l2 = Arc::clone(&latch);
            let t2 = thread::spawn(move || l2.try_finish(generation, false));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1, r2);
        });
    }
}

use alloc::string::String;
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
use serde::{Deserialize, Serialize};

/// Configuration for the stubless `linux-direct` boot action (`DAB-1098`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct LinuxDirectConfiguration {
    /// Path to the Linux kernel image (`x86_64` `bzImage` or `aarch64` `Image`).
    pub kernel: String,
    /// Optional path to an initrd/initramfs image.
    #[serde(default)]
    pub initrd: Option<String>,
    /// Optional path to a Flattened DeviceTree blob (`.dtb`) for `aarch64` handover.
    #[serde(default)]
    pub dtb: Option<String>,
    /// Optional kernel command-line arguments joined with spaces.
    #[serde(default)]
    pub cmdline: Vec<String>,
    /// Optional 64-hex SHA-256 digest pinning the kernel image. Mandatory under enforcing
    /// Secure Boot.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Optional preferred physical load base override (must satisfy architecture alignment).
    #[serde(default, rename = "load-address")]
    pub load_address: Option<u64>,
    /// Require cryptographic verification before handing off control (defaults to `true`).
    #[serde(default = "default_true", rename = "require-verified-signature")]
    pub require_verified_signature: bool,
}

impl Default for LinuxDirectConfiguration {
    fn default() -> Self {
        Self {
            kernel: String::new(),
            initrd: None,
            dtb: None,
            cmdline: Vec::new(),
            sha256: None,
            load_address: None,
            require_verified_signature: true,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Evaluates whether a stubless `linux-direct` handover is permitted under the active
/// Secure Boot state.
///
/// Fails closed:
/// - Under enforcing Secure Boot (`sb_enforcing`), both `signature_verified` and `has_sha256`
///   must be `true`.
/// - Under enabled (non-enforcing) Secure Boot (`sb_enabled`), at least one of
///   `signature_verified` or `has_sha256` must be `true`.
/// - When Secure Boot is disabled, unverified local development payloads are permitted.
#[must_use]
pub const fn linux_direct_secure_boot_allowed(
    sb_enforcing: bool,
    sb_enabled: bool,
    signature_verified: bool,
    has_sha256: bool,
) -> bool {
    if sb_enforcing {
        signature_verified && has_sha256
    } else if sb_enabled {
        signature_verified || has_sha256
    } else {
        true
    }
}

/// Validates a `linux-direct` kernel, initrd, or DTB path against empty, NUL, and `..`
/// traversal segments.
#[must_use]
pub fn is_valid_linux_direct_path(path: &str) -> bool {
    !path.is_empty() && !path.contains('\0') && !path.split(['/', '\\']).any(|seg| seg == "..")
}

/// Validates that `hex` is a 64-character ASCII hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_linux_direct_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

// Low two bits encode lifecycle state; upper 62 bits carry a monotonically
// increasing non-zero generation tag so concurrent handover claims cannot race.
const HANDOVER_STATE_MASK: u64 = 0b11;
const HANDOVER_IDLE: u64 = 0;
const HANDOVER_STAGED: u64 = 1;
const HANDOVER_EXITED: u64 = 2;
const HANDOVER_ABORTED: u64 = 3;
const HANDOVER_GEN_SHIFT: u32 = 2;
const HANDOVER_GEN_MAX: u64 = u64::MAX >> HANDOVER_GEN_SHIFT;

#[inline]
const fn pack_handover(generation: u64, state: u64) -> u64 {
    (generation << HANDOVER_GEN_SHIFT) | state
}

#[inline]
const fn next_handover_gen(generation: u64) -> u64 {
    if generation >= HANDOVER_GEN_MAX {
        1
    } else {
        generation + 1
    }
}

/// Lock-free single-exit latch ensuring `ExitBootServices` + direct Linux handover runs at
/// most once.
pub struct LinuxDirectHandoverLatch {
    state_gen: AtomicU64,
}

impl LinuxDirectHandoverLatch {
    /// Creates an idle latch at generation `1` (`const` outside Loom test builds).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state_gen: AtomicU64::new(pack_handover(1, HANDOVER_IDLE)),
        }
    }

    /// Creates an idle latch at generation `1` under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state_gen: AtomicU64::new(pack_handover(1, HANDOVER_IDLE)),
        }
    }

    /// Transitions `IDLE -> STAGED`, returning a unique generation token for this attempt.
    pub fn try_stage(&self) -> Option<u64> {
        let observed = self.state_gen.load(Ordering::Acquire);
        if (observed & HANDOVER_STATE_MASK) != HANDOVER_IDLE {
            return None;
        }
        let generation = observed >> HANDOVER_GEN_SHIFT;
        self.state_gen
            .compare_exchange(
                observed,
                pack_handover(generation, HANDOVER_STAGED),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()
            .map(|_| generation)
    }

    /// Permanently commits `STAGED -> EXITED` before invoking `ExitBootServices`.
    pub fn try_commit_exit(&self, generation: u64) -> bool {
        self.state_gen
            .compare_exchange(
                pack_handover(generation, HANDOVER_STAGED),
                pack_handover(generation, HANDOVER_EXITED),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Aborts a staged attempt (`STAGED -> ABORTED`) if validation or relocation is refused.
    pub fn try_abort(&self, generation: u64) -> bool {
        self.state_gen
            .compare_exchange(
                pack_handover(generation, HANDOVER_STAGED),
                pack_handover(generation, HANDOVER_ABORTED),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Resets an `ABORTED` latch back to `IDLE` with a fresh generation (`EXITED` is absorbing).
    pub fn try_reset_after_abort(&self, generation: u64) -> Option<u64> {
        let next_gen = next_handover_gen(generation);
        self.state_gen
            .compare_exchange(
                pack_handover(generation, HANDOVER_ABORTED),
                pack_handover(next_gen, HANDOVER_IDLE),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()
            .map(|_| next_gen)
    }

    /// Returns `true` once `EXITED` has been permanently committed.
    #[must_use]
    pub fn has_exited(&self) -> bool {
        (self.state_gen.load(Ordering::Acquire) & HANDOVER_STATE_MASK) == HANDOVER_EXITED
    }
}

impl Default for LinuxDirectHandoverLatch {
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
    fn defaults_require_verified_signature() {
        let cfg = LinuxDirectConfiguration::default();
        assert!(cfg.require_verified_signature);
        assert!(cfg.initrd.is_none());
        assert!(cfg.dtb.is_none());
        assert!(cfg.load_address.is_none());
        assert_eq!(cfg.sha256, None);
    }

    #[test]
    fn secure_boot_gate_fails_closed() {
        assert!(!linux_direct_secure_boot_allowed(true, true, false, false));
        assert!(!linux_direct_secure_boot_allowed(true, true, true, false));
        assert!(!linux_direct_secure_boot_allowed(true, true, false, true));
        assert!(linux_direct_secure_boot_allowed(true, true, true, true));
        assert!(linux_direct_secure_boot_allowed(false, true, false, true));
        assert!(!linux_direct_secure_boot_allowed(false, true, false, false));
        assert!(linux_direct_secure_boot_allowed(false, false, false, false));
    }

    #[test]
    fn path_and_sha256_validators_reject_invalid_inputs() {
        assert!(is_valid_linux_direct_path("\\boot\\vmlinuz"));
        assert!(!is_valid_linux_direct_path(""));
        assert!(!is_valid_linux_direct_path("/boot/../secret"));
        assert!(!is_valid_linux_direct_path("/boot/a\0b"));
        assert!(is_valid_linux_direct_sha256_hex(&"c".repeat(64)));
        assert!(!is_valid_linux_direct_sha256_hex("deadbeef"));
        assert!(!is_valid_linux_direct_sha256_hex(&"z".repeat(64)));
    }

    #[test]
    fn handover_latch_exit_is_absorbing_and_abort_resets() {
        let latch = LinuxDirectHandoverLatch::new();
        let g1 = latch.try_stage().expect("stage 1");
        assert_eq!(latch.try_stage(), None);
        assert!(latch.try_abort(g1));
        assert!(!latch.has_exited());
        let g2 = latch.try_reset_after_abort(g1).expect("reset");
        assert_ne!(g1, g2);
        assert_eq!(latch.try_stage(), Some(g2));
        assert!(latch.try_commit_exit(g2));
        assert!(latch.has_exited());
        assert!(!latch.try_abort(g2));
        assert_eq!(latch.try_reset_after_abort(g2), None);
    }

    #[test]
    fn config_holds_initrd_dtb_and_cmdline() {
        let cfg = LinuxDirectConfiguration {
            kernel: "\\boot\\vmlinuz".to_string(),
            initrd: Some("\\boot\\initrd.img".to_string()),
            dtb: Some("\\boot\\board.dtb".to_string()),
            cmdline: vec!["console=ttyS0".to_string()],
            sha256: Some("d".repeat(64)),
            load_address: Some(0x0100_0000),
            require_verified_signature: true,
        };
        assert_eq!(cfg.initrd.as_deref(), Some("\\boot\\initrd.img"));
        assert_eq!(cfg.dtb.as_deref(), Some("\\boot\\board.dtb"));
        assert_eq!(cfg.load_address, Some(0x0100_0000));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_enforcing_sb_requires_sig_and_sha256() {
        let sb_enabled: bool = kani::any();
        let sig_ok: bool = kani::any();
        let has_sha: bool = kani::any();
        let allowed = linux_direct_secure_boot_allowed(true, sb_enabled, sig_ok, has_sha);
        assert_eq!(allowed, sig_ok && has_sha);
    }

    #[kani::proof]
    fn kani_enabled_sb_never_allows_unverified_payload() {
        let enforcing: bool = kani::any();
        assert!(!linux_direct_secure_boot_allowed(
            enforcing, true, false, false
        ));
    }

    #[kani::proof]
    fn kani_handover_gen_never_zero() {
        let raw_gen: u64 = kani::any();
        let cur = if raw_gen == 0 {
            1
        } else if raw_gen > HANDOVER_GEN_MAX {
            HANDOVER_GEN_MAX
        } else {
            raw_gen
        };
        let next = next_handover_gen(cur);
        assert!(next >= 1 && next <= HANDOVER_GEN_MAX);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_linux_direct_handover_single_stage() {
        loom::model(|| {
            let latch = Arc::new(LinuxDirectHandoverLatch::new());
            let l1 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.try_stage());
            let l2 = Arc::clone(&latch);
            let t2 = thread::spawn(move || l2.try_stage());

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1.is_some(), r2.is_some());
        });
    }

    #[test]
    fn loom_linux_direct_handover_single_commit_or_abort() {
        loom::model(|| {
            let latch = Arc::new(LinuxDirectHandoverLatch::new());
            let g = latch.try_stage().unwrap();
            let l1 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.try_commit_exit(g));
            let l2 = Arc::clone(&latch);
            let t2 = thread::spawn(move || l2.try_abort(g));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1, r2);
            assert_eq!(latch.has_exited(), r1);
        });
    }
}

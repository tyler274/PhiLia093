use alloc::string::String;
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
use serde::{Deserialize, Serialize};

/// Configuration for a single Multiboot2 boot module.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct Multiboot2ModuleConfiguration {
    /// Path to the module file (relative to the boot volume or a `zfs:` URI).
    pub path: String,
    /// Optional NUL-free module command line string.
    #[serde(default)]
    pub cmdline: Option<String>,
}

/// Configuration for the `multiboot2` boot action (`DAB-1097`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Multiboot2Configuration {
    /// Path to the Multiboot2 kernel image (relative to the boot volume or a `zfs:` URI).
    pub path: String,
    /// Optional command line arguments joined with spaces and passed via the cmdline tag.
    #[serde(default)]
    pub cmdline: Vec<String>,
    /// Optional boot modules loaded and advertised via Multiboot2 module tags.
    #[serde(default)]
    pub modules: Vec<Multiboot2ModuleConfiguration>,
    /// Optional 64-hex SHA-256 digest pinning the kernel image. Mandatory under enforcing
    /// Secure Boot.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Require cryptographic verification before handing off control (defaults to `true`).
    #[serde(default = "default_true", rename = "require-verified-signature")]
    pub require_verified_signature: bool,
}

impl Default for Multiboot2Configuration {
    fn default() -> Self {
        Self {
            path: String::new(),
            cmdline: Vec::new(),
            modules: Vec::new(),
            sha256: None,
            require_verified_signature: true,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Evaluates whether a Multiboot2 kernel handover is permitted under the active Secure Boot state.
///
/// Fails closed:
/// - Under enforcing Secure Boot (`sb_enforcing`), both `signature_verified` and `has_sha256` must
///   be `true`.
/// - Under enabled (non-enforcing) Secure Boot (`sb_enabled`), at least one of
///   `signature_verified` or `has_sha256` must be `true`.
/// - When Secure Boot is disabled, unverified local development payloads are permitted.
#[must_use]
pub const fn multiboot2_secure_boot_allowed(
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

/// Validates a Multiboot2 image or module path against empty, NUL, and `..` traversal segments.
#[must_use]
pub fn is_valid_multiboot2_path(path: &str) -> bool {
    !path.is_empty() && !path.contains('\0') && !path.split(['/', '\\']).any(|seg| seg == "..")
}

/// Validates that `hex` is a 64-character ASCII hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_multiboot2_sha256_hex(hex: &str) -> bool {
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

/// Lock-free single-exit latch ensuring `ExitBootServices` + Multiboot2 handover runs at most once.
pub struct Multiboot2HandoverLatch {
    state_gen: AtomicU64,
}

impl Multiboot2HandoverLatch {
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

    /// Transitions `IDLE -> STAGED`, returning a unique generation token for this handover attempt.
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

    /// Aborts a staged attempt (`STAGED -> ABORTED`) if validation fails before exiting BS.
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

impl Default for Multiboot2HandoverLatch {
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
        let cfg = Multiboot2Configuration::default();
        assert!(cfg.require_verified_signature);
        assert!(cfg.modules.is_empty());
        assert_eq!(cfg.sha256, None);
    }

    #[test]
    fn secure_boot_gate_fails_closed() {
        assert!(!multiboot2_secure_boot_allowed(true, true, false, false));
        assert!(!multiboot2_secure_boot_allowed(true, true, true, false));
        assert!(!multiboot2_secure_boot_allowed(true, true, false, true));
        assert!(multiboot2_secure_boot_allowed(true, true, true, true));
        assert!(multiboot2_secure_boot_allowed(false, true, false, true));
        assert!(!multiboot2_secure_boot_allowed(false, true, false, false));
        assert!(multiboot2_secure_boot_allowed(false, false, false, false));
    }

    #[test]
    fn path_and_sha256_validators_reject_invalid_inputs() {
        assert!(is_valid_multiboot2_path("\\boot\\kernel.elf"));
        assert!(!is_valid_multiboot2_path(""));
        assert!(!is_valid_multiboot2_path("/boot/../secret"));
        assert!(!is_valid_multiboot2_path("/boot/a\0b"));
        assert!(is_valid_multiboot2_sha256_hex(&"a".repeat(64)));
        assert!(!is_valid_multiboot2_sha256_hex("deadbeef"));
        assert!(!is_valid_multiboot2_sha256_hex(&"z".repeat(64)));
    }

    #[test]
    fn handover_latch_exit_is_absorbing_and_abort_resets() {
        let latch = Multiboot2HandoverLatch::new();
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
    fn config_holds_modules_and_cmdline() {
        let cfg = Multiboot2Configuration {
            path: "\\boot\\kernel.bin".to_string(),
            cmdline: vec!["console=ttyS0".to_string()],
            modules: vec![Multiboot2ModuleConfiguration {
                path: "\\boot\\initrd.img".to_string(),
                cmdline: Some("initrd".to_string()),
            }],
            sha256: Some("b".repeat(64)),
            require_verified_signature: true,
        };
        assert_eq!(cfg.modules.len(), 1);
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
        let allowed = multiboot2_secure_boot_allowed(true, sb_enabled, sig_ok, has_sha);
        assert_eq!(allowed, sig_ok && has_sha);
    }

    #[kani::proof]
    fn kani_enabled_sb_never_allows_unverified_payload() {
        let enforcing: bool = kani::any();
        assert!(!multiboot2_secure_boot_allowed(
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
    fn loom_multiboot2_handover_single_stage() {
        loom::model(|| {
            let latch = Arc::new(Multiboot2HandoverLatch::new());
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
    fn loom_multiboot2_handover_single_commit_or_abort() {
        loom::model(|| {
            let latch = Arc::new(Multiboot2HandoverLatch::new());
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

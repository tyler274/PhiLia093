//! Pure-safe `#![no_std]` runtime contract bridging hardware Core Isolation
//! probes, TUF boot-target gating, and watchdog latch state transitions.

#![allow(unexpected_cfgs)]

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

use crate::drtm::HardwareCapabilities;
use crate::tuf_metadata::{
    TufDigest, TufError, TufMetadataEnvelope, TufRole, TufRolePolicy, TufTargetEntry,
    verify_metadata_envelope, verify_snapshot_targets_pin, verify_target_artifact,
};

/// Watchdog lifecycle phase tracked by [`AtomicWatchdogLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WatchdogPhase {
    /// Not yet armed.
    Idle = 0,
    /// Firmware watchdog armed during driver load.
    Armed = 1,
    /// Cleanly disarmed after driver load succeeded.
    Disarmed = 2,
    /// Fault latched; prevents silent re-arming during recovery.
    Faulted = 3,
}

/// Lock-free monotonic watchdog latch preventing a concurrent arm from hiding
/// a disarm or fault transition.
pub struct AtomicWatchdogLatch {
    state: AtomicU8,
}

impl Default for AtomicWatchdogLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicWatchdogLatch {
    /// Creates an idle watchdog latch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(WatchdogPhase::Idle as u8),
        }
    }

    /// Reads the current phase (`Acquire`).
    #[must_use]
    pub fn phase(&self) -> WatchdogPhase {
        match self.state.load(Ordering::Acquire) {
            1 => WatchdogPhase::Armed,
            2 => WatchdogPhase::Disarmed,
            3 => WatchdogPhase::Faulted,
            _ => WatchdogPhase::Idle,
        }
    }

    /// Transitions strictly from `expected` to `next` (where `next > expected`).
    pub fn advance(&self, expected: WatchdogPhase, next: WatchdogPhase) -> bool {
        if (next as u8) <= (expected as u8) {
            return false;
        }
        self.state
            .compare_exchange(
                expected as u8,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

/// Builds honest [`HardwareCapabilities`] from ACPI and hardware probe flags.
#[must_use]
pub const fn capabilities_from_probe(
    iommu_table_present: bool,
    tpm2_present: bool,
    amd_skinit: bool,
    vm_cr_locked: bool,
    tpm2_drtm_locality: bool,
    hw_preboot_dma_lock: bool,
) -> HardwareCapabilities {
    let dma_lock = iommu_table_present && (hw_preboot_dma_lock || (amd_skinit && vm_cr_locked));
    HardwareCapabilities {
        iommu_dma_remap: iommu_table_present,
        preboot_dma_lock: dma_lock,
        amd_skinit,
        tpm2_present,
        tpm2_drtm_pcrs_available: tpm2_present && tpm2_drtm_locality,
    }
}

/// Parameters for verifying a signed TUF boot target end-to-end.
pub struct TufBootCheck<'a> {
    /// Authorized role policy for `Targets`.
    pub policy: &'a TufRolePolicy,
    /// Previously trusted `Targets` version.
    pub trusted_version: u64,
    /// Previously trusted `Targets` digest, if known.
    pub trusted_digest: Option<&'a TufDigest>,
    /// Current Unix timestamp in seconds.
    pub now_unix_secs: u64,
    /// Signed `Targets` metadata envelope.
    pub targets_env: &'a TufMetadataEnvelope,
    /// Version pinned by the verified `Snapshot`.
    pub pinned_version: u64,
    /// Digest pinned by the verified `Snapshot`.
    pub pinned_digest: &'a TufDigest,
    /// Signed target entries parsed from `Targets`.
    pub targets: &'a [TufTargetEntry],
    /// Relative artifact path to verify.
    pub path: &'a str,
    /// Actual artifact byte length read from storage.
    pub actual_length: u64,
    /// Actual SHA-256 digest computed over the artifact bytes.
    pub actual_digest: &'a TufDigest,
}

/// Verifies a signed `Targets` envelope, snapshot pin, and target artifact
/// fail-closed before trusting a boot artifact.
pub fn verify_tuf_boot_target(check: &TufBootCheck<'_>) -> Result<usize, TufError> {
    let sigs = verify_metadata_envelope(
        TufRole::Targets,
        check.policy,
        check.trusted_version,
        check.trusted_digest,
        check.now_unix_secs,
        check.targets_env,
    )?;
    verify_snapshot_targets_pin(
        check.pinned_version,
        check.pinned_digest,
        check.targets_env.version,
        &check.targets_env.payload_digest,
    )?;
    verify_target_artifact(
        check.targets,
        check.path,
        check.actual_length,
        check.actual_digest,
    )?;
    Ok(sigs)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::tuf_metadata::{TUF_KEY_ID_LEN, TUF_SHA256_LEN, TUF_SPEC_MAJOR, TufSignature};
    use alloc::string::String;
    use alloc::vec;

    #[test]
    fn probe_caps_never_overclaim_lock_or_drtm_pcrs() {
        let bare = capabilities_from_probe(false, true, false, false, true, true);
        assert!(!bare.preboot_dma_lock);
        assert!(bare.tpm2_drtm_pcrs_available);

        let no_tpm = capabilities_from_probe(true, false, true, true, true, false);
        assert!(no_tpm.preboot_dma_lock);
        assert!(!no_tpm.tpm2_drtm_pcrs_available);

        let locked = capabilities_from_probe(true, true, true, true, true, false);
        assert!(locked.preboot_dma_lock);
        assert!(locked.amd_skinit);
        assert!(locked.tpm2_drtm_pcrs_available);
    }

    #[test]
    fn tuf_boot_gate_enforces_envelope_pin_and_digest() {
        let key = [1u8; TUF_KEY_ID_LEN];
        let digest = [0xAAu8; TUF_SHA256_LEN];
        let other = [0xBBu8; TUF_SHA256_LEN];
        let policy = TufRolePolicy {
            threshold: 1,
            authorized_keys: vec![key],
        };
        let env = TufMetadataEnvelope {
            role: TufRole::Targets,
            spec_major: TUF_SPEC_MAJOR,
            version: 3,
            expires_unix_secs: 5000,
            payload_digest: digest,
            signatures: vec![TufSignature {
                key_id: key,
                cryptographically_valid: true,
            }],
        };
        let targets = vec![TufTargetEntry {
            path: String::from("EFI/philia093/drivers/nvme.efi"),
            length: 4096,
            sha256: digest,
        }];

        assert_eq!(
            verify_tuf_boot_target(&TufBootCheck {
                policy: &policy,
                trusted_version: 2,
                trusted_digest: None,
                now_unix_secs: 1000,
                targets_env: &env,
                pinned_version: 3,
                pinned_digest: &digest,
                targets: &targets,
                path: "EFI/philia093/drivers/nvme.efi",
                actual_length: 4096,
                actual_digest: &digest,
            }),
            Ok(1)
        );
        assert_eq!(
            verify_tuf_boot_target(&TufBootCheck {
                policy: &policy,
                trusted_version: 2,
                trusted_digest: None,
                now_unix_secs: 1000,
                targets_env: &env,
                pinned_version: 3,
                pinned_digest: &other,
                targets: &targets,
                path: "EFI/philia093/drivers/nvme.efi",
                actual_length: 4096,
                actual_digest: &digest,
            }),
            Err(TufError::SnapshotMismatch)
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_watchdog_latch_disarm_vs_fault_atomic() {
        loom::model(|| {
            let latch = Arc::new(AtomicWatchdogLatch::new());
            assert!(latch.advance(WatchdogPhase::Idle, WatchdogPhase::Armed));
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);

            let t1 =
                thread::spawn(move || l1.advance(WatchdogPhase::Armed, WatchdogPhase::Disarmed));
            let t2 =
                thread::spawn(move || l2.advance(WatchdogPhase::Armed, WatchdogPhase::Faulted));

            let disarmed = t1.join().unwrap();
            let faulted = t2.join().unwrap();
            assert_eq!(u8::from(disarmed) + u8::from(faulted), 1);
            assert!(matches!(
                latch.phase(),
                WatchdogPhase::Disarmed | WatchdogPhase::Faulted
            ));
        });
    }

    #[test]
    fn loom_watchdog_latch_rejects_regression() {
        loom::model(|| {
            let latch = Arc::new(AtomicWatchdogLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);

            let t1 = thread::spawn(move || l1.advance(WatchdogPhase::Idle, WatchdogPhase::Armed));
            let t2 = thread::spawn(move || {
                assert!(!l2.advance(WatchdogPhase::Armed, WatchdogPhase::Idle));
                l2.advance(WatchdogPhase::Idle, WatchdogPhase::Armed)
            });

            let a1 = t1.join().unwrap();
            let a2 = t2.join().unwrap();
            assert_eq!(u8::from(a1) + u8::from(a2), 1);
            assert_eq!(latch.phase(), WatchdogPhase::Armed);
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_probe_caps_never_claim_lock_without_iommu() {
        let caps = capabilities_from_probe(
            false,
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
        assert!(!caps.iommu_dma_remap);
        assert!(!caps.preboot_dma_lock);
    }

    #[kani::proof]
    fn kani_probe_caps_never_claim_drtm_pcrs_without_tpm2() {
        let caps = capabilities_from_probe(
            kani::any(),
            false,
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
        assert!(!caps.tpm2_present);
        assert!(!caps.tpm2_drtm_pcrs_available);
    }

    #[kani::proof]
    fn kani_watchdog_latch_monotonic_transition() {
        let from = match kani::any::<u8>() & 3 {
            1 => WatchdogPhase::Armed,
            2 => WatchdogPhase::Disarmed,
            3 => WatchdogPhase::Faulted,
            _ => WatchdogPhase::Idle,
        };
        let to = match kani::any::<u8>() & 3 {
            1 => WatchdogPhase::Armed,
            2 => WatchdogPhase::Disarmed,
            3 => WatchdogPhase::Faulted,
            _ => WatchdogPhase::Idle,
        };
        let latch = AtomicWatchdogLatch::new();
        if (to as u8) <= (from as u8) {
            assert!(!latch.advance(from, to));
        }
    }
}

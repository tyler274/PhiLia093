// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Pure-safe, `no_std` firmware resilience, UEFI driver autoload policy,
//! removable-media boot fallback, and bounded error-recovery models.
//!
//! Zero `unsafe`, zero heap allocation (`core` only).

/// Maximum supported consecutive retry budget for transient firmware errors.
pub const MAX_RETRY_BUDGET: u8 = 8;

/// Firmware boot-health classification driving resilience and recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareHealthState {
    /// Normal firmware path with no active faults.
    Nominal,
    /// Transient firmware error observed; retries remain.
    Degraded,
    /// Safe-mode fallback active (autoload drivers disabled).
    SafeMode,
    /// Retry budget exhausted; operator recovery required.
    RecoveryRequired,
}

/// Bounded retry tracker preventing infinite reboot loops across firmware faults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareWatchdog {
    retries_left: u8,
    faults_seen: u16,
    safe_mode: bool,
}

impl FirmwareWatchdog {
    /// Creates a new watchdog clamped to [`MAX_RETRY_BUDGET`].
    #[inline]
    #[must_use]
    pub const fn new(initial_retries: u8) -> Self {
        let clamped = if initial_retries > MAX_RETRY_BUDGET {
            MAX_RETRY_BUDGET
        } else {
            initial_retries
        };
        Self {
            retries_left: clamped,
            faults_seen: 0,
            safe_mode: false,
        }
    }

    /// Returns remaining retries.
    #[inline]
    #[must_use]
    pub const fn retries_left(self) -> u8 {
        self.retries_left
    }

    /// Returns total recorded faults.
    #[inline]
    #[must_use]
    pub const fn faults_seen(self) -> u16 {
        self.faults_seen
    }

    /// Returns `true` if safe mode has been latched.
    #[inline]
    #[must_use]
    pub const fn is_safe_mode(self) -> bool {
        self.safe_mode
    }

    /// Returns the current [`FirmwareHealthState`].
    #[inline]
    #[must_use]
    pub const fn health(self) -> FirmwareHealthState {
        if self.retries_left == 0 {
            FirmwareHealthState::RecoveryRequired
        } else if self.safe_mode {
            FirmwareHealthState::SafeMode
        } else if self.faults_seen > 0 {
            FirmwareHealthState::Degraded
        } else {
            FirmwareHealthState::Nominal
        }
    }

    /// Records a transient firmware fault, consuming one retry and latching safe
    /// mode once `retries_left <= 1`.
    pub fn record_fault(&mut self) -> FirmwareHealthState {
        self.faults_seen = self.faults_seen.saturating_add(1);
        self.retries_left = self.retries_left.saturating_sub(1);
        if self.retries_left <= 1 {
            self.safe_mode = true;
        }
        self.health()
    }
}

/// UEFI driver autoload policy flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverAutoloadPolicy {
    /// Whether optional UEFI driver autoloading is enabled at all.
    pub autoload_enabled: bool,
    /// Whether UEFI Secure Boot is enforcing signature verification.
    pub secure_boot_enforcing: bool,
    /// Whether safe-mode fallback suppressed optional drivers.
    pub safe_mode_active: bool,
}

/// Metadata describing a candidate UEFI driver image for autoload policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverCandidate {
    /// Whether the driver image passed cryptographic signature verification.
    pub signature_verified: bool,
    /// Whether the driver hash/signer appears on the revocation/blocklist.
    pub blocklisted: bool,
    /// Whether the driver is explicitly allowlisted by configuration.
    pub allowlisted: bool,
}

/// Fail-closed decision produced by [`evaluate_driver_autoload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverLoadDecision {
    /// Driver is permitted to load.
    Allow,
    /// Driver rejected because autoloading is disabled or safe mode is active.
    DenyPolicyDisabled,
    /// Driver rejected because it is blocklisted/revoked.
    DenyBlocklisted,
    /// Driver rejected because Secure Boot is enforcing and it lacks a valid signature.
    DenyUnverified,
    /// Driver rejected because it is not explicitly allowlisted.
    DenyNotAllowlisted,
}

/// Evaluates whether a candidate UEFI driver may be autoloaded.
///
/// Always fails closed on safe mode, disabled policy, blocklist hits, and
/// unsigned drivers under enforcing Secure Boot.
#[inline]
#[must_use]
pub const fn evaluate_driver_autoload(
    policy: DriverAutoloadPolicy,
    candidate: DriverCandidate,
) -> DriverLoadDecision {
    if !policy.autoload_enabled || policy.safe_mode_active {
        return DriverLoadDecision::DenyPolicyDisabled;
    }
    if candidate.blocklisted {
        return DriverLoadDecision::DenyBlocklisted;
    }
    if policy.secure_boot_enforcing && !candidate.signature_verified {
        return DriverLoadDecision::DenyUnverified;
    }
    if !candidate.allowlisted {
        return DriverLoadDecision::DenyNotAllowlisted;
    }
    DriverLoadDecision::Allow
}

/// Media class of a fallback boot target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMediaKind {
    /// Internal/fixed EFI System Partition.
    FixedEsp,
    /// Removable USB / optical media (`EFI/BOOT/BOOT*.EFI`).
    RemovableMedia,
    /// Network boot fallback target.
    Network,
}

/// Candidate descriptor evaluated during removable-media boot fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackCandidate {
    /// Media kind.
    pub kind: BootMediaKind,
    /// Whether the media/path is currently present.
    pub present: bool,
    /// Whether the candidate passed verification.
    pub verified: bool,
    /// Whether this candidate has already been tried in the current boot sequence.
    pub tried: bool,
}

/// Selects the next eligible boot candidate without cycling.
///
/// Prefers un-tried, present, verified fixed ESP entries first, then removable
/// media (only when `allow_removable` is `true`), then network fallback.
#[must_use]
pub fn select_next_fallback(
    candidates: &[FallbackCandidate],
    allow_removable: bool,
    require_verified: bool,
) -> Option<usize> {
    let eligible = |c: &FallbackCandidate, kind: BootMediaKind| -> bool {
        c.kind == kind && c.present && !c.tried && (!require_verified || c.verified)
    };
    for (idx, c) in candidates.iter().enumerate() {
        if eligible(c, BootMediaKind::FixedEsp) {
            return Some(idx);
        }
    }
    if allow_removable {
        for (idx, c) in candidates.iter().enumerate() {
            if eligible(c, BootMediaKind::RemovableMedia) {
                return Some(idx);
            }
        }
    }
    for (idx, c) in candidates.iter().enumerate() {
        if eligible(c, BootMediaKind::Network) {
            return Some(idx);
        }
    }
    None
}

/// Failure classes handled by bounded boot error recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFaultKind {
    /// Transient firmware I/O or timer glitch.
    TransientIo,
    /// Signature, hash, or policy verification failure.
    VerificationFailure,
    /// Missing kernel/config file on selected volume.
    MissingArtifact,
    /// Unrecoverable firmware protocol or hardware fault.
    FatalHardware,
}

/// Deterministic recovery action returned by [`decide_recovery_action`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Retry the transient operation using remaining retry budget.
    RetryTransient,
    /// Advance to the next un-tried boot entry or removable fallback.
    FallbackNextEntry,
    /// Drop into safe recovery shell / menu for operator triage.
    EnterRecoveryShell,
    /// Halt safely without reboot looping.
    HaltSafely,
}

/// Chooses a deterministic recovery action for a boot fault given current health
/// and whether another untried fallback candidate exists.
#[inline]
#[must_use]
pub const fn decide_recovery_action(
    fault: BootFaultKind,
    health: FirmwareHealthState,
    has_fallback: bool,
) -> RecoveryAction {
    match fault {
        BootFaultKind::FatalHardware => RecoveryAction::HaltSafely,
        BootFaultKind::VerificationFailure => {
            if has_fallback {
                RecoveryAction::FallbackNextEntry
            } else {
                RecoveryAction::EnterRecoveryShell
            }
        }
        BootFaultKind::MissingArtifact => {
            if has_fallback {
                RecoveryAction::FallbackNextEntry
            } else {
                RecoveryAction::EnterRecoveryShell
            }
        }
        BootFaultKind::TransientIo => match health {
            FirmwareHealthState::Nominal | FirmwareHealthState::Degraded => {
                RecoveryAction::RetryTransient
            }
            FirmwareHealthState::SafeMode => {
                if has_fallback {
                    RecoveryAction::FallbackNextEntry
                } else {
                    RecoveryAction::EnterRecoveryShell
                }
            }
            FirmwareHealthState::RecoveryRequired => RecoveryAction::EnterRecoveryShell,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_clamps_and_latches_safe_mode_without_looping() {
        let mut wd = FirmwareWatchdog::new(255);
        assert_eq!(wd.retries_left(), MAX_RETRY_BUDGET);
        assert_eq!(wd.health(), FirmwareHealthState::Nominal);

        for _ in 0..MAX_RETRY_BUDGET {
            let _ = wd.record_fault();
        }
        assert_eq!(wd.retries_left(), 0);
        assert!(wd.is_safe_mode());
        assert_eq!(wd.health(), FirmwareHealthState::RecoveryRequired);

        // Further faults saturate safely at zero retries.
        assert_eq!(wd.record_fault(), FirmwareHealthState::RecoveryRequired);
        assert_eq!(wd.retries_left(), 0);
    }

    #[test]
    fn driver_autoload_policy_fails_closed() {
        let base_pol = DriverAutoloadPolicy {
            autoload_enabled: true,
            secure_boot_enforcing: true,
            safe_mode_active: false,
        };
        let good = DriverCandidate {
            signature_verified: true,
            blocklisted: false,
            allowlisted: true,
        };
        assert_eq!(
            evaluate_driver_autoload(base_pol, good),
            DriverLoadDecision::Allow
        );

        let unsigned = DriverCandidate {
            signature_verified: false,
            ..good
        };
        assert_eq!(
            evaluate_driver_autoload(base_pol, unsigned),
            DriverLoadDecision::DenyUnverified
        );

        let blocked = DriverCandidate {
            blocklisted: true,
            ..good
        };
        assert_eq!(
            evaluate_driver_autoload(base_pol, blocked),
            DriverLoadDecision::DenyBlocklisted
        );

        let safe_pol = DriverAutoloadPolicy {
            safe_mode_active: true,
            ..base_pol
        };
        assert_eq!(
            evaluate_driver_autoload(safe_pol, good),
            DriverLoadDecision::DenyPolicyDisabled
        );
    }

    #[test]
    fn fallback_selector_prefers_fixed_skips_tried_and_respects_policy() {
        let cands = [
            FallbackCandidate {
                kind: BootMediaKind::RemovableMedia,
                present: true,
                verified: true,
                tried: false,
            },
            FallbackCandidate {
                kind: BootMediaKind::FixedEsp,
                present: true,
                verified: true,
                tried: true,
            },
            FallbackCandidate {
                kind: BootMediaKind::FixedEsp,
                present: true,
                verified: false,
                tried: false,
            },
            FallbackCandidate {
                kind: BootMediaKind::Network,
                present: true,
                verified: true,
                tried: false,
            },
        ];
        // Verified required + removable allowed -> index 0 (skips tried[1] and unverified[2]).
        assert_eq!(select_next_fallback(&cands, true, true), Some(0));
        // Removable disallowed -> falls back to verified network[3].
        assert_eq!(select_next_fallback(&cands, false, true), Some(3));
        // Verification not required -> prefers fixed unverified[2] before removable[0].
        assert_eq!(select_next_fallback(&cands, true, false), Some(2));
    }

    #[test]
    fn recovery_action_escalates_deterministically() {
        assert_eq!(
            decide_recovery_action(
                BootFaultKind::FatalHardware,
                FirmwareHealthState::Nominal,
                true
            ),
            RecoveryAction::HaltSafely
        );
        assert_eq!(
            decide_recovery_action(
                BootFaultKind::TransientIo,
                FirmwareHealthState::Degraded,
                true
            ),
            RecoveryAction::RetryTransient
        );
        assert_eq!(
            decide_recovery_action(
                BootFaultKind::TransientIo,
                FirmwareHealthState::SafeMode,
                true
            ),
            RecoveryAction::FallbackNextEntry
        );
        assert_eq!(
            decide_recovery_action(
                BootFaultKind::VerificationFailure,
                FirmwareHealthState::Nominal,
                false
            ),
            RecoveryAction::EnterRecoveryShell
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_watchdog_monotonic_and_clamped() {
        let init: u8 = kani::any();
        let mut wd = FirmwareWatchdog::new(init);
        assert!(wd.retries_left() <= MAX_RETRY_BUDGET);
        let before = wd.retries_left();
        let _ = wd.record_fault();
        assert!(wd.retries_left() <= before);
        if before == 0 {
            assert_eq!(wd.health(), FirmwareHealthState::RecoveryRequired);
        }
    }

    #[kani::proof]
    fn kani_driver_autoload_fail_closed_under_secure_boot() {
        let policy = DriverAutoloadPolicy {
            autoload_enabled: kani::any(),
            secure_boot_enforcing: kani::any(),
            safe_mode_active: kani::any(),
        };
        let cand = DriverCandidate {
            signature_verified: kani::any(),
            blocklisted: kani::any(),
            allowlisted: kani::any(),
        };
        let decision = evaluate_driver_autoload(policy, cand);
        if decision == DriverLoadDecision::Allow {
            assert!(policy.autoload_enabled);
            assert!(!policy.safe_mode_active);
            assert!(!cand.blocklisted);
            assert!(cand.allowlisted);
            if policy.secure_boot_enforcing {
                assert!(cand.signature_verified);
            }
        }
    }

    #[kani::proof]
    fn kani_fallback_selector_never_returns_tried_or_disallowed() {
        let c0 = FallbackCandidate {
            kind: BootMediaKind::RemovableMedia,
            present: kani::any(),
            verified: kani::any(),
            tried: kani::any(),
        };
        let c1 = FallbackCandidate {
            kind: BootMediaKind::FixedEsp,
            present: kani::any(),
            verified: kani::any(),
            tried: kani::any(),
        };
        let allow_rem: bool = kani::any();
        let req_ver: bool = kani::any();
        let arr = [c0, c1];
        if let Some(idx) = select_next_fallback(&arr, allow_rem, req_ver) {
            let chosen = arr[idx];
            assert!(chosen.present);
            assert!(!chosen.tried);
            if req_ver {
                assert!(chosen.verified);
            }
            if chosen.kind == BootMediaKind::RemovableMedia {
                assert!(allow_rem);
            }
        }
    }

    #[kani::proof]
    fn kani_recovery_fatal_always_halts_and_exhausted_never_retries() {
        let has_fb: bool = kani::any();
        assert_eq!(
            decide_recovery_action(
                BootFaultKind::FatalHardware,
                FirmwareHealthState::Nominal,
                has_fb
            ),
            RecoveryAction::HaltSafely
        );
        assert_ne!(
            decide_recovery_action(
                BootFaultKind::TransientIo,
                FirmwareHealthState::RecoveryRequired,
                has_fb
            ),
            RecoveryAction::RetryTransient
        );
    }
}

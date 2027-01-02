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

/// Canonical filename of the primary x86_64 kernel image on the ESP.
pub const PRIMARY_KERNEL_FILENAME: &str = "elysia-x86_64.efi";

/// Canonical filename of the previous/fallback x86_64 kernel image on the ESP.
pub const FALLBACK_KERNEL_FILENAME: &str = "elysia-x86_64-prev.efi";

/// COFF machine type for x86_64 PE32+ images.
pub const PE_MACHINE_X86_64: u16 = 0x8664;

/// Optional-header magic identifying a PE32+ (64-bit) image.
pub const PE32_PLUS_MAGIC: u16 = 0x020b;

const DOS_HEADER_MIN_LEN: usize = 0x40;
const PE_OFFSET_FIELD: usize = 0x3c;
const COFF_HEADER_LEN: usize = 24;
const PE_OPTIONAL_HDR_MIN_LEN: usize = 112;
const PE_SECTION_ENTRY_LEN: usize = 40;

/// Failure reason reported by [`validate_slot_pe_header`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotValidationError {
    /// Image bytes are shorter than required DOS, COFF, optional, or section headers.
    TruncatedHeader,
    /// Image does not begin with the DOS `MZ` signature.
    BadMzSignature,
    /// DOS `e_lfanew` offset overlaps the DOS header or overflows.
    InvalidPeOffset,
    /// Image does not carry the `PE\0\0` signature at `e_lfanew`.
    BadPeSignature,
    /// COFF machine field does not match the expected architecture.
    WrongMachine,
    /// Optional header is too small or is not PE32+ (`0x020b`).
    BadOptionalMagic,
    /// Optional header or section table bounds overflow `usize`.
    CorruptSectionTable,
}

/// Validates that `bytes` carries a bounds-checked PE32+ header matching `expected_machine`.
///
/// Rejects empty, truncated, overlapping, overflowing, wrong-magic, and wrong-architecture
/// images without allocation or panicking.
pub fn validate_slot_pe_header(
    bytes: &[u8],
    expected_machine: u16,
) -> Result<(), SlotValidationError> {
    if bytes.len() < DOS_HEADER_MIN_LEN {
        return Err(SlotValidationError::TruncatedHeader);
    }
    if bytes[0] != b'M' || bytes[1] != b'Z' {
        return Err(SlotValidationError::BadMzSignature);
    }
    let e_lfanew_raw = u32::from_le_bytes([
        bytes[PE_OFFSET_FIELD],
        bytes[PE_OFFSET_FIELD + 1],
        bytes[PE_OFFSET_FIELD + 2],
        bytes[PE_OFFSET_FIELD + 3],
    ]);
    let Ok(pe_offset) = usize::try_from(e_lfanew_raw) else {
        return Err(SlotValidationError::InvalidPeOffset);
    };
    if pe_offset < DOS_HEADER_MIN_LEN {
        return Err(SlotValidationError::InvalidPeOffset);
    }
    let Some(coff_end) = pe_offset.checked_add(COFF_HEADER_LEN) else {
        return Err(SlotValidationError::InvalidPeOffset);
    };
    if coff_end > bytes.len() {
        return Err(SlotValidationError::TruncatedHeader);
    }
    if &bytes[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return Err(SlotValidationError::BadPeSignature);
    }
    let machine = u16::from_le_bytes([bytes[pe_offset + 4], bytes[pe_offset + 5]]);
    if machine != expected_machine {
        return Err(SlotValidationError::WrongMachine);
    }
    let section_count = usize::from(u16::from_le_bytes([
        bytes[pe_offset + 6],
        bytes[pe_offset + 7],
    ]));
    let opt_hdr_size = usize::from(u16::from_le_bytes([
        bytes[pe_offset + 20],
        bytes[pe_offset + 21],
    ]));
    if opt_hdr_size < PE_OPTIONAL_HDR_MIN_LEN {
        return Err(SlotValidationError::BadOptionalMagic);
    }
    let Some(opt_end) = coff_end.checked_add(opt_hdr_size) else {
        return Err(SlotValidationError::CorruptSectionTable);
    };
    if opt_end > bytes.len() {
        return Err(SlotValidationError::TruncatedHeader);
    }
    let opt_magic = u16::from_le_bytes([bytes[coff_end], bytes[coff_end + 1]]);
    if opt_magic != PE32_PLUS_MAGIC {
        return Err(SlotValidationError::BadOptionalMagic);
    }
    let Some(section_table_len) = section_count.checked_mul(PE_SECTION_ENTRY_LEN) else {
        return Err(SlotValidationError::CorruptSectionTable);
    };
    let Some(section_table_end) = opt_end.checked_add(section_table_len) else {
        return Err(SlotValidationError::CorruptSectionTable);
    };
    if section_table_end > bytes.len() {
        return Err(SlotValidationError::TruncatedHeader);
    }
    Ok(())
}

/// Slot identifier in the A/B dual-slot kernel fallback layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbSlot {
    /// Active primary kernel slot (`elysia-x86_64.efi`).
    Primary,
    /// Previous known-good fallback kernel slot (`elysia-x86_64-prev.efi`).
    Fallback,
}

impl AbSlot {
    /// Returns the canonical ESP kernel filename for this slot.
    #[inline]
    #[must_use]
    pub const fn filename(self) -> &'static str {
        match self {
            Self::Primary => PRIMARY_KERNEL_FILENAME,
            Self::Fallback => FALLBACK_KERNEL_FILENAME,
        }
    }
}

/// Observed health and boot-counter state for one A/B kernel slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbSlotStatus {
    /// Whether the slot image exists and could be read from the ESP.
    pub present: bool,
    /// Whether the slot image passed PE32+/MZ header validation.
    pub pe_valid: bool,
    /// Remaining boot attempts before the slot is considered exhausted.
    pub tries_left: u32,
    /// Whether the slot's boot counter metadata was malformed or unreadable.
    pub counter_corrupt: bool,
}

impl AbSlotStatus {
    /// Returns `true` if the slot is present, PE-valid, and has a valid non-zero try budget.
    #[inline]
    #[must_use]
    pub const fn is_bootable(self) -> bool {
        self.present && self.pe_valid && !self.counter_corrupt && self.tries_left > 0
    }
}

/// Deterministic reason why primary was bypassed in favor of the fallback slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackReason {
    /// Primary kernel image is missing or unreadable.
    PrimaryMissing,
    /// Primary kernel image failed PE32+/MZ validation.
    PrimaryInvalidPe,
    /// Primary slot boot counter metadata is corrupt.
    PrimaryCounterCorrupt,
    /// Primary slot exhausted its boot-try budget.
    PrimaryTriesExhausted,
}

/// Fail-closed error returned when neither A/B kernel slot is bootable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbSlotFailure {
    /// Neither primary nor fallback passed presence, PE32+/MZ, and boot-counter checks.
    NoBootableSlot,
}

/// Deterministic outcome produced by [`select_ab_kernel_slot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbSlotDecision {
    /// Boot the primary kernel slot (`elysia-x86_64.efi`).
    BootPrimary,
    /// Fall back to the previous kernel slot (`elysia-x86_64-prev.efi`).
    BootFallback(FallbackReason),
}

impl AbSlotDecision {
    /// Returns the selected [`AbSlot`].
    #[inline]
    #[must_use]
    pub const fn slot(self) -> AbSlot {
        match self {
            Self::BootPrimary => AbSlot::Primary,
            Self::BootFallback(_) => AbSlot::Fallback,
        }
    }

    /// Returns the canonical ESP kernel filename for this decision.
    #[inline]
    #[must_use]
    pub const fn filename(self) -> &'static str {
        self.slot().filename()
    }

    /// Returns `true` when fallback slot was chosen over primary.
    #[inline]
    #[must_use]
    pub const fn is_fallback(self) -> bool {
        matches!(self, Self::BootFallback(_))
    }
}

/// Selects between primary (`elysia-x86_64.efi`) and fallback (`elysia-x86_64-prev.efi`).
///
/// Fails over deterministically when primary is missing, fails PE32+/MZ validation, has a
/// corrupt boot counter, or exhausts its boot-try budget. Returns
/// [`AbSlotFailure::NoBootableSlot`] if neither slot is eligible so the caller enters
/// recovery instead of reboot-looping.
#[inline]
#[must_use]
pub const fn select_ab_kernel_slot(
    primary: AbSlotStatus,
    fallback: AbSlotStatus,
) -> Result<AbSlotDecision, AbSlotFailure> {
    let primary_fault = if !primary.present {
        Some(FallbackReason::PrimaryMissing)
    } else if !primary.pe_valid {
        Some(FallbackReason::PrimaryInvalidPe)
    } else if primary.counter_corrupt {
        Some(FallbackReason::PrimaryCounterCorrupt)
    } else if primary.tries_left == 0 {
        Some(FallbackReason::PrimaryTriesExhausted)
    } else {
        None
    };

    match primary_fault {
        None => Ok(AbSlotDecision::BootPrimary),
        Some(reason) => {
            if fallback.is_bootable() {
                Ok(AbSlotDecision::BootFallback(reason))
            } else {
                Err(AbSlotFailure::NoBootableSlot)
            }
        }
    }
}

/// Validates optional raw primary and fallback kernel headers and selects the A/B boot slot.
pub fn select_ab_kernel_slot_from_bytes(
    primary_bytes: Option<&[u8]>,
    primary_tries_left: u32,
    primary_counter_corrupt: bool,
    fallback_bytes: Option<&[u8]>,
    fallback_tries_left: u32,
    fallback_counter_corrupt: bool,
    expected_machine: u16,
) -> Result<AbSlotDecision, AbSlotFailure> {
    let primary = AbSlotStatus {
        present: primary_bytes.is_some(),
        pe_valid: primary_bytes
            .is_some_and(|bytes| validate_slot_pe_header(bytes, expected_machine).is_ok()),
        tries_left: primary_tries_left,
        counter_corrupt: primary_counter_corrupt,
    };
    let fallback = AbSlotStatus {
        present: fallback_bytes.is_some(),
        pe_valid: fallback_bytes
            .is_some_and(|bytes| validate_slot_pe_header(bytes, expected_machine).is_ok()),
        tries_left: fallback_tries_left,
        counter_corrupt: fallback_counter_corrupt,
    };
    select_ab_kernel_slot(primary, fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_pe32_plus_image(machine: u16, section_count: u16) -> [u8; 280] {
        let mut buf = [0u8; 280];
        buf[0..2].copy_from_slice(b"MZ");
        buf[PE_OFFSET_FIELD..PE_OFFSET_FIELD + 4].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x44..0x46].copy_from_slice(&machine.to_le_bytes());
        buf[0x46..0x48].copy_from_slice(&section_count.to_le_bytes());
        buf[0x54..0x56].copy_from_slice(&112u16.to_le_bytes());
        buf[0x58..0x5a].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        buf
    }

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

    #[test]
    fn ab_slot_pe_validator_checks_bounds_magic_and_sections() {
        let valid = valid_pe32_plus_image(PE_MACHINE_X86_64, 2);
        assert_eq!(validate_slot_pe_header(&valid, PE_MACHINE_X86_64), Ok(()));
        assert_eq!(
            validate_slot_pe_header(&[], PE_MACHINE_X86_64),
            Err(SlotValidationError::TruncatedHeader)
        );
        assert_eq!(
            validate_slot_pe_header(&valid[..63], PE_MACHINE_X86_64),
            Err(SlotValidationError::TruncatedHeader)
        );
        assert_eq!(
            validate_slot_pe_header(&valid, 0xaa64),
            Err(SlotValidationError::WrongMachine)
        );
        // Truncate inside the second section header (0x40 + 24 + 112 + 80 = 280).
        assert_eq!(
            validate_slot_pe_header(&valid[..279], PE_MACHINE_X86_64),
            Err(SlotValidationError::TruncatedHeader)
        );

        let mut bad_mz = valid;
        bad_mz[0] = b'X';
        assert_eq!(
            validate_slot_pe_header(&bad_mz, PE_MACHINE_X86_64),
            Err(SlotValidationError::BadMzSignature)
        );

        let mut low_off = valid;
        low_off[PE_OFFSET_FIELD..PE_OFFSET_FIELD + 4].copy_from_slice(&0x20u32.to_le_bytes());
        assert_eq!(
            validate_slot_pe_header(&low_off, PE_MACHINE_X86_64),
            Err(SlotValidationError::InvalidPeOffset)
        );

        let mut overflow_off = valid;
        overflow_off[PE_OFFSET_FIELD..PE_OFFSET_FIELD + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            validate_slot_pe_header(&overflow_off, PE_MACHINE_X86_64),
            Err(SlotValidationError::TruncatedHeader)
        );

        let mut bad_pe = valid;
        bad_pe[0x40..0x44].copy_from_slice(b"NOPE");
        assert_eq!(
            validate_slot_pe_header(&bad_pe, PE_MACHINE_X86_64),
            Err(SlotValidationError::BadPeSignature)
        );

        let mut bad_opt = valid;
        bad_opt[0x58..0x5a].copy_from_slice(&0x010bu16.to_le_bytes());
        assert_eq!(
            validate_slot_pe_header(&bad_opt, PE_MACHINE_X86_64),
            Err(SlotValidationError::BadOptionalMagic)
        );

        let mut tiny_opt = valid;
        tiny_opt[0x54..0x56].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            validate_slot_pe_header(&tiny_opt, PE_MACHINE_X86_64),
            Err(SlotValidationError::BadOptionalMagic)
        );

        // Every optional header shorter than the 112-byte PE32+ minimum must fail.
        for short_size in 2u16..112 {
            let mut short_opt = valid;
            short_opt[0x54..0x56].copy_from_slice(&short_size.to_le_bytes());
            assert_eq!(
                validate_slot_pe_header(&short_opt, PE_MACHINE_X86_64),
                Err(SlotValidationError::BadOptionalMagic)
            );
        }

        // Optional headers at or above 112 bytes pass when the buffer covers them.
        let mut min_opt = valid;
        min_opt[0x54..0x56].copy_from_slice(&112u16.to_le_bytes());
        assert_eq!(validate_slot_pe_header(&min_opt, PE_MACHINE_X86_64), Ok(()));

        let mut larger_opt = [0u8; 0x40 + 24 + 128 + 2 * 40];
        larger_opt[..0x58].copy_from_slice(&valid[..0x58]);
        larger_opt[0x54..0x56].copy_from_slice(&128u16.to_le_bytes());
        larger_opt[0x58..0x5a].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        assert_eq!(
            validate_slot_pe_header(&larger_opt, PE_MACHINE_X86_64),
            Ok(())
        );
    }

    #[test]
    fn ab_slot_selects_primary_when_healthy() {
        let img = valid_pe32_plus_image(PE_MACHINE_X86_64, 1);
        let decision = select_ab_kernel_slot_from_bytes(
            Some(&img),
            3,
            false,
            Some(&img),
            u32::MAX,
            false,
            PE_MACHINE_X86_64,
        )
        .expect("healthy primary must be selected");
        assert_eq!(decision, AbSlotDecision::BootPrimary);
        assert_eq!(decision.slot(), AbSlot::Primary);
        assert_eq!(decision.filename(), PRIMARY_KERNEL_FILENAME);
        assert!(!decision.is_fallback());
    }

    #[test]
    fn ab_slot_falls_back_on_invalid_missing_exhausted_or_corrupt_primary() {
        let good = valid_pe32_plus_image(PE_MACHINE_X86_64, 1);
        let mut bad = good;
        bad[0] = 0;

        let cases = [
            (None, 3, false, FallbackReason::PrimaryMissing),
            (
                Some(bad.as_slice()),
                3,
                false,
                FallbackReason::PrimaryInvalidPe,
            ),
            (
                Some(good.as_slice()),
                3,
                true,
                FallbackReason::PrimaryCounterCorrupt,
            ),
            (
                Some(good.as_slice()),
                0,
                false,
                FallbackReason::PrimaryTriesExhausted,
            ),
        ];
        for (primary_bytes, tries_left, corrupt, expected_reason) in cases {
            let decision = select_ab_kernel_slot_from_bytes(
                primary_bytes,
                tries_left,
                corrupt,
                Some(&good),
                u32::MAX,
                false,
                PE_MACHINE_X86_64,
            )
            .expect("valid fallback must be selected");
            assert_eq!(decision, AbSlotDecision::BootFallback(expected_reason));
            assert_eq!(decision.slot(), AbSlot::Fallback);
            assert_eq!(decision.filename(), FALLBACK_KERNEL_FILENAME);
            assert!(decision.is_fallback());
        }
    }

    #[test]
    fn ab_slot_fails_closed_when_both_slots_unbootable() {
        let good = valid_pe32_plus_image(PE_MACHINE_X86_64, 0);
        let bad = [0u8; 32];
        assert_eq!(
            select_ab_kernel_slot_from_bytes(
                Some(&bad),
                3,
                false,
                Some(&bad),
                u32::MAX,
                false,
                PE_MACHINE_X86_64,
            ),
            Err(AbSlotFailure::NoBootableSlot)
        );
        assert_eq!(
            select_ab_kernel_slot_from_bytes(
                Some(&good),
                0,
                false,
                None,
                u32::MAX,
                false,
                PE_MACHINE_X86_64,
            ),
            Err(AbSlotFailure::NoBootableSlot)
        );
        assert_eq!(
            select_ab_kernel_slot_from_bytes(
                Some(&good),
                0,
                false,
                Some(&good),
                0,
                false,
                PE_MACHINE_X86_64,
            ),
            Err(AbSlotFailure::NoBootableSlot)
        );
        assert_eq!(
            select_ab_kernel_slot_from_bytes(
                None,
                0,
                false,
                Some(&good),
                1,
                true,
                PE_MACHINE_X86_64,
            ),
            Err(AbSlotFailure::NoBootableSlot)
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

    #[kani::proof]
    fn kani_ab_slot_never_selects_unbootable_slot() {
        let primary = AbSlotStatus {
            present: kani::any(),
            pe_valid: kani::any(),
            tries_left: kani::any(),
            counter_corrupt: kani::any(),
        };
        let fallback = AbSlotStatus {
            present: kani::any(),
            pe_valid: kani::any(),
            tries_left: kani::any(),
            counter_corrupt: kani::any(),
        };
        match select_ab_kernel_slot(primary, fallback) {
            Ok(AbSlotDecision::BootPrimary) => {
                assert!(primary.is_bootable());
                assert_eq!(AbSlotDecision::BootPrimary.slot(), AbSlot::Primary);
                assert_eq!(
                    AbSlotDecision::BootPrimary.filename(),
                    PRIMARY_KERNEL_FILENAME
                );
            }
            Ok(AbSlotDecision::BootFallback(reason)) => {
                assert!(!primary.is_bootable());
                assert!(fallback.is_bootable());
                let decision = AbSlotDecision::BootFallback(reason);
                assert_eq!(decision.slot(), AbSlot::Fallback);
                assert_eq!(decision.filename(), FALLBACK_KERNEL_FILENAME);
                assert!(decision.is_fallback());
                match reason {
                    FallbackReason::PrimaryMissing => assert!(!primary.present),
                    FallbackReason::PrimaryInvalidPe => {
                        assert!(primary.present && !primary.pe_valid);
                    }
                    FallbackReason::PrimaryCounterCorrupt => {
                        assert!(primary.present && primary.pe_valid && primary.counter_corrupt);
                    }
                    FallbackReason::PrimaryTriesExhausted => {
                        assert!(
                            primary.present
                                && primary.pe_valid
                                && !primary.counter_corrupt
                                && primary.tries_left == 0
                        );
                    }
                }
            }
            Err(AbSlotFailure::NoBootableSlot) => {
                assert!(!primary.is_bootable());
                assert!(!fallback.is_bootable());
            }
        }
    }

    #[kani::proof]
    fn kani_ab_slot_pe_header_rejects_short_buffers() {
        let buf: [u8; DOS_HEADER_MIN_LEN] = kani::any();
        assert!(validate_slot_pe_header(&buf, PE_MACHINE_X86_64).is_err());
    }
}

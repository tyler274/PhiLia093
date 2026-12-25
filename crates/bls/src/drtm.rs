//! Pre-boot DMA-lock policy, AMD SKINIT DRTM capability state machine, and PCR 17–19 metadata.
//!
//! Pure-safe `#![no_std]` policy evaluator supporting fail-closed `Required` mode
//! and graceful `BestEffort` degradation when hardware IOMMU/DRTM is absent.

/// TPM 2.0 dynamic PCR 17: DRTM Secure Loader Block (SLB) measurement.
pub const PCR_DRTM_EVENT_LOG: u8 = 17;
/// TPM 2.0 dynamic PCR 18: DRTM launched kernel/VMM and policy measurement.
pub const PCR_DRTM_KERNEL: u8 = 18;
/// TPM 2.0 dynamic PCR 19: DRTM OS configuration/initrd/cmdline measurement.
pub const PCR_DRTM_CONFIG: u8 = 19;
/// Bitmask covering dynamic TPM 2.0 PCRs 17, 18, and 19.
pub const DRTM_PCR_MASK: u32 =
    (1u32 << PCR_DRTM_EVENT_LOG) | (1u32 << PCR_DRTM_KERNEL) | (1u32 << PCR_DRTM_CONFIG);

/// AMD SKINIT architectural maximum Secure Loader Block (SLB) size (64 KiB).
pub const SKINIT_MAX_SLB_BYTES: u32 = 64 * 1024;
/// Required physical alignment of the AMD SKINIT SLB base address (64 KiB).
pub const SKINIT_SLB_ALIGNMENT: u64 = 64 * 1024;
/// Exclusive upper bound for an AMD SKINIT SLB physical address (4 GiB).
///
/// Per AMD64 APM Vol 2 §15.27, `SKINIT` passes the 64 KiB-aligned SLB base
/// physical address in 32-bit `EAX`, so the entire SLB must reside below 4 GiB.
pub const SKINIT_MAX_SLB_END_PHYS: u64 = 1u64 << 32;

/// Policy controlling pre-boot DMA protection (IOMMU / firmware DMA lock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaLockPolicy {
    /// Do not request or enforce pre-boot DMA locking.
    Disabled,
    /// Enable DMA lock when supported; degrade explicitly otherwise.
    BestEffort,
    /// Refuse to boot unless pre-boot DMA locking is active.
    Required,
}

/// Policy controlling AMD SKINIT Dynamic Root of Trust for Measurement (DRTM).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrtmPolicy {
    /// Stay on static SRTM boot path (PCR 0–15).
    Disabled,
    /// Use SKINIT DRTM (PCR 17–19) when supported; degrade gracefully to static SRTM otherwise.
    BestEffort,
    /// Refuse to boot unless SKINIT DRTM and TPM2 PCRs 17–19 are available and SLB validates.
    Required,
}

/// Observed platform hardware capabilities relevant to pre-boot DMA lock and DRTM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareCapabilities {
    /// Platform exposes IOMMU DMA remapping tables (e.g. AMD-Vi IVRS / Intel DMAR).
    pub iommu_dma_remap: bool,
    /// Firmware/bootloader can assert pre-boot DMA lock prior to untrusted device access.
    pub preboot_dma_lock: bool,
    /// CPU advertises AMD SKINIT / SVM dynamic launch capability.
    pub amd_skinit: bool,
    /// Active TPM 2.0 device is present.
    pub tpm2_present: bool,
    /// TPM 2.0 exposes writable dynamic launch PCRs 17–19.
    pub tpm2_drtm_pcrs_available: bool,
}

/// Resulting pre-boot DMA-lock state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaLockState {
    /// Pre-boot DMA locking is enforced.
    Locked,
    /// Policy was `BestEffort` and hardware lacked DMA-lock support.
    UnprotectedDegraded,
    /// Disabled by policy.
    DisabledByPolicy,
    /// Policy was `Required` and DMA lock was unavailable (blocks boot).
    Refused,
}

/// Reason SKINIT DRTM could not be engaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrtmUnavailableReason {
    /// CPU does not support AMD SKINIT.
    NoSkinitSupport,
    /// No TPM 2.0 device is present.
    NoTpm2,
    /// TPM 2.0 does not expose dynamic PCRs 17–19.
    NoDrtmPcrs,
    /// Secure Loader Block metadata is missing, misaligned, or exceeds 64 KiB.
    InvalidSlb,
}

/// Resulting DRTM launch state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrtmState {
    /// Ready to invoke `SKINIT` with dynamic PCRs enabled.
    Ready {
        /// Active dynamic PCR bitmask ([`DRTM_PCR_MASK`]).
        pcr_mask: u32,
    },
    /// Policy was `BestEffort`; continuing on static SRTM boot path.
    DegradedToStatic {
        /// Why dynamic launch was skipped.
        reason: DrtmUnavailableReason,
    },
    /// Disabled by policy.
    DisabledByPolicy,
    /// Policy was `Required` and DRTM could not be engaged (blocks boot).
    Refused {
        /// Why dynamic launch was refused.
        reason: DrtmUnavailableReason,
    },
}

/// Validated metadata for an AMD SKINIT Secure Loader Block (SLB).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlbMetadata {
    /// Physical base address of the SLB (must be 64 KiB aligned).
    pub base_phys: u64,
    /// SLB image length in bytes (`1..=65536`).
    pub size_bytes: u32,
}

impl SlbMetadata {
    /// Validates SLB alignment, non-zero bounded size, overflow-free end, and 32-bit `EAX`
    /// (`< 4 GiB`) architectural addressability per AMD64 APM Vol 2 §15.27.
    pub fn validate(&self) -> bool {
        if self.size_bytes == 0 || self.size_bytes > SKINIT_MAX_SLB_BYTES {
            return false;
        }
        if self.base_phys == 0 || !self.base_phys.is_multiple_of(SKINIT_SLB_ALIGNMENT) {
            return false;
        }
        match self.base_phys.checked_add(u64::from(self.size_bytes)) {
            Some(end) => end <= SKINIT_MAX_SLB_END_PHYS,
            None => false,
        }
    }
}

/// Metadata record for a TPM 2.0 dynamic PCR (17–19) measurement event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrtmMeasurement {
    /// Target dynamic PCR index (must be in `17..=19`).
    pub pcr_index: u8,
    /// SHA-256 measurement digest.
    pub digest: [u8; 32],
    /// Static descriptive label recorded in the TCG2 event log.
    pub event_label: &'static str,
}

impl DrtmMeasurement {
    /// Constructs a DRTM measurement record if `pcr_index` is in `17..=19`.
    pub const fn new(pcr_index: u8, digest: [u8; 32], event_label: &'static str) -> Option<Self> {
        if pcr_index < PCR_DRTM_EVENT_LOG || pcr_index > PCR_DRTM_CONFIG {
            return None;
        }
        Some(Self {
            pcr_index,
            digest,
            event_label,
        })
    }

    /// Returns the single-bit TPM2 PCR mask for this measurement.
    pub const fn pcr_bit(&self) -> u32 {
        1u32 << self.pcr_index
    }
}

/// Combined outcome of evaluating pre-boot DMA lock and AMD SKINIT DRTM policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityLaunchPlan {
    /// DMA-lock decision.
    pub dma_state: DmaLockState,
    /// DRTM decision.
    pub drtm_state: DrtmState,
    /// Whether boot is permitted to continue under the requested policies.
    pub should_boot: bool,
    /// Active dynamic PCR mask (`0` when DRTM is not engaged).
    pub drtm_pcr_mask: u32,
}

/// Evaluates DMA-lock and DRTM launch readiness deterministically and fail-closed.
pub fn evaluate_security_plan(
    dma_policy: DmaLockPolicy,
    drtm_policy: DrtmPolicy,
    caps: HardwareCapabilities,
    slb: Option<SlbMetadata>,
) -> SecurityLaunchPlan {
    let dma_supported = caps.iommu_dma_remap && caps.preboot_dma_lock;
    let dma_state = match dma_policy {
        DmaLockPolicy::Disabled => DmaLockState::DisabledByPolicy,
        DmaLockPolicy::BestEffort => {
            if dma_supported {
                DmaLockState::Locked
            } else {
                DmaLockState::UnprotectedDegraded
            }
        }
        DmaLockPolicy::Required => {
            if dma_supported {
                DmaLockState::Locked
            } else {
                DmaLockState::Refused
            }
        }
    };

    let drtm_unavailable = if !caps.amd_skinit {
        Some(DrtmUnavailableReason::NoSkinitSupport)
    } else if !caps.tpm2_present {
        Some(DrtmUnavailableReason::NoTpm2)
    } else if !caps.tpm2_drtm_pcrs_available {
        Some(DrtmUnavailableReason::NoDrtmPcrs)
    } else if !slb.is_some_and(|s| s.validate()) {
        Some(DrtmUnavailableReason::InvalidSlb)
    } else {
        None
    };

    let (drtm_state, drtm_pcr_mask) = match drtm_policy {
        DrtmPolicy::Disabled => (DrtmState::DisabledByPolicy, 0),
        DrtmPolicy::BestEffort => match drtm_unavailable {
            None => (
                DrtmState::Ready {
                    pcr_mask: DRTM_PCR_MASK,
                },
                DRTM_PCR_MASK,
            ),
            Some(reason) => (DrtmState::DegradedToStatic { reason }, 0),
        },
        DrtmPolicy::Required => match drtm_unavailable {
            None => (
                DrtmState::Ready {
                    pcr_mask: DRTM_PCR_MASK,
                },
                DRTM_PCR_MASK,
            ),
            Some(reason) => (DrtmState::Refused { reason }, 0),
        },
    };

    let should_boot =
        dma_state != DmaLockState::Refused && !matches!(drtm_state, DrtmState::Refused { .. });

    SecurityLaunchPlan {
        dma_state,
        drtm_state,
        should_boot,
        drtm_pcr_mask,
    }
}

/// PCIe Command Register Bus-Master Enable (`BME`) bit (`bit 2`).
pub const PCI_COMMAND_BME_BIT: u16 = 1 << 2;
/// PCIe poisoned Vendor ID returned on hot-unplug or bus fault (`DAB-1213`).
pub const PCI_POISON_VENDOR_ID: u16 = 0xffff;
/// PCIe poisoned Command register returned on hot-unplug or bus fault (`DAB-1213`).
pub const PCI_POISON_COMMAND: u16 = 0xffff;
/// Minimum ACPI header length required for valid `IVRS` / `DMAR` DMA remapping tables.
pub const MIN_DMA_TABLE_BYTES: u32 = 48;

/// Outcome of scrubbing a PCIe endpoint's Bus-Master Enable (`BME`) bit pre-boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciBmeScrubResult {
    /// Device was allowlisted for boot storage; `BME` preserved unchanged.
    AllowlistedKept,
    /// `BME` bit was already clear; no write required.
    AlreadyClean,
    /// `BME` bit cleared; caller writes `new_command` back to PCI Command register.
    Cleared {
        /// Updated command register value with [`PCI_COMMAND_BME_BIT`] cleared.
        new_command: u16,
    },
    /// Vendor ID or Command register returned `0xFFFF` (hot-unplug / bus fault).
    /// Caller must NOT write back and must record a fault under `DmaLockPolicy::Required`.
    SkippedPoisoned,
}

/// Evaluates whether a PCIe endpoint's `BME` bit should be cleared pre-boot,
/// rejecting `0xFFFF` vendor or command poison reads per `DAB-1213`.
pub const fn scrub_pci_bme_command(
    vendor_id: u16,
    command: u16,
    is_allowlisted_boot_device: bool,
) -> PciBmeScrubResult {
    if vendor_id == PCI_POISON_VENDOR_ID || command == PCI_POISON_COMMAND {
        return PciBmeScrubResult::SkippedPoisoned;
    }
    if is_allowlisted_boot_device {
        return PciBmeScrubResult::AllowlistedKept;
    }
    if (command & PCI_COMMAND_BME_BIT) == 0 {
        PciBmeScrubResult::AlreadyClean
    } else {
        PciBmeScrubResult::Cleared {
            new_command: command & !PCI_COMMAND_BME_BIT,
        }
    }
}

/// ACPI IOMMU DMA remapping table kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaTableKind {
    /// AMD-Vi I/O Virtualization Reporting Structure (`"IVRS"`).
    AmdIvrs,
    /// Intel VT-d DMA Remapping Reporting Structure (`"DMAR"`).
    IntelDmar,
}

/// Validates an ACPI `IVRS` or `DMAR` table signature and length bounds (`DAB-1213`).
pub const fn validate_dma_table_header(
    signature: [u8; 4],
    reported_length: u32,
    available_bytes: usize,
) -> Option<DmaTableKind> {
    if reported_length == u32::MAX || reported_length < MIN_DMA_TABLE_BYTES {
        return None;
    }
    if (reported_length as usize) > available_bytes {
        return None;
    }
    match &signature {
        b"IVRS" => Some(DmaTableKind::AmdIvrs),
        b"DMAR" => Some(DmaTableKind::IntelDmar),
        _ => None,
    }
}

/// Fail-closed gate deciding whether boot may proceed after pre-boot PCIe `BME`
/// scrubbing and `IVRS`/`DMAR` validation.
pub const fn should_allow_boot_after_dma_scrub(
    policy: DmaLockPolicy,
    dma_table_valid: bool,
    poisoned_devices_seen: u32,
) -> bool {
    match policy {
        DmaLockPolicy::Required => dma_table_valid && poisoned_devices_seen == 0,
        DmaLockPolicy::BestEffort | DmaLockPolicy::Disabled => true,
    }
}

/// Strict monotonic phase for the AMD `SKINIT` DRTM launch state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkinitPhase {
    /// Initial state before SLB validation.
    Idle,
    /// Secure Loader Block layout, alignment, size, and `< 4 GiB` bound verified.
    SlbValidated,
    /// TPM 2.0 dynamic PCR-17 SLB measurement recorded.
    Pcr17Measured,
    /// Hardware capabilities verified; ready to execute `SKINIT`.
    DrtmArmed,
    /// Absorbing fail-closed terminal error state.
    Aborted,
}

/// AMD `SKINIT` Secure Loader Block (`SLB`) and PCR-17 measurement state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkinitStateMachine {
    /// Current monotonic phase (`Aborted` is absorbing).
    pub phase: SkinitPhase,
    /// Validated SLB metadata (set once `SlbValidated` is reached).
    pub slb: Option<SlbMetadata>,
    /// Recorded PCR-17 SHA-256 measurement digest.
    pub pcr17_digest: Option<[u8; 32]>,
}

impl Default for SkinitStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl SkinitStateMachine {
    /// Creates an `Idle` SKINIT launch state machine.
    pub const fn new() -> Self {
        Self {
            phase: SkinitPhase::Idle,
            slb: None,
            pcr17_digest: None,
        }
    }

    /// Validates `slb` and advances `Idle -> SlbValidated` (else `Aborted`).
    pub fn validate_slb(&mut self, slb: SlbMetadata) -> Result<(), DrtmUnavailableReason> {
        if self.phase != SkinitPhase::Idle || !slb.validate() {
            self.phase = SkinitPhase::Aborted;
            self.slb = None;
            return Err(DrtmUnavailableReason::InvalidSlb);
        }
        self.slb = Some(slb);
        self.phase = SkinitPhase::SlbValidated;
        Ok(())
    }

    /// Records the TPM 2.0 dynamic PCR-17 measurement and advances `SlbValidated -> Pcr17Measured`.
    pub fn record_pcr17_measurement(
        &mut self,
        measurement: DrtmMeasurement,
    ) -> Result<(), DrtmUnavailableReason> {
        if self.phase != SkinitPhase::SlbValidated || measurement.pcr_index != PCR_DRTM_EVENT_LOG {
            self.phase = SkinitPhase::Aborted;
            self.pcr17_digest = None;
            return Err(DrtmUnavailableReason::NoDrtmPcrs);
        }
        self.pcr17_digest = Some(measurement.digest);
        self.phase = SkinitPhase::Pcr17Measured;
        Ok(())
    }

    /// Verifies platform DRTM + DMA-lock prerequisites and advances `Pcr17Measured -> DrtmArmed`.
    pub fn arm_skinit(&mut self, caps: HardwareCapabilities) -> Result<(), DrtmUnavailableReason> {
        if self.phase != SkinitPhase::Pcr17Measured || !caps.amd_skinit {
            self.phase = SkinitPhase::Aborted;
            return Err(DrtmUnavailableReason::NoSkinitSupport);
        }
        if !caps.tpm2_present {
            self.phase = SkinitPhase::Aborted;
            return Err(DrtmUnavailableReason::NoTpm2);
        }
        if !caps.tpm2_drtm_pcrs_available || !caps.iommu_dma_remap || !caps.preboot_dma_lock {
            self.phase = SkinitPhase::Aborted;
            return Err(DrtmUnavailableReason::NoDrtmPcrs);
        }
        self.phase = SkinitPhase::DrtmArmed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_CAPS: HardwareCapabilities = HardwareCapabilities {
        iommu_dma_remap: true,
        preboot_dma_lock: true,
        amd_skinit: true,
        tpm2_present: true,
        tpm2_drtm_pcrs_available: true,
    };

    const VALID_SLB: SlbMetadata = SlbMetadata {
        base_phys: 0x0010_0000,
        size_bytes: 32 * 1024,
    };

    #[test]
    fn required_policies_succeed_with_full_hardware() {
        let plan = evaluate_security_plan(
            DmaLockPolicy::Required,
            DrtmPolicy::Required,
            FULL_CAPS,
            Some(VALID_SLB),
        );
        assert!(plan.should_boot);
        assert_eq!(plan.dma_state, DmaLockState::Locked);
        assert_eq!(
            plan.drtm_state,
            DrtmState::Ready {
                pcr_mask: DRTM_PCR_MASK
            }
        );
        assert_eq!(plan.drtm_pcr_mask, DRTM_PCR_MASK);
    }

    #[test]
    fn best_effort_degrades_gracefully_without_hardware() {
        let no_hw = HardwareCapabilities {
            iommu_dma_remap: false,
            preboot_dma_lock: false,
            amd_skinit: false,
            tpm2_present: false,
            tpm2_drtm_pcrs_available: false,
        };
        let plan = evaluate_security_plan(
            DmaLockPolicy::BestEffort,
            DrtmPolicy::BestEffort,
            no_hw,
            None,
        );
        assert!(plan.should_boot);
        assert_eq!(plan.dma_state, DmaLockState::UnprotectedDegraded);
        assert_eq!(
            plan.drtm_state,
            DrtmState::DegradedToStatic {
                reason: DrtmUnavailableReason::NoSkinitSupport
            }
        );
        assert_eq!(plan.drtm_pcr_mask, 0);
    }

    #[test]
    fn required_policies_refuse_boot_when_unsupported() {
        let no_pcr = HardwareCapabilities {
            tpm2_drtm_pcrs_available: false,
            ..FULL_CAPS
        };
        let plan = evaluate_security_plan(
            DmaLockPolicy::Required,
            DrtmPolicy::Required,
            no_pcr,
            Some(VALID_SLB),
        );
        assert!(!plan.should_boot);
        assert_eq!(
            plan.drtm_state,
            DrtmState::Refused {
                reason: DrtmUnavailableReason::NoDrtmPcrs
            }
        );

        let bad_dma = HardwareCapabilities {
            iommu_dma_remap: false,
            ..FULL_CAPS
        };
        let plan2 =
            evaluate_security_plan(DmaLockPolicy::Required, DrtmPolicy::Disabled, bad_dma, None);
        assert!(!plan2.should_boot);
        assert_eq!(plan2.dma_state, DmaLockState::Refused);
    }

    #[test]
    fn slb_and_measurement_validation() {
        assert!(VALID_SLB.validate());
        assert!(
            !SlbMetadata {
                base_phys: 0,
                size_bytes: 4096
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: 0x1001,
                size_bytes: 4096
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: 0x0010_0000,
                size_bytes: 0
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: 0x0010_0000,
                size_bytes: SKINIT_MAX_SLB_BYTES + 1
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: u64::MAX - 0xffff,
                size_bytes: 65536
            }
            .validate()
        );
        // Exactly reaching 4 GiB fits in 32-bit `EAX`; starting at or crossing 4 GiB must fail.
        assert!(
            SlbMetadata {
                base_phys: SKINIT_MAX_SLB_END_PHYS - SKINIT_SLB_ALIGNMENT,
                size_bytes: SKINIT_MAX_SLB_BYTES
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: SKINIT_MAX_SLB_END_PHYS,
                size_bytes: 4096
            }
            .validate()
        );

        assert!(DrtmMeasurement::new(16, [0; 32], "bad").is_none());
        assert!(DrtmMeasurement::new(20, [0; 32], "bad").is_none());
        let m = DrtmMeasurement::new(18, [0x11; 32], "philia093: drtm kernel").unwrap();
        assert_eq!(m.pcr_bit(), 1 << 18);
        assert_ne!(m.pcr_bit() & DRTM_PCR_MASK, 0);
    }

    #[test]
    fn pci_bme_scrub_and_dma_table_reject_poison_reads() {
        assert_eq!(
            scrub_pci_bme_command(PCI_POISON_VENDOR_ID, 0x0007, false),
            PciBmeScrubResult::SkippedPoisoned
        );
        assert_eq!(
            scrub_pci_bme_command(0x1022, PCI_POISON_COMMAND, true),
            PciBmeScrubResult::SkippedPoisoned
        );
        assert_eq!(
            scrub_pci_bme_command(0x1022, 0x0007, true),
            PciBmeScrubResult::AllowlistedKept
        );
        assert_eq!(
            scrub_pci_bme_command(0x1022, 0x0003, false),
            PciBmeScrubResult::AlreadyClean
        );
        assert_eq!(
            scrub_pci_bme_command(0x1022, 0x0007, false),
            PciBmeScrubResult::Cleared {
                new_command: 0x0003
            }
        );

        assert_eq!(
            validate_dma_table_header(*b"IVRS", 64, 64),
            Some(DmaTableKind::AmdIvrs)
        );
        assert_eq!(
            validate_dma_table_header(*b"DMAR", 48, 128),
            Some(DmaTableKind::IntelDmar)
        );
        assert_eq!(validate_dma_table_header(*b"IVRS", 47, 64), None);
        assert_eq!(validate_dma_table_header(*b"IVRS", 65, 64), None);
        assert_eq!(validate_dma_table_header(*b"IVRS", u32::MAX, 1024), None);
        assert_eq!(validate_dma_table_header(*b"BAD!", 64, 64), None);

        assert!(should_allow_boot_after_dma_scrub(
            DmaLockPolicy::Required,
            true,
            0
        ));
        assert!(!should_allow_boot_after_dma_scrub(
            DmaLockPolicy::Required,
            false,
            0
        ));
        assert!(!should_allow_boot_after_dma_scrub(
            DmaLockPolicy::Required,
            true,
            1
        ));
        assert!(should_allow_boot_after_dma_scrub(
            DmaLockPolicy::BestEffort,
            false,
            2
        ));
    }

    #[test]
    fn skinit_state_machine_enforces_strict_sequence_and_absorbing_abort() {
        let slb = SlbMetadata {
            base_phys: 0x10_0000,
            size_bytes: 4096,
        };
        let pcr17 = DrtmMeasurement::new(PCR_DRTM_EVENT_LOG, [0xaa; 32], "slb").unwrap();
        let pcr18 = DrtmMeasurement::new(PCR_DRTM_KERNEL, [0xbb; 32], "kernel").unwrap();

        let mut sm = SkinitStateMachine::new();
        assert_eq!(sm.phase, SkinitPhase::Idle);
        sm.validate_slb(slb).unwrap();
        assert_eq!(sm.phase, SkinitPhase::SlbValidated);
        sm.record_pcr17_measurement(pcr17).unwrap();
        assert_eq!(sm.phase, SkinitPhase::Pcr17Measured);
        sm.arm_skinit(FULL_CAPS).unwrap();
        assert_eq!(sm.phase, SkinitPhase::DrtmArmed);

        // Wrong PCR index aborts and stays aborted.
        let mut bad = SkinitStateMachine::new();
        bad.validate_slb(slb).unwrap();
        assert_eq!(
            bad.record_pcr17_measurement(pcr18),
            Err(DrtmUnavailableReason::NoDrtmPcrs)
        );
        assert_eq!(bad.phase, SkinitPhase::Aborted);
        assert!(bad.validate_slb(slb).is_err());
        assert_eq!(bad.phase, SkinitPhase::Aborted);
    }
}

#[cfg(kani)]
#[kani::proof]
fn kani_pci_bme_scrub_rejects_poison_and_clears_bit2() {
    let vendor_id: u16 = kani::any();
    let command: u16 = kani::any();
    let allowlisted: bool = kani::any();
    let res = scrub_pci_bme_command(vendor_id, command, allowlisted);
    if vendor_id == PCI_POISON_VENDOR_ID || command == PCI_POISON_COMMAND {
        assert_eq!(res, PciBmeScrubResult::SkippedPoisoned);
    } else if allowlisted {
        assert_eq!(res, PciBmeScrubResult::AllowlistedKept);
    } else if (command & PCI_COMMAND_BME_BIT) == 0 {
        assert_eq!(res, PciBmeScrubResult::AlreadyClean);
    } else {
        match res {
            PciBmeScrubResult::Cleared { new_command } => {
                assert_eq!(new_command & PCI_COMMAND_BME_BIT, 0);
                assert_eq!(new_command | PCI_COMMAND_BME_BIT, command);
            }
            _ => panic!("expected Cleared"),
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn kani_dma_table_header_and_required_gate_fail_closed() {
    let sig: [u8; 4] = kani::any();
    let reported_length: u32 = kani::any();
    let available_bytes: usize = kani::any();
    if let Some(kind) = validate_dma_table_header(sig, reported_length, available_bytes) {
        assert!(reported_length != u32::MAX);
        assert!(reported_length >= MIN_DMA_TABLE_BYTES);
        assert!((reported_length as usize) <= available_bytes);
        assert!(
            (kind == DmaTableKind::AmdIvrs && &sig == b"IVRS")
                || (kind == DmaTableKind::IntelDmar && &sig == b"DMAR")
        );
    }
    let valid: bool = kani::any();
    let poisoned: u32 = kani::any();
    assert_eq!(
        should_allow_boot_after_dma_scrub(DmaLockPolicy::Required, valid, poisoned),
        valid && poisoned == 0
    );
}

#[cfg(kani)]
#[kani::proof]
fn kani_skinit_state_machine_pcr17_and_absorbing_abort() {
    let base_phys: u64 = kani::any();
    let size_bytes: u32 = kani::any();
    let pcr_index: u8 = kani::any();
    let mut sm = SkinitStateMachine::new();
    let slb = SlbMetadata {
        base_phys,
        size_bytes,
    };
    if sm.validate_slb(slb).is_err() {
        assert_eq!(sm.phase, SkinitPhase::Aborted);
        assert!(sm.validate_slb(slb).is_err());
        assert_eq!(sm.phase, SkinitPhase::Aborted);
        return;
    }
    assert_eq!(sm.phase, SkinitPhase::SlbValidated);
    assert!(size_bytes >= 1 && size_bytes <= SKINIT_MAX_SLB_BYTES);
    assert!(base_phys != 0 && base_phys.is_multiple_of(SKINIT_SLB_ALIGNMENT));
    assert!(base_phys.checked_add(u64::from(size_bytes)).unwrap() <= SKINIT_MAX_SLB_END_PHYS);

    let m = DrtmMeasurement {
        pcr_index,
        digest: [0; 32],
        event_label: "k",
    };
    if pcr_index != PCR_DRTM_EVENT_LOG {
        assert_eq!(
            sm.record_pcr17_measurement(m),
            Err(DrtmUnavailableReason::NoDrtmPcrs)
        );
        assert_eq!(sm.phase, SkinitPhase::Aborted);
    } else {
        assert!(sm.record_pcr17_measurement(m).is_ok());
        assert_eq!(sm.phase, SkinitPhase::Pcr17Measured);
    }
}

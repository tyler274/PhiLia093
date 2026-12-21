//! Live Secure Boot, TPM2, IOMMU, and EAC lock attestation footer model.

use alloc::format;
use alloc::string::String;

/// Observed UEFI Secure Boot posture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SecureBootPosture {
    /// Unable to query firmware variables.
    #[default]
    Unknown,
    /// Secure Boot disabled.
    Disabled,
    /// Setup Mode (no PK enrolled).
    Setup,
    /// Audit Mode (logging only).
    Audit,
    /// User Mode (enforcing).
    UserEnforcing,
    /// Deployed Mode (enforcing).
    DeployedEnforcing,
}

impl SecureBootPosture {
    /// Compact footer label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "SB:?",
            Self::Disabled => "SB:OFF",
            Self::Setup => "SB:SETUP",
            Self::Audit => "SB:AUDIT",
            Self::UserEnforcing => "SB:ON",
            Self::DeployedEnforcing => "SB:DEPLOY",
        }
    }
}

/// Observed ACPI IOMMU / pre-boot DMA lock posture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IommuPosture {
    /// No `IVRS`/`DMAR` table discovered.
    #[default]
    Absent,
    /// AMD `IVRS` table present (DMA lock not yet enforced pre-boot).
    IvrsTable,
    /// Intel `DMAR` table present (DMA lock not yet enforced pre-boot).
    DmarTable,
    /// Pre-boot DMA lock verified active.
    Locked,
}

impl IommuPosture {
    /// Compact footer label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Absent => "IOMMU:NONE",
            Self::IvrsTable => "IOMMU:IVRS",
            Self::DmarTable => "IOMMU:DMAR",
            Self::Locked => "IOMMU:LOCK",
        }
    }
}

/// Snapshot rendered in the attestation footer of the graphical menu.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttestationSummary {
    /// Effective UEFI Secure Boot mode.
    pub secure_boot: SecureBootPosture,
    /// Non-zero bitmask of active TPM2 PCR banks (`0` = absent).
    pub tpm2_pcr_banks: u32,
    /// Observed IOMMU / pre-boot DMA lock posture.
    pub iommu: IommuPosture,
    /// Whether `elysian-eac` enforces read-only cmdline lock.
    pub eac_locked: bool,
    /// True when `ConOut` failed to acquire and menu fell back to GOP.
    pub conout_fallback: bool,
}

impl AttestationSummary {
    /// Formats a compact, deterministic ASCII attestation status line.
    #[must_use]
    pub fn format_line(&self) -> String {
        let tpm = if self.tpm2_pcr_banks != 0 {
            "TPM2:OK"
        } else {
            "TPM2:NO"
        };
        let mut line = format!(
            "{} | {} | {}",
            self.secure_boot.label(),
            tpm,
            self.iommu.label()
        );
        if self.eac_locked {
            line.push_str(" | EAC:RO");
        }
        if self.conout_fallback {
            line.push_str(" | GOP-FB");
        }
        line
    }
}

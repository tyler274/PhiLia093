//! Pure-safe `elysian-eac` UKI runtime profile enforcer and KARL handoff
//! consistency validator.

/// Audit warning bit: interactive command-line override requested.
pub const EAC_WARN_CMDLINE_OVERRIDE: u8 = 0x01;
/// Audit warning bit: UEFI Secure Boot is not enforcing.
pub const EAC_WARN_SECURE_BOOT: u8 = 0x02;
/// Audit warning bit: firmware TPM 2.0 reported no active PCR banks.
pub const EAC_WARN_TPM2_ABSENT: u8 = 0x04;
/// Audit warning bit: required TPM2 PCR mask is incomplete.
pub const EAC_WARN_PCR_MASK: u8 = 0x08;
/// Audit warning bit: pre-boot DMA locking is not active.
pub const EAC_WARN_DMA_UNLOCKED: u8 = 0x10;
/// Audit warning bit: KARL/FG-KASLR handoff slot is missing or partial.
pub const EAC_WARN_KARL_MISSING: u8 = 0x20;
/// Audit warning bit: signed driver blocklist missing or below minimum epoch.
pub const EAC_WARN_BLOCKLIST_EPOCH: u8 = 0x40;

/// Enforcement policy derived from `[security.eac]` and handoff configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EacRuntimePolicy {
    /// When `false` and `audit` is `false`, runtime checks are skipped.
    pub enabled: bool,
    /// When `true`, any unmet requirement fails closed with [`EacEnforcementError`].
    pub enforce: bool,
    /// Require active UEFI Secure Boot enforcement.
    pub require_secure_boot: bool,
    /// Require active TPM 2.0 and full coverage of `required_pcr_mask`.
    pub require_tpm_pcr_policy: bool,
    /// Required TPM2 PCR bitmask.
    pub required_pcr_mask: u32,
    /// Require active pre-boot DMA locking.
    pub require_dma_lock: bool,
    /// Require a populated KARL/FG-KASLR handoff slot (`karl_boot_gen != 0`).
    pub require_karl: bool,
    /// Minimum accepted signed `.vdb` driver blocklist anti-rollback epoch (`0` disables check).
    pub min_blocklist_epoch: u32,
}

/// Runtime observations captured before launching an `elysian-eac` UKI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EacRuntimeObservations {
    /// True when firmware Secure Boot is in User or Deployed enforcing mode.
    pub secure_boot_enforcing: bool,
    /// Active TPM 2.0 PCR bank bitmask (`0` when absent).
    pub tpm2_pcr_banks: u32,
    /// Observed PCR measurement bitmask.
    pub observed_pcr_mask: u32,
    /// True when pre-boot DMA locking is active.
    pub dma_locked: bool,
    /// Boot-generation counter from `PL093HND` bytes `48..52`.
    pub karl_boot_gen: u32,
    /// Truncated seed commitment from `PL093HND` bytes `52..60`.
    pub karl_seed_commitment: u64,
    /// True when a signed `.vdb` driver blocklist was verified and loaded.
    pub blocklist_loaded: bool,
    /// Anti-rollback epoch of the loaded driver blocklist.
    pub blocklist_epoch: u32,
    /// True if a caller requested a live kernel command-line override.
    pub cmdline_override_requested: bool,
}

/// Fail-closed rejection returned when an enforcing `elysian-eac` profile check fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EacEnforcementError {
    /// Live command-line override is forbidden under `elysian-eac`.
    CmdlineOverrideForbidden,
    /// UEFI Secure Boot is not enforcing.
    SecureBootNotEnforcing,
    /// TPM 2.0 is unavailable (no active PCR banks).
    Tpm2Unavailable,
    /// Observed PCR measurements omit one or more required PCR bits.
    PcrMaskIncomplete,
    /// Pre-boot DMA locking is required but inactive.
    DmaLockRequired,
    /// KARL/FG-KASLR handoff slot is missing when required.
    KarlHandoffRequired,
    /// KARL/FG-KASLR handoff slot is partially populated.
    KarlHandoffPartial,
    /// Driver blocklist is missing or below the minimum anti-rollback epoch.
    BlocklistEpochTooLow,
}

/// Result of evaluating an `elysian-eac` runtime policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EacEnforcementOutcome {
    /// Profile is disabled.
    Disabled,
    /// Audit mode completed with zero missing invariants.
    AuditPassed,
    /// Audit mode observed one or more missing invariants (`EAC_WARN_*` bitmask).
    AuditWarnings(u8),
    /// Enforcing mode verified every mandatory invariant.
    Enforced,
}

/// Validates the KARL/FG-KASLR handoff slot pair.
///
/// Returns `Ok(false)` when both fields are zero (unset), `Ok(true)` when both
/// are non-zero, and [`EacEnforcementError::KarlHandoffPartial`] otherwise.
pub const fn verify_karl_handoff_slot(
    boot_gen: u32,
    seed_commitment: u64,
) -> Result<bool, EacEnforcementError> {
    if (boot_gen == 0) != (seed_commitment == 0) {
        return Err(EacEnforcementError::KarlHandoffPartial);
    }
    Ok(boot_gen != 0)
}

/// Evaluates `elysian-eac` runtime policy invariants against observed boot state.
///
/// In `enforce` mode, the first violated invariant immediately fails closed with
/// [`EacEnforcementError`]. In audit mode, all violated invariants are reported
/// in the returned `EAC_WARN_*` bitmask.
pub fn evaluate_eac_runtime(
    policy: &EacRuntimePolicy,
    obs: &EacRuntimeObservations,
) -> Result<EacEnforcementOutcome, EacEnforcementError> {
    if !policy.enabled {
        return Ok(EacEnforcementOutcome::Disabled);
    }

    let karl_status = verify_karl_handoff_slot(obs.karl_boot_gen, obs.karl_seed_commitment);
    let mut warnings = 0u8;

    if obs.cmdline_override_requested {
        if policy.enforce {
            return Err(EacEnforcementError::CmdlineOverrideForbidden);
        }
        warnings |= EAC_WARN_CMDLINE_OVERRIDE;
    }

    if policy.require_secure_boot && !obs.secure_boot_enforcing {
        if policy.enforce {
            return Err(EacEnforcementError::SecureBootNotEnforcing);
        }
        warnings |= EAC_WARN_SECURE_BOOT;
    }

    if policy.require_tpm_pcr_policy {
        if obs.tpm2_pcr_banks == 0 {
            if policy.enforce {
                return Err(EacEnforcementError::Tpm2Unavailable);
            }
            warnings |= EAC_WARN_TPM2_ABSENT;
        } else if (obs.observed_pcr_mask & policy.required_pcr_mask) != policy.required_pcr_mask {
            if policy.enforce {
                return Err(EacEnforcementError::PcrMaskIncomplete);
            }
            warnings |= EAC_WARN_PCR_MASK;
        }
    }

    if policy.require_dma_lock && !obs.dma_locked {
        if policy.enforce {
            return Err(EacEnforcementError::DmaLockRequired);
        }
        warnings |= EAC_WARN_DMA_UNLOCKED;
    }

    match karl_status {
        Err(err) => {
            if policy.enforce {
                return Err(err);
            }
            warnings |= EAC_WARN_KARL_MISSING;
        }
        Ok(false) if policy.require_karl => {
            if policy.enforce {
                return Err(EacEnforcementError::KarlHandoffRequired);
            }
            warnings |= EAC_WARN_KARL_MISSING;
        }
        Ok(_) => {}
    }

    if policy.min_blocklist_epoch > 0
        && (!obs.blocklist_loaded || obs.blocklist_epoch < policy.min_blocklist_epoch)
    {
        if policy.enforce {
            return Err(EacEnforcementError::BlocklistEpochTooLow);
        }
        warnings |= EAC_WARN_BLOCKLIST_EPOCH;
    }

    if policy.enforce {
        Ok(EacEnforcementOutcome::Enforced)
    } else if warnings == 0 {
        Ok(EacEnforcementOutcome::AuditPassed)
    } else {
        Ok(EacEnforcementOutcome::AuditWarnings(warnings))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn strict_policy() -> EacRuntimePolicy {
        EacRuntimePolicy {
            enabled: true,
            enforce: true,
            require_secure_boot: true,
            require_tpm_pcr_policy: true,
            required_pcr_mask: 0x4895,
            require_dma_lock: true,
            require_karl: true,
            min_blocklist_epoch: 3,
        }
    }

    fn passing_obs() -> EacRuntimeObservations {
        EacRuntimeObservations {
            secure_boot_enforcing: true,
            tpm2_pcr_banks: 0x07,
            observed_pcr_mask: 0x4895,
            dma_locked: true,
            karl_boot_gen: 12,
            karl_seed_commitment: 0xdead_beef_cafe_babe,
            blocklist_loaded: true,
            blocklist_epoch: 3,
            cmdline_override_requested: false,
        }
    }

    #[test]
    fn disabled_policy_is_noop() {
        let policy = EacRuntimePolicy::default();
        assert_eq!(
            evaluate_eac_runtime(&policy, &EacRuntimeObservations::default()),
            Ok(EacEnforcementOutcome::Disabled)
        );
    }

    #[test]
    fn enforcing_policy_accepts_complete_posture_and_rejects_every_gap() {
        let policy = strict_policy();
        let obs = passing_obs();
        assert_eq!(
            evaluate_eac_runtime(&policy, &obs),
            Ok(EacEnforcementOutcome::Enforced)
        );

        let mut bad = obs;
        bad.cmdline_override_requested = true;
        assert_eq!(
            evaluate_eac_runtime(&policy, &bad),
            Err(EacEnforcementError::CmdlineOverrideForbidden)
        );

        let mut bad = obs;
        bad.secure_boot_enforcing = false;
        assert_eq!(
            evaluate_eac_runtime(&policy, &bad),
            Err(EacEnforcementError::SecureBootNotEnforcing)
        );

        let mut bad = obs;
        bad.tpm2_pcr_banks = 0;
        assert_eq!(
            evaluate_eac_runtime(&policy, &bad),
            Err(EacEnforcementError::Tpm2Unavailable)
        );

        let mut bad = obs;
        bad.observed_pcr_mask &= !0x0080;
        assert_eq!(
            evaluate_eac_runtime(&policy, &bad),
            Err(EacEnforcementError::PcrMaskIncomplete)
        );

        let mut bad = obs;
        bad.dma_locked = false;
        assert_eq!(
            evaluate_eac_runtime(&policy, &bad),
            Err(EacEnforcementError::DmaLockRequired)
        );

        let mut bad = obs;
        bad.karl_boot_gen = 0;
        bad.karl_seed_commitment = 0;
        assert_eq!(
            evaluate_eac_runtime(&policy, &bad),
            Err(EacEnforcementError::KarlHandoffRequired)
        );

        let mut bad = obs;
        bad.karl_seed_commitment = 0;
        assert_eq!(
            evaluate_eac_runtime(&policy, &bad),
            Err(EacEnforcementError::KarlHandoffPartial)
        );

        let mut bad = obs;
        bad.blocklist_epoch = 2;
        assert_eq!(
            evaluate_eac_runtime(&policy, &bad),
            Err(EacEnforcementError::BlocklistEpochTooLow)
        );
    }

    #[test]
    fn audit_mode_reports_bitmask_without_failing() {
        let mut policy = strict_policy();
        policy.enforce = false;
        assert_eq!(
            evaluate_eac_runtime(&policy, &passing_obs()),
            Ok(EacEnforcementOutcome::AuditPassed)
        );
        let obs = EacRuntimeObservations::default();
        assert_eq!(
            evaluate_eac_runtime(&policy, &obs),
            Ok(EacEnforcementOutcome::AuditWarnings(
                EAC_WARN_SECURE_BOOT
                    | EAC_WARN_TPM2_ABSENT
                    | EAC_WARN_DMA_UNLOCKED
                    | EAC_WARN_KARL_MISSING
                    | EAC_WARN_BLOCKLIST_EPOCH
            ))
        );
    }
}

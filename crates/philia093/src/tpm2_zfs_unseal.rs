//! Pure-safe, zero-dependency TPM 2.0 PCR 0..=7 measured-boot ZFS key-unseal policy contract.
//!
//! Models the pre-boot `TPM2_PolicyPCR` authorization check required before unsealing an
//! encrypted ZFS root-pool key (`DAB-169`, `DAB-3498`, `DAB-3764`). Every failure path fails
//! closed so missing TPM 2.0 hardware, absent SHA-256 banks, non-enforcing Secure Boot when
//! PCR 7 is bound, incomplete measurements, zeroed policy digests, or digest mismatches all
//! reject key unsealing.

use crate::SecureBootMode;

/// UEFI TCG2 bitmap flag identifying an active SHA-256 PCR bank (`EFI_TCG2_BOOT_HASH_ALG_SHA256`).
pub const EFI_TCG2_BOOT_HASH_ALG_SHA256: u32 = 0x0000_0002;

/// Lowest static SRTM PCR index covered by the ZFS key-unseal policy contract.
pub const ZFS_UNSEAL_PCR_MIN_INDEX: u8 = 0;

/// Highest static SRTM PCR index covered by the ZFS key-unseal policy contract.
pub const ZFS_UNSEAL_PCR_MAX_INDEX: u8 = 7;

/// Bitmask covering static SRTM PCRs 0 through 7 inclusive (`0x0000_00ff`).
pub const ZFS_UNSEAL_PCR_MASK_0_TO_7: u32 = 0x0000_00ff;

/// Bitmask bit representing PCR 7 (UEFI Secure Boot policy and signature databases).
pub const ZFS_UNSEAL_PCR_7_BIT: u32 = 1u32 << 7;

/// Byte length of a SHA-256 TPM 2.0 policy digest.
pub const ZFS_UNSEAL_DIGEST_LEN: usize = 32;

/// Failure reason returned when a TPM 2.0 ZFS key-unseal policy check fails closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ZfsUnsealError {
    /// No active TPM 2.0 PCR banks were reported by firmware.
    TpmAbsent,
    /// TPM 2.0 is present, but the required SHA-256 PCR bank is inactive.
    MissingSha256Bank,
    /// Policy PCR mask is empty or references PCR indices outside `0..=7`.
    InvalidPcrMask,
    /// One or more required PCRs were not measured in the observed boot state.
    IncompletePcrMeasurement,
    /// PCR 7 is bound by policy, but UEFI Secure Boot is not in an enforcing mode.
    SecureBootNotEnforcing,
    /// Expected sealed policy digest is all zeros (unprovisioned or invalid policy).
    ZeroPolicyDigest,
    /// Observed `TPM2_PolicyPCR` digest did not match the expected sealed policy digest.
    PolicyDigestMismatch,
}

/// Sealed TPM 2.0 `TPM2_PolicyPCR` authorization policy for an encrypted ZFS root pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tpm2ZfsUnsealPolicy {
    /// Non-empty subset of [`ZFS_UNSEAL_PCR_MASK_0_TO_7`] required for unseal.
    pub required_pcr_mask: u32,
    /// Expected non-zero SHA-256 `TPM2_PolicyPCR` digest bound to `required_pcr_mask`.
    pub expected_policy_sha256: [u8; ZFS_UNSEAL_DIGEST_LEN],
}

/// Pre-boot firmware and TPM 2.0 state observed when evaluating a [`Tpm2ZfsUnsealPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tpm2ZfsObservation {
    /// Effective UEFI Secure Boot posture reported by firmware.
    pub secure_boot: SecureBootMode,
    /// Active PCR bank bitmap (`EFI_TCG2_BOOT_HASH_ALG_*`, `0` if TPM 2.0 is absent).
    pub active_pcr_banks: u32,
    /// Bitmask of PCRs successfully read and measured during this boot.
    pub observed_pcr_mask: u32,
    /// SHA-256 `TPM2_PolicyPCR` digest computed from the observed PCR values.
    pub computed_policy_sha256: [u8; ZFS_UNSEAL_DIGEST_LEN],
}

/// Returns `true` when both 32-byte SHA-256 digests are equal without early exit.
#[must_use]
pub const fn ct_eq_digest(
    a: &[u8; ZFS_UNSEAL_DIGEST_LEN],
    b: &[u8; ZFS_UNSEAL_DIGEST_LEN],
) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < ZFS_UNSEAL_DIGEST_LEN {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Returns `true` when all 32 bytes of `digest` are zero without early exit.
#[must_use]
pub const fn is_zero_digest(digest: &[u8; ZFS_UNSEAL_DIGEST_LEN]) -> bool {
    let mut acc = 0u8;
    let mut i = 0usize;
    while i < ZFS_UNSEAL_DIGEST_LEN {
        acc |= digest[i];
        i += 1;
    }
    acc == 0
}

impl Tpm2ZfsUnsealPolicy {
    /// Constructs a policy binding `expected_policy_sha256` to `required_pcr_mask`.
    #[must_use]
    pub const fn new(
        required_pcr_mask: u32,
        expected_policy_sha256: [u8; ZFS_UNSEAL_DIGEST_LEN],
    ) -> Self {
        Self {
            required_pcr_mask,
            expected_policy_sha256,
        }
    }

    /// Constructs the default policy covering all static SRTM PCRs `0..=7`.
    #[must_use]
    pub const fn default_pcr0_to_7(expected_policy_sha256: [u8; ZFS_UNSEAL_DIGEST_LEN]) -> Self {
        Self::new(ZFS_UNSEAL_PCR_MASK_0_TO_7, expected_policy_sha256)
    }

    /// Validates that the policy itself is well-formed before evaluating observations.
    ///
    /// # Errors
    ///
    /// Returns [`ZfsUnsealError::InvalidPcrMask`] if `required_pcr_mask` is zero or sets any bit
    /// outside [`ZFS_UNSEAL_PCR_MASK_0_TO_7`], and [`ZfsUnsealError::ZeroPolicyDigest`] if
    /// `expected_policy_sha256` is all zeros.
    pub const fn validate(&self) -> Result<(), ZfsUnsealError> {
        if self.required_pcr_mask == 0
            || (self.required_pcr_mask & !ZFS_UNSEAL_PCR_MASK_0_TO_7) != 0
        {
            return Err(ZfsUnsealError::InvalidPcrMask);
        }
        if is_zero_digest(&self.expected_policy_sha256) {
            return Err(ZfsUnsealError::ZeroPolicyDigest);
        }
        Ok(())
    }

    /// Evaluates whether `observation` satisfies all fail-closed invariants required to unseal.
    ///
    /// # Errors
    ///
    /// Returns a specific [`ZfsUnsealError`] whenever the policy is invalid, TPM 2.0 or its
    /// SHA-256 bank is unavailable, PCR 7 is bound without enforcing Secure Boot, any required
    /// PCR measurement is missing, or the computed policy digest differs from the expected one.
    pub const fn evaluate(&self, observation: &Tpm2ZfsObservation) -> Result<(), ZfsUnsealError> {
        if let Err(err) = self.validate() {
            return Err(err);
        }
        if observation.active_pcr_banks == 0 {
            return Err(ZfsUnsealError::TpmAbsent);
        }
        if (observation.active_pcr_banks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0 {
            return Err(ZfsUnsealError::MissingSha256Bank);
        }
        if (self.required_pcr_mask & ZFS_UNSEAL_PCR_7_BIT) != 0
            && !observation.secure_boot.is_enforcing()
        {
            return Err(ZfsUnsealError::SecureBootNotEnforcing);
        }
        if (observation.observed_pcr_mask & self.required_pcr_mask) != self.required_pcr_mask {
            return Err(ZfsUnsealError::IncompletePcrMeasurement);
        }
        if !ct_eq_digest(
            &self.expected_policy_sha256,
            &observation.computed_policy_sha256,
        ) {
            return Err(ZfsUnsealError::PolicyDigestMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte: u8) -> [u8; ZFS_UNSEAL_DIGEST_LEN] {
        [byte; ZFS_UNSEAL_DIGEST_LEN]
    }

    fn sample_observation(digest: [u8; ZFS_UNSEAL_DIGEST_LEN]) -> Tpm2ZfsObservation {
        Tpm2ZfsObservation {
            secure_boot: SecureBootMode::DeployedEnforcing,
            active_pcr_banks: EFI_TCG2_BOOT_HASH_ALG_SHA256,
            observed_pcr_mask: ZFS_UNSEAL_PCR_MASK_0_TO_7,
            computed_policy_sha256: digest,
        }
    }

    #[test]
    fn accepts_valid_pcr0_to_7_user_and_deployed_enforcing() {
        let digest = sample_digest(0x5a);
        let policy = Tpm2ZfsUnsealPolicy::default_pcr0_to_7(digest);
        assert_eq!(policy.evaluate(&sample_observation(digest)), Ok(()));

        let mut user_obs = sample_observation(digest);
        user_obs.secure_boot = SecureBootMode::UserEnforcing;
        user_obs.active_pcr_banks = EFI_TCG2_BOOT_HASH_ALG_SHA256 | 0x0000_0004;
        user_obs.observed_pcr_mask = ZFS_UNSEAL_PCR_MASK_0_TO_7 | (1u32 << 11);
        assert_eq!(policy.evaluate(&user_obs), Ok(()));
    }

    #[test]
    fn rejects_invalid_and_out_of_range_pcr_masks() {
        let digest = sample_digest(0x11);
        let obs = sample_observation(digest);

        for bad_mask in [
            0u32,
            1u32 << 8,
            1u32 << 16,
            ZFS_UNSEAL_PCR_MASK_0_TO_7 | (1u32 << 17),
        ] {
            let policy = Tpm2ZfsUnsealPolicy::new(bad_mask, digest);
            assert_eq!(policy.validate(), Err(ZfsUnsealError::InvalidPcrMask));
            assert_eq!(policy.evaluate(&obs), Err(ZfsUnsealError::InvalidPcrMask));
        }
    }

    #[test]
    fn rejects_zero_expected_policy_digest() {
        let policy = Tpm2ZfsUnsealPolicy::default_pcr0_to_7([0u8; ZFS_UNSEAL_DIGEST_LEN]);
        let obs = sample_observation([0u8; ZFS_UNSEAL_DIGEST_LEN]);
        assert_eq!(policy.validate(), Err(ZfsUnsealError::ZeroPolicyDigest));
        assert_eq!(policy.evaluate(&obs), Err(ZfsUnsealError::ZeroPolicyDigest));
    }

    #[test]
    fn rejects_absent_tpm_and_missing_sha256_bank() {
        let digest = sample_digest(0x22);
        let policy = Tpm2ZfsUnsealPolicy::default_pcr0_to_7(digest);

        let mut no_tpm = sample_observation(digest);
        no_tpm.active_pcr_banks = 0;
        assert_eq!(policy.evaluate(&no_tpm), Err(ZfsUnsealError::TpmAbsent));

        let mut sha1_only = sample_observation(digest);
        sha1_only.active_pcr_banks = 0x0000_0001;
        assert_eq!(
            policy.evaluate(&sha1_only),
            Err(ZfsUnsealError::MissingSha256Bank)
        );
    }

    #[test]
    fn enforces_secure_boot_only_when_pcr7_is_required() {
        let digest = sample_digest(0x33);
        let policy_with_pcr7 = Tpm2ZfsUnsealPolicy::default_pcr0_to_7(digest);
        let policy_without_pcr7 = Tpm2ZfsUnsealPolicy::new(0x0000_007f, digest);

        for mode in [
            SecureBootMode::Disabled,
            SecureBootMode::Setup,
            SecureBootMode::Audit,
        ] {
            let mut obs = sample_observation(digest);
            obs.secure_boot = mode;
            assert_eq!(
                policy_with_pcr7.evaluate(&obs),
                Err(ZfsUnsealError::SecureBootNotEnforcing)
            );
            assert_eq!(policy_without_pcr7.evaluate(&obs), Ok(()));
        }
    }

    #[test]
    fn rejects_incomplete_pcr_measurement_mask() {
        let digest = sample_digest(0x44);
        let policy = Tpm2ZfsUnsealPolicy::default_pcr0_to_7(digest);

        for bit in ZFS_UNSEAL_PCR_MIN_INDEX..=ZFS_UNSEAL_PCR_MAX_INDEX {
            let mut obs = sample_observation(digest);
            obs.observed_pcr_mask = ZFS_UNSEAL_PCR_MASK_0_TO_7 & !(1u32 << bit);
            assert_eq!(
                policy.evaluate(&obs),
                Err(ZfsUnsealError::IncompletePcrMeasurement)
            );
        }
    }

    #[test]
    fn rejects_single_bit_policy_digest_mismatch() {
        let digest = sample_digest(0x7e);
        let policy = Tpm2ZfsUnsealPolicy::default_pcr0_to_7(digest);

        let mut bad = digest;
        bad[ZFS_UNSEAL_DIGEST_LEN - 1] ^= 0x01;
        assert_eq!(
            policy.evaluate(&sample_observation(bad)),
            Err(ZfsUnsealError::PolicyDigestMismatch)
        );
    }

    #[test]
    fn digest_helpers_cover_zero_and_boundary_bytes() {
        let zero = [0u8; ZFS_UNSEAL_DIGEST_LEN];
        let mut last_bit = zero;
        last_bit[ZFS_UNSEAL_DIGEST_LEN - 1] = 1;
        assert!(is_zero_digest(&zero));
        assert!(!is_zero_digest(&last_bit));
        assert!(ct_eq_digest(&zero, &zero));
        assert!(!ct_eq_digest(&zero, &last_bit));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_secure_boot_mode() -> SecureBootMode {
        match kani::any::<u8>() % 5 {
            0 => SecureBootMode::Disabled,
            1 => SecureBootMode::Setup,
            2 => SecureBootMode::Audit,
            3 => SecureBootMode::UserEnforcing,
            _ => SecureBootMode::DeployedEnforcing,
        }
    }

    #[kani::proof]
    fn kani_evaluate_ok_implies_all_security_invariants() {
        let required_pcr_mask: u32 = kani::any();
        let active_pcr_banks: u32 = kani::any();
        let observed_pcr_mask: u32 = kani::any();
        let secure_boot = any_secure_boot_mode();
        let exp_head: u8 = kani::any();
        let exp_tail: u8 = kani::any();
        let obs_head: u8 = kani::any();
        let obs_tail: u8 = kani::any();

        let mut expected = [0u8; ZFS_UNSEAL_DIGEST_LEN];
        expected[0] = exp_head;
        expected[ZFS_UNSEAL_DIGEST_LEN - 1] = exp_tail;
        let mut computed = [0u8; ZFS_UNSEAL_DIGEST_LEN];
        computed[0] = obs_head;
        computed[ZFS_UNSEAL_DIGEST_LEN - 1] = obs_tail;

        let policy = Tpm2ZfsUnsealPolicy::new(required_pcr_mask, expected);
        let obs = Tpm2ZfsObservation {
            secure_boot,
            active_pcr_banks,
            observed_pcr_mask,
            computed_policy_sha256: computed,
        };

        if policy.evaluate(&obs).is_ok() {
            assert!(required_pcr_mask != 0);
            assert!((required_pcr_mask & !ZFS_UNSEAL_PCR_MASK_0_TO_7) == 0);
            assert!(exp_head != 0 || exp_tail != 0);
            assert!(active_pcr_banks != 0);
            assert!((active_pcr_banks & EFI_TCG2_BOOT_HASH_ALG_SHA256) != 0);
            if (required_pcr_mask & ZFS_UNSEAL_PCR_7_BIT) != 0 {
                assert!(secure_boot.is_enforcing());
            }
            assert!((observed_pcr_mask & required_pcr_mask) == required_pcr_mask);
            assert!(exp_head == obs_head && exp_tail == obs_tail);
        }
    }

    #[kani::proof]
    fn kani_pcr_mask_outside_0_to_7_always_rejected() {
        let required_pcr_mask: u32 = kani::any();
        let policy = Tpm2ZfsUnsealPolicy::new(required_pcr_mask, [1u8; ZFS_UNSEAL_DIGEST_LEN]);
        if required_pcr_mask == 0 || (required_pcr_mask & !ZFS_UNSEAL_PCR_MASK_0_TO_7) != 0 {
            assert_eq!(policy.validate(), Err(ZfsUnsealError::InvalidPcrMask));
        }
    }

    #[kani::proof]
    fn kani_missing_sha256_or_absent_tpm_always_rejected() {
        let active_pcr_banks: u32 = kani::any();
        let policy = Tpm2ZfsUnsealPolicy::default_pcr0_to_7([9u8; ZFS_UNSEAL_DIGEST_LEN]);
        let obs = Tpm2ZfsObservation {
            secure_boot: SecureBootMode::DeployedEnforcing,
            active_pcr_banks,
            observed_pcr_mask: ZFS_UNSEAL_PCR_MASK_0_TO_7,
            computed_policy_sha256: [9u8; ZFS_UNSEAL_DIGEST_LEN],
        };
        if active_pcr_banks == 0 {
            assert_eq!(policy.evaluate(&obs), Err(ZfsUnsealError::TpmAbsent));
        } else if (active_pcr_banks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0 {
            assert_eq!(
                policy.evaluate(&obs),
                Err(ZfsUnsealError::MissingSha256Bank)
            );
        }
    }
}

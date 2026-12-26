//! Pure-safe, zero-dependency FPGA bitstream trust-anchor and TPM2 measurement
//! handoff table (`PL093FPG`) passed from `PhiLia093` to downstream kernels.
//!
//! Fixed-size 128-byte binary layout verified with IEEE CRC-32 (`crate::crc32_ieee`),
//! mirroring `ELYSFPGA` envelopes consumed by `elysia-fpga-mgr`.

use crate::crc32_ieee;

/// Magic identifier tagging a serialized [`FpgaTrustAnchorHandoff`] header (`"PL093FPG"`).
pub const FPGA_HANDOFF_MAGIC: [u8; 8] = *b"PL093FPG";

/// Current schema version of [`FpgaTrustAnchorHandoff`].
pub const FPGA_HANDOFF_SCHEMA_VERSION: u16 = 1;

/// Canonical UUID string for the PhiLia093 FPGA trust-anchor UEFI Configuration Table entry.
pub const PHILIA_FPGA_TRUST_GUID_STR: &str = "7f4c9a21-8b3e-4d5a-9e1f-2c6b8a4d0e73";

/// UEFI mixed-endian byte representation (`EFI_GUID`) of [`PHILIA_FPGA_TRUST_GUID_STR`].
pub const PHILIA_FPGA_TRUST_GUID_BYTES: [u8; 16] = [
    0x21, 0x9a, 0x4c, 0x7f, 0x3e, 0x8b, 0x5a, 0x4d, 0x9e, 0x1f, 0x2c, 0x6b, 0x8a, 0x4d, 0x0e, 0x73,
];

/// Exact byte length of the serialized v1 [`FpgaTrustAnchorHandoff`] wire table.
pub const FPGA_HANDOFF_BINARY_LEN: usize = 128;

/// Byte length of an Ed25519 public key.
pub const FPGA_PUBKEY_LEN: usize = 32;

/// Byte length of a SHA-384 digest.
pub const FPGA_SHA384_LEN: usize = 48;

/// Maximum valid TPM2 PCR index (`0..=23`).
pub const FPGA_MAX_PCR_INDEX: u32 = 23;

/// Default TPM2 PCR index used for FPGA bitstream measurements.
pub const FPGA_DEFAULT_PCR_INDEX: u32 = 16;

/// Wire flag: Partial Reconfiguration (DFX/PR) bitstreams are permitted under policy.
pub const FPGA_FLAG_ALLOW_PARTIAL_RECONFIG: u16 = 0x0001;
/// Wire flag: Pre-boot bitstream digest was extended into TPM2 PCR `pcr_index`.
pub const FPGA_FLAG_TPM2_MEASURED: u16 = 0x0002;
/// Wire flag: Pre-boot IOMMU DMA isolation for FPGA PR regions is locked.
pub const FPGA_FLAG_IOMMU_PR_LOCKED: u16 = 0x0004;
/// Mask of all defined wire flag bits in schema v1.
pub const FPGA_FLAGS_KNOWN_MASK: u16 = 0x0007;

/// Validation and decode errors for [`FpgaTrustAnchorHandoff`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpgaHandoffError {
    /// Input slice length did not equal [`FPGA_HANDOFF_BINARY_LEN`].
    BadLength,
    /// Magic bytes did not match [`FPGA_HANDOFF_MAGIC`].
    BadMagic,
    /// Schema version was not [`FPGA_HANDOFF_SCHEMA_VERSION`].
    UnsupportedSchema,
    /// Unknown flag bits were set outside [`FPGA_FLAGS_KNOWN_MASK`].
    InvalidFlags,
    /// TPM2 PCR index exceeded [`FPGA_MAX_PCR_INDEX`].
    InvalidPcrIndex,
    /// Ed25519 trust-anchor public key was all zeros.
    ZeroPubkey,
    /// Reserved bytes (`104..124`) were not all zero in schema v1.
    NonZeroReserved,
    /// IEEE CRC-32 trailer mismatch.
    BadChecksum,
    /// Candidate bitstream epoch was strictly lower than the monotonic floor.
    RollbackRejected,
    /// Observed bitstream SHA-384 digest did not match the handoff measurement.
    DigestMismatch,
}

/// Fixed-size 128-byte FPGA trust-anchor and TPM2 measurement handoff descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpgaTrustAnchorHandoff {
    /// Policy and pre-boot attestation flags (`FPGA_FLAG_*`).
    pub flags: u16,
    /// TPM2 PCR index bound to FPGA bitstream measurement (`0..=23`).
    pub pcr_index: u32,
    /// Monotonic minimum accepted bitstream anti-rollback epoch.
    pub min_anti_rollback_epoch: u64,
    /// Pinned Ed25519 trust-anchor public key (non-zero).
    pub trust_anchor_pubkey: [u8; FPGA_PUBKEY_LEN],
    /// Pre-boot measured or expected bitstream SHA-384 digest.
    pub bitstream_sha384: [u8; FPGA_SHA384_LEN],
}

impl FpgaTrustAnchorHandoff {
    /// Constructs a new handoff table targeting [`FPGA_DEFAULT_PCR_INDEX`].
    #[must_use]
    pub const fn new(
        trust_anchor_pubkey: [u8; FPGA_PUBKEY_LEN],
        min_anti_rollback_epoch: u64,
        bitstream_sha384: [u8; FPGA_SHA384_LEN],
    ) -> Self {
        Self {
            flags: 0,
            pcr_index: FPGA_DEFAULT_PCR_INDEX,
            min_anti_rollback_epoch,
            trust_anchor_pubkey,
            bitstream_sha384,
        }
    }

    /// Validates all structural and policy invariants before encoding or kernel consumption.
    pub const fn validate(&self) -> Result<(), FpgaHandoffError> {
        if self.flags & !FPGA_FLAGS_KNOWN_MASK != 0 {
            return Err(FpgaHandoffError::InvalidFlags);
        }
        if self.pcr_index > FPGA_MAX_PCR_INDEX {
            return Err(FpgaHandoffError::InvalidPcrIndex);
        }
        if is_all_zero_32(&self.trust_anchor_pubkey) {
            return Err(FpgaHandoffError::ZeroPubkey);
        }
        Ok(())
    }

    /// Returns `true` if `candidate_epoch` satisfies the monotonic anti-rollback floor.
    #[must_use]
    pub const fn can_accept_epoch(&self, candidate_epoch: u64) -> bool {
        candidate_epoch >= self.min_anti_rollback_epoch
    }

    /// Enforces monotonic anti-rollback floor check against `candidate_epoch`.
    pub const fn check_epoch(&self, candidate_epoch: u64) -> Result<(), FpgaHandoffError> {
        if self.can_accept_epoch(candidate_epoch) {
            Ok(())
        } else {
            Err(FpgaHandoffError::RollbackRejected)
        }
    }

    /// Advances the anti-rollback floor monotonically when `new_epoch >= current`.
    pub fn advance_epoch(&mut self, new_epoch: u64) -> Result<(), FpgaHandoffError> {
        self.check_epoch(new_epoch)?;
        self.min_anti_rollback_epoch = new_epoch;
        Ok(())
    }

    /// Verifies `observed_sha384` against `self.bitstream_sha384` in constant time.
    pub const fn verify_measured_digest(
        &self,
        observed_sha384: &[u8; FPGA_SHA384_LEN],
    ) -> Result<(), FpgaHandoffError> {
        if ct_eq_48(&self.bitstream_sha384, observed_sha384) {
            Ok(())
        } else {
            Err(FpgaHandoffError::DigestMismatch)
        }
    }

    /// Encodes the validated descriptor into its canonical 128-byte wire format.
    pub fn to_bytes(&self) -> Result<[u8; FPGA_HANDOFF_BINARY_LEN], FpgaHandoffError> {
        self.validate()?;
        let mut out = [0u8; FPGA_HANDOFF_BINARY_LEN];
        out[0..8].copy_from_slice(&FPGA_HANDOFF_MAGIC);
        out[8..10].copy_from_slice(&FPGA_HANDOFF_SCHEMA_VERSION.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.pcr_index.to_le_bytes());
        out[16..24].copy_from_slice(&self.min_anti_rollback_epoch.to_le_bytes());
        out[24..56].copy_from_slice(&self.trust_anchor_pubkey);
        out[56..104].copy_from_slice(&self.bitstream_sha384);
        // out[104..124] stays zero (reserved in v1).
        let crc = crc32_ieee(&out[0..124]);
        out[124..128].copy_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Decodes and strictly validates a 128-byte wire table.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FpgaHandoffError> {
        if bytes.len() != FPGA_HANDOFF_BINARY_LEN {
            return Err(FpgaHandoffError::BadLength);
        }
        if bytes[0..8] != FPGA_HANDOFF_MAGIC {
            return Err(FpgaHandoffError::BadMagic);
        }
        let schema = u16::from_le_bytes([bytes[8], bytes[9]]);
        if schema != FPGA_HANDOFF_SCHEMA_VERSION {
            return Err(FpgaHandoffError::UnsupportedSchema);
        }
        let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
        let pcr_index = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let min_anti_rollback_epoch = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let mut trust_anchor_pubkey = [0u8; FPGA_PUBKEY_LEN];
        trust_anchor_pubkey.copy_from_slice(&bytes[24..56]);
        let mut bitstream_sha384 = [0u8; FPGA_SHA384_LEN];
        bitstream_sha384.copy_from_slice(&bytes[56..104]);
        if !is_all_zero_20(&bytes[104..124]) {
            return Err(FpgaHandoffError::NonZeroReserved);
        }
        let stored_crc = u32::from_le_bytes([bytes[124], bytes[125], bytes[126], bytes[127]]);
        let expected_crc = crc32_ieee(&bytes[0..124]);
        if stored_crc != expected_crc {
            return Err(FpgaHandoffError::BadChecksum);
        }
        let parsed = Self {
            flags,
            pcr_index,
            min_anti_rollback_epoch,
            trust_anchor_pubkey,
            bitstream_sha384,
        };
        parsed.validate()?;
        Ok(parsed)
    }
}

const fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    let mut i = 0;
    while i < 32 {
        acc |= bytes[i];
        i += 1;
    }
    acc == 0
}

const fn is_all_zero_20(bytes: &[u8]) -> bool {
    if bytes.len() != 20 {
        return false;
    }
    let mut acc = 0u8;
    let mut i = 0;
    while i < 20 {
        acc |= bytes[i];
        i += 1;
    }
    acc == 0
}

const fn ct_eq_48(a: &[u8; 48], b: &[u8; 48]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 48 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_handoff() -> FpgaTrustAnchorHandoff {
        let mut h = FpgaTrustAnchorHandoff::new([0x11; 32], 7, [0x42; 48]);
        h.flags =
            FPGA_FLAG_ALLOW_PARTIAL_RECONFIG | FPGA_FLAG_TPM2_MEASURED | FPGA_FLAG_IOMMU_PR_LOCKED;
        h
    }

    #[test]
    fn roundtrip_and_crc_tamper_rejection() {
        let h = sample_handoff();
        let mut wire = h.to_bytes().unwrap();
        assert_eq!(wire.len(), FPGA_HANDOFF_BINARY_LEN);
        assert_eq!(FpgaTrustAnchorHandoff::from_bytes(&wire).unwrap(), h);

        wire[20] ^= 0x01;
        assert_eq!(
            FpgaTrustAnchorHandoff::from_bytes(&wire),
            Err(FpgaHandoffError::BadChecksum)
        );
    }

    #[test]
    fn rejects_invalid_fields_and_reserved() {
        let mut h = sample_handoff();
        h.flags = 0x0008;
        assert_eq!(h.to_bytes(), Err(FpgaHandoffError::InvalidFlags));

        let mut h = sample_handoff();
        h.pcr_index = 24;
        assert_eq!(h.to_bytes(), Err(FpgaHandoffError::InvalidPcrIndex));

        let mut h = sample_handoff();
        h.trust_anchor_pubkey = [0u8; 32];
        assert_eq!(h.to_bytes(), Err(FpgaHandoffError::ZeroPubkey));

        let mut wire = sample_handoff().to_bytes().unwrap();
        wire[104] = 1;
        let crc = crc32_ieee(&wire[0..124]);
        wire[124..128].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            FpgaTrustAnchorHandoff::from_bytes(&wire),
            Err(FpgaHandoffError::NonZeroReserved)
        );
    }

    #[test]
    fn enforces_epoch_monotonicity_and_digest_binding() {
        let mut h = sample_handoff();
        assert_eq!(h.check_epoch(6), Err(FpgaHandoffError::RollbackRejected));
        assert_eq!(h.check_epoch(7), Ok(()));
        assert_eq!(h.advance_epoch(10), Ok(()));
        assert_eq!(h.advance_epoch(9), Err(FpgaHandoffError::RollbackRejected));
        assert_eq!(h.min_anti_rollback_epoch, 10);

        assert_eq!(h.verify_measured_digest(&[0x42; 48]), Ok(()));
        let mut bad = [0x42; 48];
        bad[47] ^= 0x80;
        assert_eq!(
            h.verify_measured_digest(&bad),
            Err(FpgaHandoffError::DigestMismatch)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fpga_handoff_validate_invariants() {
        let flags: u16 = kani::any();
        let pcr_index: u32 = kani::any();
        let epoch: u64 = kani::any();
        let pubkey_first: u8 = kani::any();
        let mut pubkey = [0u8; 32];
        pubkey[0] = pubkey_first;

        let h = FpgaTrustAnchorHandoff {
            flags,
            pcr_index,
            min_anti_rollback_epoch: epoch,
            trust_anchor_pubkey: pubkey,
            bitstream_sha384: [0u8; 48],
        };
        if h.validate().is_ok() {
            assert!(flags & !FPGA_FLAGS_KNOWN_MASK == 0);
            assert!(pcr_index <= FPGA_MAX_PCR_INDEX);
            assert!(pubkey_first != 0);
        }
    }

    #[kani::proof]
    fn kani_fpga_handoff_epoch_monotonic() {
        let floor: u64 = kani::any();
        let candidate: u64 = kani::any();
        let mut h = FpgaTrustAnchorHandoff::new([1u8; 32], floor, [2u8; 48]);
        let before = h.min_anti_rollback_epoch;
        match h.advance_epoch(candidate) {
            Ok(()) => {
                assert!(candidate >= before);
                assert!(h.min_anti_rollback_epoch >= before);
            }
            Err(err) => {
                assert_eq!(err, FpgaHandoffError::RollbackRejected);
                assert!(candidate < before);
                assert_eq!(h.min_anti_rollback_epoch, before);
            }
        }
    }
}

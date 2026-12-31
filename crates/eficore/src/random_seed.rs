//! Cryptographic `EFI_RNG_PROTOCOL` random seed handoff via
//! `LINUX_EFI_RANDOM_SEED_TABLE_GUID` with fail-closed entropy validation and
//! drop-zeroized temporary buffers.
//!
//! Layout follows Linux `include/linux/efi.h` (`struct linux_efi_random_seed`):
//! a 4-byte little-endian `size` field followed by `size` raw entropy bytes.
//!
//! Pure validation, layout encoding, and RAII zeroization logic live in this
//! module under `#![forbid(unsafe_code)]` (inherited from `eficore`). All
//! firmware calls are isolated to `uefi_impl` under `#[cfg(target_os = "uefi")]`.

use core::sync::atomic::{Ordering, compiler_fence};

pub use philia093::rng::{
    EFI_RANDOM_SEED_SIZE, LINUX_EFI_RANDOM_SEED_TABLE_GUID_BYTES,
    LINUX_EFI_RANDOM_SEED_TABLE_GUID_STR, MAX_PREV_RANDOM_SEED_SIZE, MAX_RANDOM_SEED_TABLE_LEN,
    encode_linux_efi_random_seed, parse_prev_random_seed_len, zeroize_slice,
};

/// Minimum accepted fresh entropy sample size in bytes.
pub const MIN_RANDOM_SEED_BYTES: usize = EFI_RANDOM_SEED_SIZE;

/// Chunk width used to detect stuck/repeating firmware RNG words.
pub const STUCK_WORD_BYTES: usize = 8;

/// Minimum distinct byte values required across a fresh seed sample.
///
/// A healthy 32-byte CSPRNG sample yields ~29-31 distinct bytes; requiring at
/// least 4 catches stuck patterns, low-rate counters, and degenerate buffers
/// while keeping false-rejection probability below 10^-48.
pub const MIN_DISTINCT_BYTES: usize = 4;

/// Validation or encoding failure returned when rejecting a random seed handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedError {
    /// Fresh sample shorter than [`MIN_RANDOM_SEED_BYTES`].
    Undersized {
        /// Observed sample length in bytes.
        len: usize,
        /// Minimum required length in bytes.
        min: usize,
    },
    /// Fresh sample longer than [`EFI_RANDOM_SEED_SIZE`].
    Oversized {
        /// Observed sample length in bytes.
        len: usize,
        /// Maximum permitted length in bytes.
        max: usize,
    },
    /// Fresh sample contained only zero bytes.
    AllZero,
    /// Fresh sample repeated a single byte value across the entire buffer.
    UniformByte,
    /// Every aligned [`STUCK_WORD_BYTES`] chunk matched the leading chunk.
    RepeatedWord,
    /// Fresh sample had fewer than [`MIN_DISTINCT_BYTES`] distinct byte values.
    LowDiversity {
        /// Observed distinct byte count.
        distinct: usize,
        /// Minimum required distinct byte count.
        min: usize,
    },
    /// Prior-stage seed exceeded [`MAX_PREV_RANDOM_SEED_SIZE`].
    PriorTooLarge {
        /// Observed prior-stage seed length in bytes.
        len: usize,
        /// Maximum permitted prior-stage seed length in bytes.
        max: usize,
    },
    /// Fresh sample duplicated the leading bytes of the prior-stage seed.
    MatchesPriorPrefix,
    /// Wire encoding into `struct linux_efi_random_seed` failed.
    EncodingFailed,
}

/// Fixed-size secret buffer that zeroizes itself on [`Drop`].
///
/// Intentionally omits `Clone`, `Copy`, and `Debug` to prevent accidental
/// duplication or accidental emission of entropy bytes into logs.
pub struct ZeroizingBuf<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> ZeroizingBuf<N> {
    /// Constructs a zero-initialized buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: [0u8; N] }
    }

    /// Returns a shared slice view of the buffer.
    #[must_use]
    pub const fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns a mutable slice view of the buffer.
    #[must_use]
    pub const fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Returns a mutable fixed-size array reference.
    #[must_use]
    pub const fn as_mut_array(&mut self) -> &mut [u8; N] {
        &mut self.bytes
    }

    /// Explicitly overwrites all bytes with zero and emits a `SeqCst` compiler fence.
    pub fn zeroize(&mut self) {
        zeroize_slice(&mut self.bytes);
        compiler_fence(Ordering::SeqCst);
    }
}

impl<const N: usize> Default for ZeroizingBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for ZeroizingBuf<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Counts distinct byte values in `sample` using a zero-allocation 256-bit bitset.
#[must_use]
pub fn count_distinct_bytes(sample: &[u8]) -> usize {
    let mut seen = [0u64; 4];
    for &b in sample {
        let word = (b >> 6) as usize;
        let bit = 1u64 << (b & 63);
        seen[word] |= bit;
    }
    (seen[0].count_ones() + seen[1].count_ones() + seen[2].count_ones() + seen[3].count_ones())
        as usize
}

/// Fail-closed validation of a fresh entropy sample before installing a seed table.
///
/// Rejects undersized, oversized, all-zero, uniform-byte, repeated-word, and
/// low-diversity samples. Never inspects or emits secret values in error payloads.
pub fn validate_fresh_entropy(sample: &[u8]) -> Result<(), SeedError> {
    if sample.len() < MIN_RANDOM_SEED_BYTES {
        return Err(SeedError::Undersized {
            len: sample.len(),
            min: MIN_RANDOM_SEED_BYTES,
        });
    }
    if sample.len() > EFI_RANDOM_SEED_SIZE {
        return Err(SeedError::Oversized {
            len: sample.len(),
            max: EFI_RANDOM_SEED_SIZE,
        });
    }

    let first = sample[0];
    if sample.iter().all(|&b| b == first) {
        return Err(if first == 0 {
            SeedError::AllZero
        } else {
            SeedError::UniformByte
        });
    }

    let (chunks, remainder) = sample.as_chunks::<STUCK_WORD_BYTES>();
    if let Some((first_word, rest)) = chunks.split_first()
        && remainder.is_empty()
        && rest.iter().all(|word| word == first_word)
    {
        return Err(SeedError::RepeatedWord);
    }

    let distinct = count_distinct_bytes(sample);
    if distinct < MIN_DISTINCT_BYTES {
        return Err(SeedError::LowDiversity {
            distinct,
            min: MIN_DISTINCT_BYTES,
        });
    }

    Ok(())
}

/// Validates `fresh` (and optional `prev`) entropy and encodes a
/// `struct linux_efi_random_seed` table into `out`.
///
/// Fails closed without writing to `out` on any invalid length, degenerate
/// entropy, or prior-stage prefix replay.
pub fn validate_and_encode_seed(
    fresh: &[u8],
    prev: Option<&[u8]>,
    out: &mut [u8; MAX_RANDOM_SEED_TABLE_LEN],
) -> Result<usize, SeedError> {
    validate_fresh_entropy(fresh)?;

    if let Some(p) = prev {
        if p.len() > MAX_PREV_RANDOM_SEED_SIZE {
            return Err(SeedError::PriorTooLarge {
                len: p.len(),
                max: MAX_PREV_RANDOM_SEED_SIZE,
            });
        }
        if p.len() >= fresh.len() && &p[..fresh.len()] == fresh {
            return Err(SeedError::MatchesPriorPrefix);
        }
    }

    encode_linux_efi_random_seed(fresh, prev, out).ok_or(SeedError::EncodingFailed)
}

#[cfg(target_os = "uefi")]
mod uefi_impl {
    use log::{info, warn};
    use uefi::proto::rng::{Rng, RngAlgorithmType};
    use uefi_raw::{Guid, Status};

    use super::{
        EFI_RANDOM_SEED_SIZE, LINUX_EFI_RANDOM_SEED_TABLE_GUID_BYTES, MAX_PREV_RANDOM_SEED_SIZE,
        MAX_RANDOM_SEED_TABLE_LEN, ZeroizingBuf, parse_prev_random_seed_len,
        validate_and_encode_seed, validate_fresh_entropy,
    };

    /// UEFI configuration table GUID for the Linux EFI random seed table.
    pub const LINUX_EFI_RANDOM_SEED_TABLE_GUID: Guid =
        Guid::from_bytes(LINUX_EFI_RANDOM_SEED_TABLE_GUID_BYTES);

    /// Owned `ACPI_RECLAIM` random seed configuration table entry (restored, zeroized, and freed on `Drop`).
    pub struct InstalledRandomSeed {
        _page: eficore_abi::philia::HandoffPage,
        seed_bytes: usize,
        prior_bytes: usize,
    }

    impl InstalledRandomSeed {
        /// Queries `EFI_RNG_PROTOCOL` (preferring `RAW`, falling back to firmware
        /// default algorithm on `UNSUPPORTED`), validates entropy fail-closed,
        /// appends any bounded prior-stage seed already present under
        /// [`LINUX_EFI_RANDOM_SEED_TABLE_GUID`], and installs the table in
        /// `ACPI_RECLAIM` memory.
        ///
        /// Temporary entropy buffers are wrapped in [`ZeroizingBuf`] so they are
        /// wiped on every return path (including errors and unwinds). Never logs
        /// seed bytes. Returns `None` without failing boot when `EFI_RNG_PROTOCOL`
        /// is absent, fails, or produces degenerate entropy.
        #[must_use]
        pub fn install_from_firmware() -> Option<Self> {
            let Ok(handle) = uefi::boot::get_handle_for_protocol::<Rng>() else {
                info!("rng_seed: EFI_RNG_PROTOCOL unavailable; skipping random seed handoff");
                return None;
            };
            let mut rng = match uefi::boot::open_protocol_exclusive::<Rng>(handle) {
                Ok(proto) => proto,
                Err(err) => {
                    warn!("rng_seed: unable to open EFI_RNG_PROTOCOL: {err}");
                    return None;
                }
            };

            let mut fresh = ZeroizingBuf::<EFI_RANDOM_SEED_SIZE>::new();
            let raw_result =
                rng.get_rng(Some(RngAlgorithmType::ALGORITHM_RAW), fresh.as_mut_slice());
            let rng_result = match raw_result {
                Ok(()) => Ok(()),
                Err(err) if err.status() == Status::UNSUPPORTED => {
                    rng.get_rng(None, fresh.as_mut_slice())
                }
                Err(err) => Err(err),
            };
            if let Err(err) = rng_result {
                warn!("rng_seed: EFI_RNG_PROTOCOL::get_rng failed: {err}");
                return None;
            }
            drop(rng);

            if let Err(err) = validate_fresh_entropy(fresh.as_slice()) {
                warn!("rng_seed: rejected firmware entropy sample: {err:?}");
                return None;
            }

            let mut prev_buf = ZeroizingBuf::<MAX_PREV_RANDOM_SEED_SIZE>::new();
            let prior_bytes = read_prior_seed(prev_buf.as_mut_array());
            let prev_opt = (prior_bytes > 0).then_some(&prev_buf.as_slice()[..prior_bytes]);

            let mut table_buf = ZeroizingBuf::<MAX_RANDOM_SEED_TABLE_LEN>::new();
            let table_len = match validate_and_encode_seed(
                fresh.as_slice(),
                prev_opt,
                table_buf.as_mut_array(),
            ) {
                Ok(len) => len,
                Err(err) => {
                    warn!("rng_seed: unable to validate/encode random seed table: {err:?}");
                    return None;
                }
            };

            let install_res = eficore_abi::philia::HandoffPage::install(
                &LINUX_EFI_RANDOM_SEED_TABLE_GUID,
                &table_buf.as_slice()[..table_len],
            );

            // Explicit early wipe before logging; Drop wipes again on every exit path.
            fresh.zeroize();
            prev_buf.zeroize();
            table_buf.zeroize();

            match install_res {
                Ok(page) => {
                    let seed_bytes = EFI_RANDOM_SEED_SIZE + prior_bytes;
                    info!(
                        "rng_seed: installed linux_efi_random_seed table (bytes={seed_bytes}, prior={prior_bytes})"
                    );
                    Some(Self {
                        _page: page,
                        seed_bytes,
                        prior_bytes,
                    })
                }
                Err(err) => {
                    warn!("rng_seed: unable to install random seed configuration table: {err}");
                    None
                }
            }
        }

        /// Total entropy byte count installed (fresh + prior stage).
        #[must_use]
        pub const fn seed_bytes(&self) -> usize {
            self.seed_bytes
        }

        /// Prior-stage entropy byte count preserved in the table.
        #[must_use]
        pub const fn prior_bytes(&self) -> usize {
            self.prior_bytes
        }
    }

    fn read_prior_seed(dst: &mut [u8; MAX_PREV_RANDOM_SEED_SIZE]) -> usize {
        let ptr = uefi::system::with_config_table(|tables| {
            tables
                .iter()
                .find(|e| e.guid == LINUX_EFI_RANDOM_SEED_TABLE_GUID)
                .map(|e| e.address)
        });
        let Some(ptr) = ptr else {
            return 0;
        };
        if ptr.is_null() {
            return 0;
        }
        let addr = ptr as usize;
        let mut header = [0u8; 4];
        eficore_abi::philia::copy_phys_bytes(addr, &mut header);
        let Some(len) = parse_prev_random_seed_len(&header) else {
            return 0;
        };
        let Some(bits_addr) = addr.checked_add(4) else {
            return 0;
        };
        eficore_abi::philia::copy_phys_bytes(bits_addr, &mut dst[..len]);
        len
    }
}

#[cfg(target_os = "uefi")]
pub use uefi_impl::{InstalledRandomSeed, LINUX_EFI_RANDOM_SEED_TABLE_GUID};

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_valid_seed() -> [u8; EFI_RANDOM_SEED_SIZE] {
        let mut buf = [0u8; EFI_RANDOM_SEED_SIZE];
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(37).wrapping_add(0x53);
        }
        buf
    }

    #[test]
    fn rejects_all_zero_uniform_repeated_word_and_low_diversity() {
        assert_eq!(
            validate_fresh_entropy(&[0u8; EFI_RANDOM_SEED_SIZE]),
            Err(SeedError::AllZero)
        );
        assert_eq!(
            validate_fresh_entropy(&[0xA5u8; EFI_RANDOM_SEED_SIZE]),
            Err(SeedError::UniformByte)
        );

        let mut repeated_word = [0u8; EFI_RANDOM_SEED_SIZE];
        let pat = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        for chunk in repeated_word.chunks_exact_mut(STUCK_WORD_BYTES) {
            chunk.copy_from_slice(&pat);
        }
        assert_eq!(
            validate_fresh_entropy(&repeated_word),
            Err(SeedError::RepeatedWord)
        );

        let mut low_div = [0x11u8; EFI_RANDOM_SEED_SIZE];
        low_div[0] = 0x22;
        low_div[15] = 0x33;
        assert_eq!(
            validate_fresh_entropy(&low_div),
            Err(SeedError::LowDiversity {
                distinct: 3,
                min: MIN_DISTINCT_BYTES
            })
        );
    }

    #[test]
    fn rejects_undersized_and_oversized_samples() {
        assert_eq!(
            validate_fresh_entropy(&[]),
            Err(SeedError::Undersized {
                len: 0,
                min: MIN_RANDOM_SEED_BYTES
            })
        );
        assert_eq!(
            validate_fresh_entropy(&[0x5Au8; EFI_RANDOM_SEED_SIZE - 1]),
            Err(SeedError::Undersized {
                len: EFI_RANDOM_SEED_SIZE - 1,
                min: MIN_RANDOM_SEED_BYTES
            })
        );
        assert_eq!(
            validate_fresh_entropy(&[0x5Au8; EFI_RANDOM_SEED_SIZE + 1]),
            Err(SeedError::Oversized {
                len: EFI_RANDOM_SEED_SIZE + 1,
                max: EFI_RANDOM_SEED_SIZE
            })
        );
    }

    #[test]
    fn validates_and_encodes_fresh_and_prior_seeds() {
        let fresh = sample_valid_seed();
        let prev = [0x9Cu8; 16];
        let mut out = ZeroizingBuf::<MAX_RANDOM_SEED_TABLE_LEN>::new();
        let len = validate_and_encode_seed(&fresh, Some(&prev), out.as_mut_array()).unwrap();
        assert_eq!(len, 4 + EFI_RANDOM_SEED_SIZE + prev.len());
        assert_eq!(
            u32::from_le_bytes([
                out.as_slice()[0],
                out.as_slice()[1],
                out.as_slice()[2],
                out.as_slice()[3]
            ]),
            (EFI_RANDOM_SEED_SIZE + prev.len()) as u32
        );
        assert_eq!(&out.as_slice()[4..36], &fresh);
        assert_eq!(&out.as_slice()[36..52], &prev);

        // Prior seed exceeding max is rejected without mutating output on a clean buffer.
        let mut clean = ZeroizingBuf::<MAX_RANDOM_SEED_TABLE_LEN>::new();
        assert_eq!(
            validate_and_encode_seed(
                &fresh,
                Some(&[0u8; MAX_PREV_RANDOM_SEED_SIZE + 1]),
                clean.as_mut_array()
            ),
            Err(SeedError::PriorTooLarge {
                len: MAX_PREV_RANDOM_SEED_SIZE + 1,
                max: MAX_PREV_RANDOM_SEED_SIZE
            })
        );
        assert!(clean.as_slice().iter().all(|&b| b == 0));

        // Fresh sample matching prior prefix is rejected.
        assert_eq!(
            validate_and_encode_seed(&fresh, Some(&fresh), clean.as_mut_array()),
            Err(SeedError::MatchesPriorPrefix)
        );
    }

    #[test]
    fn zeroizing_buf_wipes_contents() {
        let mut buf = ZeroizingBuf::<32>::new();
        buf.as_mut_slice().fill(0xFE);
        buf.zeroize();
        assert!(buf.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn distinct_byte_counter_handles_all_values() {
        let mut all = [0u8; 256];
        for (i, slot) in all.iter_mut().enumerate() {
            *slot = i as u8;
        }
        assert_eq!(count_distinct_bytes(&all), 256);
        assert_eq!(count_distinct_bytes(&[]), 0);
        assert_eq!(count_distinct_bytes(&[0x42; 32]), 1);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(34)]
    fn kani_rejects_uniform_and_zero_seeds() {
        let fill: u8 = kani::any();
        let sample = [fill; EFI_RANDOM_SEED_SIZE];
        let res = validate_fresh_entropy(&sample);
        if fill == 0 {
            assert_eq!(res, Err(SeedError::AllZero));
        } else {
            assert_eq!(res, Err(SeedError::UniformByte));
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn kani_rejects_repeated_8byte_word() {
        let word: [u8; STUCK_WORD_BYTES] = kani::any();
        let mut sample = [0u8; EFI_RANDOM_SEED_SIZE];
        let mut off = 0;
        while off < EFI_RANDOM_SEED_SIZE {
            sample[off..off + STUCK_WORD_BYTES].copy_from_slice(&word);
            off += STUCK_WORD_BYTES;
        }
        assert!(validate_fresh_entropy(&sample).is_err());
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn kani_rejects_undersized_sample() {
        let len = usize::from(kani::any::<u8>() & (MIN_RANDOM_SEED_BYTES as u8 - 1));
        let backing = [0xABu8; EFI_RANDOM_SEED_SIZE];
        assert_eq!(
            validate_fresh_entropy(&backing[..len]),
            Err(SeedError::Undersized {
                len,
                min: MIN_RANDOM_SEED_BYTES
            })
        );
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn kani_valid_seed_encoding_roundtrip_and_non_vacuous_witness() {
        let mut fresh = [0u8; EFI_RANDOM_SEED_SIZE];
        let mut i = 0usize;
        while i < EFI_RANDOM_SEED_SIZE {
            fresh[i] = (i as u8).wrapping_mul(37).wrapping_add(0x53);
            i += 1;
        }
        assert!(validate_fresh_entropy(&fresh).is_ok());

        let mut out = ZeroizingBuf::<MAX_RANDOM_SEED_TABLE_LEN>::new();
        let encoded = validate_and_encode_seed(&fresh, None, out.as_mut_array());
        assert!(encoded.is_ok());
        let len = encoded.unwrap();
        assert_eq!(len, 4 + EFI_RANDOM_SEED_SIZE);
        let hdr = u32::from_le_bytes([
            out.as_slice()[0],
            out.as_slice()[1],
            out.as_slice()[2],
            out.as_slice()[3],
        ]);
        assert_eq!(hdr as usize, EFI_RANDOM_SEED_SIZE);
        assert_eq!(&out.as_slice()[4..36], &fresh);

        // Prior-prefix replay is always rejected.
        let mut replay_out = ZeroizingBuf::<MAX_RANDOM_SEED_TABLE_LEN>::new();
        assert_eq!(
            validate_and_encode_seed(&fresh, Some(&fresh), replay_out.as_mut_array()),
            Err(SeedError::MatchesPriorPrefix)
        );
    }

    #[kani::proof]
    fn kani_zeroizing_buf_wipes_symbolic_bytes() {
        let init: [u8; 8] = kani::any();
        let mut buf = ZeroizingBuf::<8>::new();
        buf.as_mut_slice().copy_from_slice(&init);
        buf.zeroize();
        let mut idx = 0usize;
        while idx < 8 {
            assert_eq!(buf.as_slice()[idx], 0);
            idx += 1;
        }
    }
}

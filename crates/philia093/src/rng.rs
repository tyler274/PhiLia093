//! Pure `no_std` helpers for the Linux `EFI_RANDOM_SEED_TABLE_GUID` handoff table.
//!
//! Layout matches Linux `include/linux/efi.h` (`struct linux_efi_random_seed`):
//! a 4-byte little-endian `size` field followed by `size` raw entropy bytes.

/// Canonical UUID string for `LINUX_EFI_RANDOM_SEED_TABLE_GUID`.
pub const LINUX_EFI_RANDOM_SEED_TABLE_GUID_STR: &str = "1ce1e5bc-7ceb-42f2-81e5-8aadf180f57b";

/// UEFI mixed-endian byte representation (`EFI_GUID`) of [`LINUX_EFI_RANDOM_SEED_TABLE_GUID_STR`].
pub const LINUX_EFI_RANDOM_SEED_TABLE_GUID_BYTES: [u8; 16] = [
    0xbc, 0xe5, 0xe1, 0x1c, 0xeb, 0x7c, 0xf2, 0x42, 0x81, 0xe5, 0x8a, 0xad, 0xf1, 0x80, 0xf5, 0x7b,
];

/// Fresh seed size requested from `EFI_RNG_PROTOCOL` (matches Linux `EFI_RANDOM_SEED_SIZE`).
pub const EFI_RANDOM_SEED_SIZE: usize = 32;

/// Maximum accepted length of a prior boot stage random seed table (matches Linux `random.c`).
pub const MAX_PREV_RANDOM_SEED_SIZE: usize = 512;

/// Maximum serialized length of a `linux_efi_random_seed` table buffer.
pub const MAX_RANDOM_SEED_TABLE_LEN: usize = 4 + MAX_PREV_RANDOM_SEED_SIZE + EFI_RANDOM_SEED_SIZE;

/// Parses and bounds-checks the `size` field from an existing `linux_efi_random_seed` header.
///
/// Returns `None` if `size` is zero or exceeds [`MAX_PREV_RANDOM_SEED_SIZE`].
#[must_use]
pub const fn parse_prev_random_seed_len(header: &[u8; 4]) -> Option<usize> {
    let raw = u32::from_le_bytes(*header) as usize;
    if raw == 0 || raw > MAX_PREV_RANDOM_SEED_SIZE {
        None
    } else {
        Some(raw)
    }
}

/// Encodes `fresh` entropy (and optional `prev` prior-stage entropy) into `out` as a
/// `struct linux_efi_random_seed` table.
///
/// Returns the number of valid bytes written to `out`, or `None` if `fresh` is empty,
/// `fresh.len() > EFI_RANDOM_SEED_SIZE`, or `prev` exceeds [`MAX_PREV_RANDOM_SEED_SIZE`].
#[must_use]
pub fn encode_linux_efi_random_seed(
    fresh: &[u8],
    prev: Option<&[u8]>,
    out: &mut [u8; MAX_RANDOM_SEED_TABLE_LEN],
) -> Option<usize> {
    if fresh.is_empty() || fresh.len() > EFI_RANDOM_SEED_SIZE {
        return None;
    }
    let prev_bytes = match prev {
        Some(p) if p.len() > MAX_PREV_RANDOM_SEED_SIZE => return None,
        Some(p) => p,
        None => &[],
    };
    let seed_len = fresh.len().checked_add(prev_bytes.len())?;
    let total_len = 4usize.checked_add(seed_len)?;
    if total_len > out.len() {
        return None;
    }
    let size_u32 = u32::try_from(seed_len).ok()?;
    out[..4].copy_from_slice(&size_u32.to_le_bytes());
    out[4..4 + fresh.len()].copy_from_slice(fresh);
    if !prev_bytes.is_empty() {
        out[4 + fresh.len()..total_len].copy_from_slice(prev_bytes);
    }
    Some(total_len)
}

/// Overwrites `buf` with zeroes, applies a `black_box` barrier, and emits a
/// `SeqCst` compiler fence.
///
/// Uses safe `fill(0)` rather than `unsafe` `core::ptr::write_volatile` so
/// `philia093` keeps `#![forbid(unsafe_code)]` (`require_forbid: true` in the
/// monotonic unsafe-code ratchet). Note that callers requiring LTO-proof
/// volatile erasure must perform `write_volatile` in an audited unsafe crate
/// outside `philia093`.
pub fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    let _ = core::hint::black_box(buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_fresh_seed_only() {
        let fresh = [0xA5u8; EFI_RANDOM_SEED_SIZE];
        let mut out = [0u8; MAX_RANDOM_SEED_TABLE_LEN];
        let len = encode_linux_efi_random_seed(&fresh, None, &mut out).unwrap();
        assert_eq!(len, 4 + EFI_RANDOM_SEED_SIZE);
        assert_eq!(u32::from_le_bytes([out[0], out[1], out[2], out[3]]), 32);
        assert_eq!(&out[4..36], &fresh);
    }

    #[test]
    fn concatenates_prior_stage_seed() {
        let fresh = [0x11u8; EFI_RANDOM_SEED_SIZE];
        let prev = [0x22u8; 16];
        let mut out = [0u8; MAX_RANDOM_SEED_TABLE_LEN];
        let len = encode_linux_efi_random_seed(&fresh, Some(&prev), &mut out).unwrap();
        assert_eq!(len, 4 + 32 + 16);
        assert_eq!(u32::from_le_bytes([out[0], out[1], out[2], out[3]]), 48);
        assert_eq!(&out[4..36], &fresh);
        assert_eq!(&out[36..52], &prev);
    }

    #[test]
    fn rejects_invalid_lengths_and_zeroizes() {
        let mut out = [0xFFu8; MAX_RANDOM_SEED_TABLE_LEN];
        assert!(encode_linux_efi_random_seed(&[], None, &mut out).is_none());
        assert!(
            encode_linux_efi_random_seed(&[0u8; EFI_RANDOM_SEED_SIZE + 1], None, &mut out)
                .is_none()
        );
        assert!(
            encode_linux_efi_random_seed(
                &[0u8; EFI_RANDOM_SEED_SIZE],
                Some(&[0u8; MAX_PREV_RANDOM_SEED_SIZE + 1]),
                &mut out,
            )
            .is_none()
        );
        assert_eq!(parse_prev_random_seed_len(&0u32.to_le_bytes()), None);
        assert_eq!(parse_prev_random_seed_len(&32u32.to_le_bytes()), Some(32));
        assert_eq!(parse_prev_random_seed_len(&512u32.to_le_bytes()), Some(512));
        assert_eq!(parse_prev_random_seed_len(&513u32.to_le_bytes()), None);
        zeroize_slice(&mut out);
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn guid_str_matches_mixed_endian_efi_bytes() {
        let mut hex_buf = [0u8; 32];
        let mut n = 0;
        for b in LINUX_EFI_RANDOM_SEED_TABLE_GUID_STR.bytes() {
            if b != b'-' {
                hex_buf[n] = b;
                n += 1;
            }
        }
        assert_eq!(n, 32);
        let nibble = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex digit"),
        };
        let mut be = [0u8; 16];
        for i in 0..16 {
            be[i] = (nibble(hex_buf[2 * i]) << 4) | nibble(hex_buf[2 * i + 1]);
        }
        let efi_bytes = [
            be[3], be[2], be[1], be[0], be[5], be[4], be[7], be[6], be[8], be[9], be[10], be[11],
            be[12], be[13], be[14], be[15],
        ];
        assert_eq!(efi_bytes, LINUX_EFI_RANDOM_SEED_TABLE_GUID_BYTES);
    }
}

//! Pure-safe, overflow-checked buffer, page-rounding, alignment, and overlap helpers
//! shared by UEFI protocol boundaries in `eficore-abi`.

/// Outcome of validating a caller-supplied UEFI output buffer against a source payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferFillPlan {
    /// Caller passed a null buffer or insufficient capacity; report the required byte length.
    TooSmall(usize),
    /// Caller buffer can safely receive exactly this many bytes.
    Copy(usize),
}

/// Computes the number of `page_size`-byte pages required to hold `byte_len` bytes,
/// returning `None` if `page_size == 0` or the rounding calculation would overflow.
#[must_use]
pub const fn checked_page_count(byte_len: usize, page_size: usize) -> Option<usize> {
    if page_size == 0 {
        return None;
    }
    let Some(padded) = byte_len.checked_add(page_size - 1) else {
        return None;
    };
    Some(padded / page_size)
}

/// Computes the byte capacity for `page_count` pages of size `page_size`,
/// returning `None` on overflow or zero `page_size`.
#[must_use]
pub const fn checked_page_bytes(page_count: usize, page_size: usize) -> Option<usize> {
    if page_size == 0 {
        return None;
    }
    page_count.checked_mul(page_size)
}

/// Computes the page count needed for `max(min_bytes, src_len)` bytes, rejecting zero
/// `page_size` and arithmetic overflow.
#[must_use]
pub const fn required_page_count(
    min_bytes: usize,
    src_len: usize,
    page_size: usize,
) -> Option<usize> {
    let required = if min_bytes > src_len {
        min_bytes
    } else {
        src_len
    };
    checked_page_count(required, page_size)
}

/// Validates whether a UEFI `LoadFile2`-style caller buffer can hold `src_len` bytes.
#[must_use]
pub const fn plan_buffer_fill(src_len: usize, out_cap: usize, out_is_null: bool) -> BufferFillPlan {
    if out_is_null || out_cap < src_len {
        BufferFillPlan::TooSmall(src_len)
    } else {
        BufferFillPlan::Copy(src_len)
    }
}

/// Validates `[offset, offset + len)` against `total_len` without integer wraparound.
#[must_use]
pub const fn checked_subrange(
    total_len: usize,
    offset: usize,
    len: usize,
) -> Option<(usize, usize)> {
    let Some(end) = offset.checked_add(len) else {
        return None;
    };
    if end <= total_len {
        Some((offset, end))
    } else {
        None
    }
}

/// Returns `true` if half-open byte ranges `[a_start, a_start + a_len)` and
/// `[b_start, b_start + b_len)` overlap, conservatively returning `true` if either
/// range endpoint overflows `usize`.
#[must_use]
pub const fn ranges_overlap(a_start: usize, a_len: usize, b_start: usize, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let (Some(a_end), Some(b_end)) = (a_start.checked_add(a_len), b_start.checked_add(b_len))
    else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Returns `true` iff `align` is a non-zero power of two and `addr` is aligned to it.
#[must_use]
pub const fn is_aligned(addr: usize, align: usize) -> bool {
    align.is_power_of_two() && (addr & (align - 1)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_rounding_and_capacity_reject_zero_and_overflow() {
        assert_eq!(checked_page_count(0, 4096), Some(0));
        assert_eq!(checked_page_count(1, 4096), Some(1));
        assert_eq!(checked_page_count(4096, 4096), Some(1));
        assert_eq!(checked_page_count(4097, 4096), Some(2));
        assert_eq!(checked_page_count(16, 0), None);
        assert_eq!(checked_page_count(usize::MAX, 4096), None);

        assert_eq!(checked_page_bytes(0, 4096), Some(0));
        assert_eq!(checked_page_bytes(3, 4096), Some(12288));
        assert_eq!(checked_page_bytes(1, 0), None);
        assert_eq!(checked_page_bytes(usize::MAX, 2), None);
        assert_eq!(required_page_count(10, 5000, 4096), Some(2));
        assert_eq!(required_page_count(9000, 10, 4096), Some(3));
        assert_eq!(required_page_count(usize::MAX, 1, 4096), None);
    }

    #[test]
    fn buffer_fill_plan_enforces_null_and_capacity() {
        assert_eq!(plan_buffer_fill(64, 64, true), BufferFillPlan::TooSmall(64));
        assert_eq!(
            plan_buffer_fill(64, 63, false),
            BufferFillPlan::TooSmall(64)
        );
        assert_eq!(plan_buffer_fill(64, 64, false), BufferFillPlan::Copy(64));
        assert_eq!(plan_buffer_fill(64, 128, false), BufferFillPlan::Copy(64));
    }

    #[test]
    fn subrange_overlap_and_alignment_checks() {
        assert_eq!(checked_subrange(100, 20, 30), Some((20, 50)));
        assert_eq!(checked_subrange(100, 20, 81), None);
        assert_eq!(checked_subrange(100, usize::MAX, 1), None);

        assert!(!ranges_overlap(0, 0, 0, 16));
        assert!(!ranges_overlap(10, 4, 14, 4));
        assert!(ranges_overlap(10, 5, 14, 4));
        assert!(ranges_overlap(usize::MAX - 2, 8, 0, 4));

        assert!(is_aligned(0, 4096));
        assert!(is_aligned(8192, 4096));
        assert!(!is_aligned(4095, 4096));
        assert!(!is_aligned(0, 0));
        assert!(!is_aligned(0, 3));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_checked_page_count_covers_byte_len() {
        let byte_len = kani::any::<u16>() as usize;
        let page_size = kani::any::<u16>() as usize;
        if let Some(pages) = checked_page_count(byte_len, page_size) {
            assert!(page_size > 0);
            if let Some(bytes) = checked_page_bytes(pages, page_size) {
                assert!(bytes >= byte_len);
                assert!(bytes - byte_len < page_size);
            }
        }
    }

    #[kani::proof]
    fn kani_plan_buffer_fill_never_overflows_caller_cap() {
        let src_len: usize = kani::any();
        let out_cap: usize = kani::any();
        let out_is_null: bool = kani::any();
        match plan_buffer_fill(src_len, out_cap, out_is_null) {
            BufferFillPlan::TooSmall(needed) => {
                assert_eq!(needed, src_len);
                assert!(out_is_null || out_cap < src_len);
            }
            BufferFillPlan::Copy(n) => {
                assert_eq!(n, src_len);
                assert!(!out_is_null);
                assert!(n <= out_cap);
            }
        }
    }

    #[kani::proof]
    fn kani_ranges_overlap_symmetric() {
        let a_start: usize = kani::any();
        let a_len: usize = kani::any();
        let b_start: usize = kani::any();
        let b_len: usize = kani::any();
        assert_eq!(
            ranges_overlap(a_start, a_len, b_start, b_len),
            ranges_overlap(b_start, b_len, a_start, a_len)
        );
    }

    #[kani::proof]
    fn kani_checked_subrange_in_bounds() {
        let total: usize = kani::any();
        let offset: usize = kani::any();
        let len: usize = kani::any();
        if let Some((start, end)) = checked_subrange(total, offset, len) {
            assert_eq!(start, offset);
            assert!(start <= end);
            assert!(end <= total);
            assert_eq!(end - start, len);
        }
    }
}

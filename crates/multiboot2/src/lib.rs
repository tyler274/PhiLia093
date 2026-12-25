//! Pure-safe `#![no_std]`, zero-dependency Multiboot2 header parser and boot
//! information tag builder for PhiLia093 (`DAB-650`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod boot_info;
pub mod header;
pub mod segment;

#[cfg(kani)]
mod kani_proofs;

pub use boot_info::{
    BootInfoHeader, BootInfoIter, BootInfoTag, BootInfoTagType, BootInfoWriter, FramebufferInfo,
    INFO_HEADER_LEN, MmapEntry, MmapEntryKind, RawInfoTag, parse_boot_info, validate_mmap_disjoint,
};
pub use header::{
    AddressTag, Architecture, FramebufferTag, HEADER_LEN, HEADER_MAGIC, HeaderTag, HeaderTagType,
    MAX_HEADER_SEARCH_BYTES, ParsedHeader, RelocatableTag, parse_header,
};
pub use segment::{
    LoadSegment, MAX_LOAD_SEGMENTS, SEGMENT_PAGE_SIZE, SegmentPlan, copy_segment_checked,
    page_ranges_overlap, plan_address_tag_load, plan_elf64_load,
};

/// Required alignment (in bytes) for Multiboot2 headers and tags.
pub const TAG_ALIGN: usize = 8;

/// Bootloader magic passed in `EAX` when handing off to a Multiboot2 kernel.
pub const BOOTLOADER_MAGIC: u32 = 0x36D7_6289;

/// Multiboot2 header flag marking a header tag as optional when unrecognized.
pub const HEADER_TAG_FLAG_OPTIONAL: u16 = 0x0001;

/// Errors returned by Multiboot2 header parsing or boot info construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Multiboot2Error {
    /// Image buffer did not contain a valid Multiboot2 header magic within 32 KiB.
    HeaderNotFound,
    /// Header was shorter than the fixed 16-byte header plus 8-byte end tag.
    HeaderTooShort,
    /// Header length exceeded the containing buffer or search window.
    HeaderOutOfBounds,
    /// Header length was not a multiple of 8 bytes.
    UnalignedHeader,
    /// Unsupported Multiboot2 architecture identifier.
    UnsupportedArchitecture {
        /// Raw architecture field from the header.
        arch: u32,
    },
    /// Header checksum did not satisfy `(magic + arch + length + checksum) == 0 mod 2^32`.
    InvalidChecksum,
    /// A tag declared size `< 8` bytes.
    TagTooSmall {
        /// Raw tag size field.
        size: u32,
    },
    /// A tag extended past the end of the header or boot info structure.
    TagOutOfBounds,
    /// An unrecognized header tag lacked the optional flag.
    UnsupportedRequiredTag {
        /// Raw tag type field.
        tag_type: u16,
    },
    /// No terminating `End` tag (`type = 0, size = 8`) was present.
    MissingEndTag,
    /// End tag had a size other than 8 bytes.
    MalformedEndTag,
    /// Boot info buffer was shorter than the fixed header plus end tag.
    BufferTooSmall,
    /// Output buffer was not 8-byte aligned or had invalid `total_size`.
    InvalidTotalSize,
    /// Non-zero reserved word in boot info header.
    NonZeroReserved,
    /// String payload contained an embedded NUL byte.
    EmbeddedNul,
    /// Memory map entry had zero length or overflowed 64-bit address space.
    InvalidMmapEntry,
    /// Two memory map entries overlapped.
    OverlappingMmapEntries,
    /// Arithmetic overflow computing offsets or aligned sizes.
    Overflow,
    /// Boot info writer has already been finalized with an `End` tag.
    AlreadyFinalized,
    /// Load segment header or sizes were malformed or invalid.
    InvalidSegment,
    /// Load segment exceeded image or destination buffer bounds.
    SegmentOutOfBounds,
    /// Two segments (or a segment and boot-info/module region) overlap at 4 KiB page granularity.
    OverlappingSegments,
    /// Image declared more than [`MAX_LOAD_SEGMENTS`] loadable segments.
    TooManySegments,
    /// Kernel entry point does not lie within any loaded segment.
    EntryOutsideSegments,
}

/// Rounds `value` up to the next multiple of [`TAG_ALIGN`] (8 bytes).
///
/// Returns `None` if rounding up would overflow `usize`.
#[must_use]
pub const fn align_up_8(value: usize) -> Option<usize> {
    let rem = value & (TAG_ALIGN - 1);
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(TAG_ALIGN - rem)
    }
}

/// Computes the Multiboot2 header checksum such that
/// `magic.wrapping_add(arch).wrapping_add(header_length).wrapping_add(checksum) == 0`.
#[must_use]
pub const fn compute_header_checksum(magic: u32, arch: u32, header_length: u32) -> u32 {
    0u32.wrapping_sub(magic.wrapping_add(arch).wrapping_add(header_length))
}

/// Verifies the Multiboot2 header modular 32-bit checksum.
#[must_use]
pub const fn verify_header_checksum(
    magic: u32,
    arch: u32,
    header_length: u32,
    checksum: u32,
) -> bool {
    magic
        .wrapping_add(arch)
        .wrapping_add(header_length)
        .wrapping_add(checksum)
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_up_8_rounds_and_detects_overflow() {
        assert_eq!(align_up_8(0), Some(0));
        assert_eq!(align_up_8(1), Some(8));
        assert_eq!(align_up_8(7), Some(8));
        assert_eq!(align_up_8(8), Some(8));
        assert_eq!(align_up_8(9), Some(16));
        assert_eq!(align_up_8(usize::MAX), None);
        assert_eq!(align_up_8(usize::MAX - 6), None);
        assert_eq!(align_up_8(usize::MAX - 7), Some(usize::MAX - 7));
    }

    #[test]
    fn header_checksum_roundtrip_and_tamper_rejection() {
        let len = 24u32;
        let csum = compute_header_checksum(HEADER_MAGIC, 0, len);
        assert!(verify_header_checksum(HEADER_MAGIC, 0, len, csum));
        assert!(!verify_header_checksum(HEADER_MAGIC, 0, len, csum ^ 1));
        assert!(!verify_header_checksum(HEADER_MAGIC, 4, len, csum));
    }
}

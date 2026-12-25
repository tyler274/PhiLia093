// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Pure-safe, `no_std` direct Linux kernel boot handoff models without EFI stub.
//!
//! Provides bounds-checked header parsers and handoff plan validators for:
//! - `x86_64` `bzImage` / `boot_params` (setup header `"HdrS"`, protocol `>= 2.06`)
//! - `arm64` `Image` (64-byte header, magic `"ARM\x64"`, 2 MiB alignment)
//! - `EFI_LOAD_FILE2_PROTOCOL` initrd size-query and bounded-copy semantics
//! - Pairwise non-overlapping `[kernel, initrd, cmdline]` physical span checks
//!
//! Zero `unsafe`, zero heap allocation (`core` only).

/// Linux `x86_64` boot sector magic (`0xAA55`) at offset `0x1FE`.
pub const X86_BOOT_FLAG_MAGIC: u16 = 0xAA55;
/// Linux `x86_64` setup header magic (`"HdrS"`) at offset `0x202`.
pub const X86_HDRS_MAGIC: [u8; 4] = *b"HdrS";
/// Minimum supported `x86_64` boot protocol version (`2.06`).
pub const X86_MIN_BOOT_PROTOCOL: u16 = 0x0206;
/// Size of one real-mode setup sector in bytes.
pub const X86_SETUP_SECTOR_SIZE: usize = 512;
/// Default `setup_sects` when offset `0x1F1` holds `0`.
pub const X86_DEFAULT_SETUP_SECTS: u8 = 4;
/// Minimum buffer length needed to read `x86_64` setup header fields up to `init_size` (`0x264`).
pub const X86_MIN_HEADER_LEN: usize = 0x0264;
/// `loadflags` bit indicating the kernel is loaded at `0x100000` (bzImage).
pub const X86_LOADFLAG_LOADED_HIGH: u8 = 1 << 0;

/// Linux `arm64` `Image` magic (`"ARM\x64"`) at offset `0x38`.
pub const ARM64_IMAGE_MAGIC: [u8; 4] = *b"ARM\x64";
/// Minimum header length for an `arm64` `Image`.
pub const ARM64_HEADER_LEN: usize = 64;
/// Required 2 MiB load alignment for `arm64` `Image`.
pub const ARM64_LOAD_ALIGNMENT: u64 = 0x0020_0000;
/// Hardware page granularity enforced for handoff span overlap checks (`4 KiB`).
pub const HANDOFF_PAGE_SIZE: u64 = 4096;

/// Upstream Linux `LINUX_EFI_INITRD_MEDIA_GUID` (`5568e427-68fc-4f3d-ac74-ca555231cc68`)
/// encoded in UEFI mixed-endian byte order.
pub const LINUX_EFI_INITRD_MEDIA_GUID: [u8; 16] = [
    0x27, 0xE4, 0x68, 0x55, 0xFC, 0x68, 0x3D, 0x4F, 0xAC, 0x74, 0xCA, 0x55, 0x52, 0x31, 0xCC, 0x68,
];

/// Errors returned while validating direct-boot kernel images or handoff plans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectBootError {
    /// Image buffer is too small to hold the required header.
    HeaderTooShort,
    /// Boot-sector or kernel magic bytes did not match.
    BadMagic,
    /// Boot protocol version is older than the minimum supported version.
    UnsupportedProtocol(u16),
    /// Big-endian `arm64` kernel image is unsupported on little-endian UEFI.
    UnsupportedEndianness,
    /// Computed payload offset or image span overflowed or exceeded buffer bounds.
    OutOfBounds,
    /// Kernel load address or alignment requirement is invalid.
    BadAlignment,
    /// Command line length (including NUL terminator) exceeds header limit.
    CmdlineTooLong,
    /// Two handoff spans (`kernel`, `initrd`, `cmdline`) overlap.
    SpanOverlap,
    /// Kernel image size or load address is zero / empty.
    EmptyRegion,
}

/// Half-open physical memory span `[start, end)` verified free of overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalSpan {
    /// Inclusive start physical address.
    pub start: u64,
    /// Exclusive end physical address (`start < end`).
    pub end: u64,
}

impl PhysicalSpan {
    /// Constructs a validated non-empty span from `(start, len)`.
    pub const fn from_start_len(start: u64, len: u64) -> Result<Self, DirectBootError> {
        if len == 0 {
            return Err(DirectBootError::EmptyRegion);
        }
        let Some(end) = start.checked_add(len) else {
            return Err(DirectBootError::OutOfBounds);
        };
        Ok(Self { start, end })
    }

    /// Returns `true` if `self` and `other` intersect (half-open intervals).
    #[inline]
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Returns `true` when `self` and `other` share any 4 KiB page (overflow-safe).
    pub const fn page_overlaps(self, other: Self) -> Result<bool, DirectBootError> {
        let mask = HANDOFF_PAGE_SIZE - 1;
        let a_ps = self.start & !mask;
        let Some(a_round) = self.end.checked_add(mask) else {
            return Err(DirectBootError::OutOfBounds);
        };
        let b_ps = other.start & !mask;
        let Some(b_round) = other.end.checked_add(mask) else {
            return Err(DirectBootError::OutOfBounds);
        };
        Ok(a_ps < (b_round & !mask) && b_ps < (a_round & !mask))
    }
}

/// Parsed and validated `x86_64` `bzImage` setup header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X86BzImageHeader {
    /// Effective setup sector count (defaults to 4 if byte `0x1F1` was 0).
    pub setup_sects: u8,
    /// Boot protocol version (major in high byte, minor in low byte).
    pub boot_protocol: u16,
    /// `loadflags` bitmask at offset `0x211`.
    pub load_flags: u8,
    /// Whether the kernel supports relocation (`relocatable_kernel != 0`).
    pub relocatable_kernel: bool,
    /// Preferred physical load address (`pref_address` at `0x258`).
    pub pref_address: u64,
    /// Required runtime memory footprint including BSS (`init_size` at `0x260`).
    pub init_size: u64,
    /// Required load alignment (`kernel_alignment` at `0x230`).
    pub kernel_alignment: u64,
    /// Maximum command-line length including trailing NUL (`cmdline_size` at `0x238`).
    pub cmdline_size: u32,
    /// Byte offset of the protected-mode kernel payload inside the image file.
    pub payload_offset: usize,
    /// Length of the protected-mode kernel payload inside the image file.
    pub payload_len: usize,
}

/// Parsed and validated `arm64` `Image` header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm64ImageHeader {
    /// Executable branch instruction word 0 (`0x00`).
    pub code0: u32,
    /// Executable branch instruction word 1 (`0x04`).
    pub code1: u32,
    /// Load offset relative to 2 MiB-aligned base (`0x08`).
    pub text_offset: u64,
    /// Effective kernel footprint including BSS (`0x10`).
    pub image_size: u64,
    /// Raw header flags (`0x18`).
    pub flags: u64,
    /// Whether page size bits indicate 4 KiB (`1`), 16 KiB (`2`), 64 KiB (`3`), or unspecified (`0`).
    pub page_size_code: u8,
    /// Whether bit 3 allows physical placement anywhere (2 MiB aligned).
    pub phys_placement_anywhere: bool,
}

/// Validated non-overlapping physical handoff plan for direct Linux boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectBootPlan {
    /// Reserved physical span for the loaded kernel image (including BSS).
    pub kernel: PhysicalSpan,
    /// Optional physical span for the initrd/initramfs image.
    pub initrd: Option<PhysicalSpan>,
    /// Optional physical span for the NUL-terminated kernel command line.
    pub cmdline: Option<PhysicalSpan>,
}

impl DirectBootPlan {
    /// Verifies that all present spans are pairwise disjoint.
    pub const fn validate_disjoint(&self) -> Result<(), DirectBootError> {
        if let Some(initrd) = self.initrd
            && self.kernel.overlaps(initrd)
        {
            return Err(DirectBootError::SpanOverlap);
        }
        if let Some(cmdline) = self.cmdline {
            if self.kernel.overlaps(cmdline) {
                return Err(DirectBootError::SpanOverlap);
            }
            if let Some(initrd) = self.initrd
                && initrd.overlaps(cmdline)
            {
                return Err(DirectBootError::SpanOverlap);
            }
        }
        Ok(())
    }
}

/// Parses and validates an `x86_64` `bzImage` header from raw image bytes.
pub fn parse_x86_bzimage(image: &[u8]) -> Result<X86BzImageHeader, DirectBootError> {
    if image.len() < X86_MIN_HEADER_LEN {
        return Err(DirectBootError::HeaderTooShort);
    }
    let boot_flag = read_le_u16(image, 0x01FE)?;
    if boot_flag != X86_BOOT_FLAG_MAGIC {
        return Err(DirectBootError::BadMagic);
    }
    if image[0x0202..0x0206] != X86_HDRS_MAGIC {
        return Err(DirectBootError::BadMagic);
    }
    let raw_sects = image[0x01F1];
    let setup_sects = if raw_sects == 0 {
        X86_DEFAULT_SETUP_SECTS
    } else {
        raw_sects
    };
    let boot_protocol = read_le_u16(image, 0x0206)?;
    if boot_protocol < X86_MIN_BOOT_PROTOCOL {
        return Err(DirectBootError::UnsupportedProtocol(boot_protocol));
    }
    let load_flags = image[0x0211];
    let kernel_alignment = u64::from(read_le_u32(image, 0x0230)?);
    let relocatable_kernel = image[0x0234] != 0;
    let cmdline_size = read_le_u32(image, 0x0238)?;
    let pref_address = read_le_u64(image, 0x0258)?;
    let init_size = u64::from(read_le_u32(image, 0x0260)?);

    let payload_offset = usize::from(setup_sects)
        .checked_add(1)
        .and_then(|s| s.checked_mul(X86_SETUP_SECTOR_SIZE))
        .ok_or(DirectBootError::OutOfBounds)?;
    if payload_offset >= image.len() {
        return Err(DirectBootError::OutOfBounds);
    }
    let payload_len = image.len() - payload_offset;
    if relocatable_kernel && kernel_alignment != 0 && !kernel_alignment.is_power_of_two() {
        return Err(DirectBootError::BadAlignment);
    }

    Ok(X86BzImageHeader {
        setup_sects,
        boot_protocol,
        load_flags,
        relocatable_kernel,
        pref_address,
        init_size,
        kernel_alignment,
        cmdline_size,
        payload_offset,
        payload_len,
    })
}

/// Builds and validates a direct-boot physical handoff plan for `x86_64` `bzImage`.
pub fn build_x86_boot_plan(
    hdr: &X86BzImageHeader,
    kernel_load: u64,
    initrd: Option<PhysicalSpan>,
    cmdline: Option<PhysicalSpan>,
) -> Result<DirectBootPlan, DirectBootError> {
    if kernel_load == 0 {
        return Err(DirectBootError::BadAlignment);
    }
    if hdr.relocatable_kernel
        && hdr.kernel_alignment != 0
        && (!hdr.kernel_alignment.is_power_of_two()
            || !kernel_load.is_multiple_of(hdr.kernel_alignment))
    {
        return Err(DirectBootError::BadAlignment);
    }
    if !hdr.relocatable_kernel && kernel_load != hdr.pref_address {
        return Err(DirectBootError::BadAlignment);
    }
    let payload_len_u64 =
        u64::try_from(hdr.payload_len).map_err(|_| DirectBootError::OutOfBounds)?;
    let footprint = if hdr.init_size > 0 {
        if hdr.init_size < payload_len_u64 {
            return Err(DirectBootError::OutOfBounds);
        }
        hdr.init_size
    } else {
        payload_len_u64
    };
    let kernel = PhysicalSpan::from_start_len(kernel_load, footprint)?;
    if let Some(cmd) = cmdline {
        let len = cmd.end - cmd.start;
        if len > u64::from(hdr.cmdline_size) {
            return Err(DirectBootError::CmdlineTooLong);
        }
    }
    let plan = DirectBootPlan {
        kernel,
        initrd,
        cmdline,
    };
    plan.validate_disjoint()?;
    Ok(plan)
}

/// Parses and validates an `arm64` `Image` header from raw image bytes.
pub fn parse_arm64_image(image: &[u8]) -> Result<Arm64ImageHeader, DirectBootError> {
    if image.len() < ARM64_HEADER_LEN {
        return Err(DirectBootError::HeaderTooShort);
    }
    if image[0x38..0x3C] != ARM64_IMAGE_MAGIC {
        return Err(DirectBootError::BadMagic);
    }
    let code0 = read_le_u32(image, 0x00)?;
    let code1 = read_le_u32(image, 0x04)?;
    let text_offset = read_le_u64(image, 0x08)?;
    let image_size = read_le_u64(image, 0x10)?;
    let flags = read_le_u64(image, 0x18)?;

    if (flags & 1) != 0 {
        return Err(DirectBootError::UnsupportedEndianness);
    }
    if image_size == 0 {
        return Err(DirectBootError::EmptyRegion);
    }
    let page_size_code = ((flags >> 1) & 0b11) as u8;
    let phys_placement_anywhere = (flags & (1 << 3)) != 0;

    Ok(Arm64ImageHeader {
        code0,
        code1,
        text_offset,
        image_size,
        flags,
        page_size_code,
        phys_placement_anywhere,
    })
}

/// Builds and validates a direct-boot physical handoff plan for `arm64` `Image`.
pub fn build_arm64_boot_plan(
    hdr: &Arm64ImageHeader,
    load_base: u64,
    initrd: Option<PhysicalSpan>,
    cmdline: Option<PhysicalSpan>,
) -> Result<DirectBootPlan, DirectBootError> {
    if load_base == 0 || !load_base.is_multiple_of(ARM64_LOAD_ALIGNMENT) {
        return Err(DirectBootError::BadAlignment);
    }
    let kernel_start = load_base
        .checked_add(hdr.text_offset)
        .ok_or(DirectBootError::OutOfBounds)?;
    let kernel = PhysicalSpan::from_start_len(kernel_start, hdr.image_size)?;
    let plan = DirectBootPlan {
        kernel,
        initrd,
        cmdline,
    };
    plan.validate_disjoint()?;
    Ok(plan)
}

/// Copies the protected-mode `x86_64` `bzImage` payload into `dst` and zeroes
/// the trailing BSS bytes up to `hdr.init_size`, returning the staged byte count.
pub fn stage_x86_bzimage_checked(
    image: &[u8],
    hdr: &X86BzImageHeader,
    dst: &mut [u8],
) -> Result<usize, DirectBootError> {
    let mem_len = usize::try_from(hdr.init_size).map_err(|_| DirectBootError::OutOfBounds)?;
    if mem_len == 0 || mem_len < hdr.payload_len || dst.len() < mem_len {
        return Err(DirectBootError::OutOfBounds);
    }
    let payload_end = hdr
        .payload_offset
        .checked_add(hdr.payload_len)
        .ok_or(DirectBootError::OutOfBounds)?;
    let src = image
        .get(hdr.payload_offset..payload_end)
        .ok_or(DirectBootError::OutOfBounds)?;
    dst[..hdr.payload_len].copy_from_slice(src);
    dst[hdr.payload_len..mem_len].fill(0);
    Ok(mem_len)
}

/// Copies an `arm64` `Image` into `dst` and zeroes the trailing BSS bytes up to
/// `hdr.image_size`, returning the staged byte count.
pub fn stage_arm64_image_checked(
    image: &[u8],
    hdr: &Arm64ImageHeader,
    dst: &mut [u8],
) -> Result<usize, DirectBootError> {
    let mem_len = usize::try_from(hdr.image_size).map_err(|_| DirectBootError::OutOfBounds)?;
    if mem_len == 0 || mem_len < image.len() || dst.len() < mem_len {
        return Err(DirectBootError::OutOfBounds);
    }
    dst[..image.len()].copy_from_slice(image);
    dst[image.len()..mem_len].fill(0);
    Ok(mem_len)
}

/// Verifies that an optional slice of handoff spans are pairwise disjoint at
/// 4 KiB page granularity.
pub fn validate_spans_page_disjoint(spans: &[PhysicalSpan]) -> Result<(), DirectBootError> {
    let mut i = 0usize;
    while i < spans.len() {
        let mut j = i + 1;
        while j < spans.len() {
            if spans[i].page_overlaps(spans[j])? {
                return Err(DirectBootError::SpanOverlap);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

/// Return status for the `EFI_LOAD_FILE2_PROTOCOL` initrd handoff model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadFile2Status {
    /// Copied exact byte count into caller buffer.
    Success(usize),
    /// Buffer was `None` or smaller than initrd; exact required byte count returned.
    BufferTooSmall(usize),
    /// Invalid parameter (e.g. `boot_policy = true`).
    InvalidParameter,
}

/// Pure-safe `EFI_LOAD_FILE2_PROTOCOL` initrd provider model.
#[derive(Debug, Clone, Copy)]
pub struct LoadFile2Initrd<'a> {
    data: &'a [u8],
}

impl<'a> LoadFile2Initrd<'a> {
    /// Wraps an immutable initrd byte slice for `EFI_LOAD_FILE2_PROTOCOL` handoff.
    #[inline]
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Returns the exact initrd length in bytes.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if the initrd slice is empty.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Executes UEFI `LoadFile` semantics for Linux initrd loading.
    ///
    /// Rejects `boot_policy == true` with [`LoadFile2Status::InvalidParameter`].
    /// When `dst` is `None` or `*buf_size < self.data.len()`, sets
    /// `*buf_size = self.data.len()` and returns [`LoadFile2Status::BufferTooSmall`].
    pub fn load_file(
        &self,
        boot_policy: bool,
        buf_size: &mut usize,
        dst: Option<&mut [u8]>,
    ) -> LoadFile2Status {
        if boot_policy {
            return LoadFile2Status::InvalidParameter;
        }
        let needed = self.data.len();
        let Some(out) = dst else {
            *buf_size = needed;
            return LoadFile2Status::BufferTooSmall(needed);
        };
        if *buf_size < needed || out.len() < needed {
            *buf_size = needed;
            return LoadFile2Status::BufferTooSmall(needed);
        }
        out[..needed].copy_from_slice(self.data);
        *buf_size = needed;
        LoadFile2Status::Success(needed)
    }
}

#[inline]
fn read_le_u16(buf: &[u8], off: usize) -> Result<u16, DirectBootError> {
    let end = off.checked_add(2).ok_or(DirectBootError::OutOfBounds)?;
    let s = buf.get(off..end).ok_or(DirectBootError::HeaderTooShort)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> Result<u32, DirectBootError> {
    let end = off.checked_add(4).ok_or(DirectBootError::OutOfBounds)?;
    let s = buf.get(off..end).ok_or(DirectBootError::HeaderTooShort)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> Result<u64, DirectBootError> {
    let end = off.checked_add(8).ok_or(DirectBootError::OutOfBounds)?;
    let s = buf.get(off..end).ok_or(DirectBootError::HeaderTooShort)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_x86_bzimage(
        setup_sects: u8,
        protocol: u16,
        reloc: bool,
        payload_len: usize,
    ) -> [u8; 4096] {
        let mut buf = [0u8; 4096];
        buf[0x01F1] = setup_sects;
        buf[0x01FE..0x0200].copy_from_slice(&X86_BOOT_FLAG_MAGIC.to_le_bytes());
        buf[0x0202..0x0206].copy_from_slice(&X86_HDRS_MAGIC);
        buf[0x0206..0x0208].copy_from_slice(&protocol.to_le_bytes());
        buf[0x0211] = X86_LOADFLAG_LOADED_HIGH;
        buf[0x0230..0x0234].copy_from_slice(&0x0020_0000u32.to_le_bytes());
        buf[0x0234] = u8::from(reloc);
        buf[0x0238..0x023C].copy_from_slice(&256u32.to_le_bytes());
        buf[0x0258..0x0260].copy_from_slice(&0x0100_0000u64.to_le_bytes());
        let init_sz = u32::try_from(payload_len).unwrap_or(4096);
        buf[0x0260..0x0264].copy_from_slice(&init_sz.to_le_bytes());
        buf
    }

    fn make_arm64_image(text_offset: u64, image_size: u64, flags: u64) -> [u8; 128] {
        let mut buf = [0u8; 128];
        buf[0x08..0x10].copy_from_slice(&text_offset.to_le_bytes());
        buf[0x10..0x18].copy_from_slice(&image_size.to_le_bytes());
        buf[0x18..0x20].copy_from_slice(&flags.to_le_bytes());
        buf[0x38..0x3C].copy_from_slice(&ARM64_IMAGE_MAGIC);
        buf
    }

    #[test]
    fn x86_bzimage_parse_and_plan_ok_and_rejects_bad_inputs() {
        let img = make_x86_bzimage(4, 0x020F, true, 0x10000);
        let hdr = parse_x86_bzimage(&img).unwrap();
        assert_eq!(hdr.payload_offset, 5 * 512);
        assert_eq!(hdr.payload_len, 4096 - 5 * 512);

        let initrd = PhysicalSpan::from_start_len(0x0200_0000, 0x8000).unwrap();
        let cmdline = PhysicalSpan::from_start_len(0x0080_0000, 64).unwrap();
        let plan = build_x86_boot_plan(&hdr, 0x0100_0000, Some(initrd), Some(cmdline)).unwrap();
        assert_eq!(plan.kernel.start, 0x0100_0000);

        // Misaligned load rejected.
        assert_eq!(
            build_x86_boot_plan(&hdr, 0x0100_1000, None, None),
            Err(DirectBootError::BadAlignment)
        );
        // Overlapping initrd rejected.
        let overlap = PhysicalSpan::from_start_len(0x0100_8000, 0x4000).unwrap();
        assert_eq!(
            build_x86_boot_plan(&hdr, 0x0100_0000, Some(overlap), None),
            Err(DirectBootError::SpanOverlap)
        );
        // Same 4 KiB page collision caught by page-granularity validator.
        let a = PhysicalSpan::from_start_len(0x0100_0000, 32).unwrap();
        let b = PhysicalSpan::from_start_len(0x0100_0f00, 32).unwrap();
        let c = PhysicalSpan::from_start_len(0x0100_1000, 32).unwrap();
        assert_eq!(
            validate_spans_page_disjoint(&[a, b]),
            Err(DirectBootError::SpanOverlap)
        );
        assert!(validate_spans_page_disjoint(&[a, c]).is_ok());
        // Too-long cmdline rejected.
        let big_cmd = PhysicalSpan::from_start_len(0x0080_0000, 512).unwrap();
        assert_eq!(
            build_x86_boot_plan(&hdr, 0x0100_0000, None, Some(big_cmd)),
            Err(DirectBootError::CmdlineTooLong)
        );
        // Old boot protocol rejected.
        let old = make_x86_bzimage(4, 0x0204, true, 0x1000);
        assert_eq!(
            parse_x86_bzimage(&old),
            Err(DirectBootError::UnsupportedProtocol(0x0204))
        );
        // init_size smaller than payload_len rejected (prevents undersized kernel span).
        let mut small_init = hdr;
        small_init.init_size = (small_init.payload_len as u64).saturating_sub(1);
        assert_eq!(
            build_x86_boot_plan(&small_init, 0x0100_0000, None, None),
            Err(DirectBootError::OutOfBounds)
        );
    }

    #[test]
    fn arm64_image_parse_and_plan_ok_and_rejects_bad_endian_and_align() {
        let img = make_arm64_image(0x0008_0000, 0x0040_0000, (1 << 1) | (1 << 3));
        let hdr = parse_arm64_image(&img).unwrap();
        assert_eq!(hdr.page_size_code, 1);
        assert!(hdr.phys_placement_anywhere);

        let initrd = PhysicalSpan::from_start_len(0x4800_0000, 0x10000).unwrap();
        let plan = build_arm64_boot_plan(&hdr, 0x4000_0000, Some(initrd), None).unwrap();
        assert_eq!(plan.kernel.start, 0x4008_0000);
        assert_eq!(plan.kernel.end, 0x4048_0000);

        // Non-2MiB aligned base rejected.
        assert_eq!(
            build_arm64_boot_plan(&hdr, 0x4010_0000, None, None),
            Err(DirectBootError::BadAlignment)
        );
        // Big-endian image rejected.
        let be = make_arm64_image(0, 0x10000, 1);
        assert_eq!(
            parse_arm64_image(&be),
            Err(DirectBootError::UnsupportedEndianness)
        );
    }

    #[test]
    fn load_file2_initrd_query_and_copy_semantics() {
        let payload = b"initramfs-cpio-stub";
        let provider = LoadFile2Initrd::new(payload);

        // boot_policy = true rejected.
        let mut sz = 0usize;
        assert_eq!(
            provider.load_file(true, &mut sz, None),
            LoadFile2Status::InvalidParameter
        );
        // Size query returns exact required length.
        assert_eq!(
            provider.load_file(false, &mut sz, None),
            LoadFile2Status::BufferTooSmall(payload.len())
        );
        assert_eq!(sz, payload.len());
        // Undersized buffer returns BufferTooSmall without partial copy.
        let mut small = [0u8; 4];
        let mut small_sz = small.len();
        assert_eq!(
            provider.load_file(false, &mut small_sz, Some(&mut small)),
            LoadFile2Status::BufferTooSmall(payload.len())
        );
        assert_eq!(small, [0u8; 4]);
        // Exact buffer receives exact copy.
        let mut exact = [0u8; 19];
        let mut exact_sz = exact.len();
        assert_eq!(
            provider.load_file(false, &mut exact_sz, Some(&mut exact)),
            LoadFile2Status::Success(payload.len())
        );
        assert_eq!(&exact, payload);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_physical_span_no_overflow_and_overlap_symm() {
        let s1: u64 = kani::any();
        let l1: u64 = kani::any();
        let s2: u64 = kani::any();
        let l2: u64 = kani::any();

        if let (Ok(a), Ok(b)) = (
            PhysicalSpan::from_start_len(s1, l1),
            PhysicalSpan::from_start_len(s2, l2),
        ) {
            assert!(a.start < a.end);
            assert!(b.start < b.end);
            assert_eq!(a.overlaps(b), b.overlaps(a));
        }
    }

    #[kani::proof]
    fn kani_direct_boot_plan_disjoint_sound() {
        let ks: u64 = kani::any();
        let kl: u64 = kani::any();
        let is: u64 = kani::any();
        let il: u64 = kani::any();
        let cs: u64 = kani::any();
        let cl: u64 = kani::any();

        if let (Ok(k), Ok(i), Ok(c)) = (
            PhysicalSpan::from_start_len(ks, kl),
            PhysicalSpan::from_start_len(is, il),
            PhysicalSpan::from_start_len(cs, cl),
        ) {
            let plan = DirectBootPlan {
                kernel: k,
                initrd: Some(i),
                cmdline: Some(c),
            };
            if plan.validate_disjoint().is_ok() {
                assert!(!k.overlaps(i));
                assert!(!k.overlaps(c));
                assert!(!i.overlaps(c));
            }
        }
    }

    #[kani::proof]
    fn kani_arm64_plan_enforces_2mib_alignment() {
        let base: u64 = kani::any();
        let text_off: u64 = kani::any();
        let img_sz: u64 = kani::any();
        let hdr = Arm64ImageHeader {
            code0: 0,
            code1: 0,
            text_offset: text_off,
            image_size: img_sz,
            flags: 0,
            page_size_code: 0,
            phys_placement_anywhere: true,
        };
        if let Ok(plan) = build_arm64_boot_plan(&hdr, base, None, None) {
            assert_ne!(base, 0);
            assert_eq!(base % ARM64_LOAD_ALIGNMENT, 0);
            assert!(plan.kernel.start < plan.kernel.end);
        }
    }

    #[kani::proof]
    fn kani_load_file2_exact_size_and_policy_guard() {
        let data = [0xA5u8; 8];
        let provider = LoadFile2Initrd::new(&data);
        let policy: bool = kani::any();
        let req_size: usize = kani::any();
        let mut sz = req_size;
        let mut buf = [0u8; 8];

        let st = provider.load_file(policy, &mut sz, Some(&mut buf));
        if policy {
            assert_eq!(st, LoadFile2Status::InvalidParameter);
        } else if req_size < data.len() {
            assert_eq!(st, LoadFile2Status::BufferTooSmall(data.len()));
            assert_eq!(sz, data.len());
        } else {
            assert_eq!(st, LoadFile2Status::Success(data.len()));
            assert_eq!(sz, data.len());
            assert_eq!(buf, data);
        }
    }
}

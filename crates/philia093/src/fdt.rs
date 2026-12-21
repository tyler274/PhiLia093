//! Pure `no_std` Flattened Devicetree (FDT v17) header/root validator and
//! Microsoft Surface Pro 11 (`X1E80100`, `denali-oled`) handoff helpers.
//!
//! Zero dependencies and `#![forbid(unsafe_code)]`; shared between the
//! `aarch64-unknown-uefi` bootloader, host unit tests, and Kani proofs.

/// Magic identifier at byte offset `0` of every valid Flattened Devicetree (`0xd00d_feed`).
pub const FDT_MAGIC: u32 = 0xd00d_feed;

/// Fixed byte length of the Devicetree Specification v0.4 FDT header (`10 * u32`).
pub const FDT_HEADER_LEN: usize = 40;

/// Minimum supported FDT structure version (`16`).
pub const FDT_MIN_SUPPORTED_VERSION: u32 = 16;

/// Current FDT structure version (`17`).
pub const FDT_CURRENT_VERSION: u32 = 17;

/// Largest accepted DTB size (`32 MiB`), matching the UEFI stub limit.
pub const MAX_DTB_SIZE: usize = 32 * 1024 * 1024;

/// Maximum root node properties inspected when validating `compatible`.
pub const MAX_FDT_ROOT_PROPS: usize = 128;

/// FDT structure token: begin node.
const FDT_BEGIN_NODE: u32 = 0x0000_0001;
/// FDT structure token: end node.
const FDT_END_NODE: u32 = 0x0000_0002;
/// FDT structure token: property.
const FDT_PROP: u32 = 0x0000_0003;
/// FDT structure token: no-op padding.
const FDT_NOP: u32 = 0x0000_0004;
/// FDT structure token: end of structure block.
const FDT_END: u32 = 0x0000_0009;

/// Default DTB basename for Microsoft Surface Pro 11th Edition (`denali-oled`).
pub const SURFACE_PRO_11_DTB_NAME: &str = "x1e80100-microsoft-denali-oled.dtb";

/// Candidate ESP search paths for the Surface Pro 11 (`denali-oled`) DTB in priority order.
pub const SURFACE_PRO_11_DTB_PATHS: &[&str] = &[
    "\\EFI\\philia093\\dtb\\qcom\\x1e80100-microsoft-denali-oled.dtb",
    "\\EFI\\philia093\\dtb\\x1e80100-microsoft-denali-oled.dtb",
    "\\dtb\\qcom\\x1e80100-microsoft-denali-oled.dtb",
];

/// Expected root `compatible` strings on Surface Pro 11 (`denali-oled`, `X1E80100`).
pub const SURFACE_PRO_11_COMPATIBLES: &[&str] =
    &["microsoft,denali-oled", "microsoft,denali", "qcom,x1e80100"];

/// OLED panel `compatible` string on Surface Pro 11 (`denali-oled`).
pub const SURFACE_PRO_11_PANEL_COMPATIBLE: &str = "samsung,atna30dw01";

/// Native panel width in pixels for Surface Pro 11 (`2880x1920`, 3:2 OLED).
pub const SURFACE_PRO_11_NATIVE_WIDTH: u32 = 2880;

/// Native panel height in pixels for Surface Pro 11 (`2880x1920`, 3:2 OLED).
pub const SURFACE_PRO_11_NATIVE_HEIGHT: u32 = 1920;

/// Parsed, bounds-validated Flattened Devicetree header (big-endian fields decoded to host order).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdtHeader {
    /// Total size of the DTB blob in bytes.
    pub totalsize: usize,
    /// Byte offset to the structure block.
    pub off_dt_struct: usize,
    /// Byte offset to the strings block.
    pub off_dt_strings: usize,
    /// Byte offset to the memory reservation block.
    pub off_mem_rsvmap: usize,
    /// FDT format version.
    pub version: u32,
    /// Last compatible FDT format version.
    pub last_comp_version: u32,
    /// Physical ID of the boot CPU.
    pub boot_cpuid_phys: u32,
    /// Byte length of the strings block.
    pub size_dt_strings: usize,
    /// Byte length of the structure block.
    pub size_dt_struct: usize,
}

/// Errors returned when validating an FDT header or Surface Pro 11 DTB payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdtError {
    /// Input slice is shorter than the 40-byte FDT header.
    TooShort,
    /// Input slice exceeds [`MAX_DTB_SIZE`].
    TooLarge,
    /// Leading magic does not equal [`FDT_MAGIC`].
    BadMagic,
    /// `totalsize` is smaller than [`FDT_HEADER_LEN`] or larger than the input slice.
    BadTotalSize,
    /// `version` or `last_comp_version` is incompatible with v16/v17 readers.
    UnsupportedVersion,
    /// A region offset or size overflows, is unaligned, or extends past `totalsize`.
    BoundsOverflow,
    /// Structure block framing or property string bounds are malformed.
    MalformedStruct,
    /// Required root `compatible` entry was not present in the DTB.
    MissingRootCompatible,
}

/// Exception-level handoff policy for Qualcomm Snapdragon X Elite (`X1E80100`) firmware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceEl2HandoffPolicy {
    /// Boot in whatever exception level firmware supplies (EL2 when unlocked, EL1 fallback).
    PreserveEl2,
    /// Refuse launch unless EL2 is active for hardware virtualization / KVM.
    RequireEl2ForKvm,
}

/// Computes a deterministic integer HiDPI GOP scale factor (`1..=3`) for a display mode.
///
/// Surface Pro 11 (`2880x1920`, `samsung,atna30dw01`) maps to `2x`.
#[must_use]
pub const fn recommended_gop_scale(width: u32, height: u32) -> u8 {
    if width > 3840 || height > 2560 {
        3
    } else if width >= 1920 || height >= 1280 {
        2
    } else {
        1
    }
}

fn read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = buf.get(off..end)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parses and strictly bounds-checks an FDT v16/v17 header against `dtb.len()`.
pub fn parse_and_validate_fdt_header(dtb: &[u8]) -> Result<FdtHeader, FdtError> {
    if dtb.len() < FDT_HEADER_LEN {
        return Err(FdtError::TooShort);
    }
    if dtb.len() > MAX_DTB_SIZE {
        return Err(FdtError::TooLarge);
    }
    let magic = read_be_u32(dtb, 0).ok_or(FdtError::TooShort)?;
    if magic != FDT_MAGIC {
        return Err(FdtError::BadMagic);
    }
    let totalsize = read_be_u32(dtb, 4).ok_or(FdtError::TooShort)? as usize;
    if totalsize < FDT_HEADER_LEN || totalsize > dtb.len() {
        return Err(FdtError::BadTotalSize);
    }
    let off_dt_struct = read_be_u32(dtb, 8).ok_or(FdtError::TooShort)? as usize;
    let off_dt_strings = read_be_u32(dtb, 12).ok_or(FdtError::TooShort)? as usize;
    let off_mem_rsvmap = read_be_u32(dtb, 16).ok_or(FdtError::TooShort)? as usize;
    let version = read_be_u32(dtb, 20).ok_or(FdtError::TooShort)?;
    let last_comp_version = read_be_u32(dtb, 24).ok_or(FdtError::TooShort)?;
    let boot_cpuid_phys = read_be_u32(dtb, 28).ok_or(FdtError::TooShort)?;
    let size_dt_strings = read_be_u32(dtb, 32).ok_or(FdtError::TooShort)? as usize;
    let size_dt_struct = read_be_u32(dtb, 36).ok_or(FdtError::TooShort)? as usize;

    if version < FDT_MIN_SUPPORTED_VERSION
        || last_comp_version > FDT_CURRENT_VERSION
        || version < last_comp_version
    {
        return Err(FdtError::UnsupportedVersion);
    }

    if off_mem_rsvmap < FDT_HEADER_LEN
        || !off_mem_rsvmap.is_multiple_of(8)
        || off_mem_rsvmap > totalsize
    {
        return Err(FdtError::BoundsOverflow);
    }
    if off_dt_struct < FDT_HEADER_LEN || !off_dt_struct.is_multiple_of(4) {
        return Err(FdtError::BoundsOverflow);
    }
    let struct_end = off_dt_struct
        .checked_add(size_dt_struct)
        .ok_or(FdtError::BoundsOverflow)?;
    if struct_end > totalsize {
        return Err(FdtError::BoundsOverflow);
    }
    if off_dt_strings < FDT_HEADER_LEN {
        return Err(FdtError::BoundsOverflow);
    }
    let strings_end = off_dt_strings
        .checked_add(size_dt_strings)
        .ok_or(FdtError::BoundsOverflow)?;
    if strings_end > totalsize {
        return Err(FdtError::BoundsOverflow);
    }

    Ok(FdtHeader {
        totalsize,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        version,
        last_comp_version,
        boot_cpuid_phys,
        size_dt_strings,
        size_dt_struct,
    })
}

fn align4(off: usize) -> Option<usize> {
    off.checked_add(3).map(|v| v & !3)
}

fn read_cstr(block: &[u8], off: usize) -> Option<&[u8]> {
    let tail = block.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..nul])
}

/// Checks whether the root node `compatible` stringlist contains `expected` verbatim.
///
/// Walks only root-node properties (bounded by [`MAX_FDT_ROOT_PROPS`]) without heap allocation.
pub fn root_compatible_matches(dtb: &[u8], expected: &str) -> Result<bool, FdtError> {
    let hdr = parse_and_validate_fdt_header(dtb)?;
    let struct_end = hdr
        .off_dt_struct
        .checked_add(hdr.size_dt_struct)
        .ok_or(FdtError::BoundsOverflow)?;
    let strings_end = hdr
        .off_dt_strings
        .checked_add(hdr.size_dt_strings)
        .ok_or(FdtError::BoundsOverflow)?;
    let structs = dtb
        .get(hdr.off_dt_struct..struct_end)
        .ok_or(FdtError::BoundsOverflow)?;
    let strings = dtb
        .get(hdr.off_dt_strings..strings_end)
        .ok_or(FdtError::BoundsOverflow)?;

    let mut pos = 0usize;
    loop {
        let tok = read_be_u32(structs, pos).ok_or(FdtError::MalformedStruct)?;
        pos = pos.checked_add(4).ok_or(FdtError::MalformedStruct)?;
        match tok {
            FDT_NOP => continue,
            FDT_BEGIN_NODE => break,
            _ => return Err(FdtError::MalformedStruct),
        }
    }
    // Root node name must be empty (single NUL byte, padded to 4 bytes).
    let root_name = read_cstr(structs, pos).ok_or(FdtError::MalformedStruct)?;
    if !root_name.is_empty() {
        return Err(FdtError::MalformedStruct);
    }
    pos = align4(
        pos.checked_add(root_name.len() + 1)
            .ok_or(FdtError::MalformedStruct)?,
    )
    .ok_or(FdtError::MalformedStruct)?;

    let mut props_seen = 0usize;
    while props_seen < MAX_FDT_ROOT_PROPS {
        let tok = read_be_u32(structs, pos).ok_or(FdtError::MalformedStruct)?;
        pos = pos.checked_add(4).ok_or(FdtError::MalformedStruct)?;
        match tok {
            FDT_NOP => continue,
            FDT_PROP => {
                props_seen += 1;
                let prop_len = read_be_u32(structs, pos).ok_or(FdtError::MalformedStruct)? as usize;
                let nameoff = read_be_u32(
                    structs,
                    pos.checked_add(4).ok_or(FdtError::MalformedStruct)?,
                )
                .ok_or(FdtError::MalformedStruct)? as usize;
                let val_start = pos.checked_add(8).ok_or(FdtError::MalformedStruct)?;
                let val_end = val_start
                    .checked_add(prop_len)
                    .ok_or(FdtError::MalformedStruct)?;
                let val = structs
                    .get(val_start..val_end)
                    .ok_or(FdtError::MalformedStruct)?;
                let prop_name = read_cstr(strings, nameoff).ok_or(FdtError::MalformedStruct)?;
                if prop_name == b"compatible" {
                    if prop_len == 0 || *val.last().unwrap_or(&1) != 0 {
                        return Err(FdtError::MalformedStruct);
                    }
                    if val
                        .split(|&b| b == 0)
                        .any(|entry| entry == expected.as_bytes())
                    {
                        return Ok(true);
                    }
                }
                pos = align4(val_end).ok_or(FdtError::MalformedStruct)?;
            }
            FDT_BEGIN_NODE | FDT_END_NODE | FDT_END => return Ok(false),
            _ => return Err(FdtError::MalformedStruct),
        }
    }
    Ok(false)
}

/// Validates a Surface Pro 11 (`X1E80100`, `denali-oled`) DTB header and required compatibles.
pub fn validate_surface_pro_11_dtb(dtb: &[u8]) -> Result<FdtHeader, FdtError> {
    let hdr = parse_and_validate_fdt_header(dtb)?;
    for required in ["microsoft,denali-oled", "qcom,x1e80100"] {
        if !root_compatible_matches(dtb, required)? {
            return Err(FdtError::MissingRootCompatible);
        }
    }
    Ok(hdr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_dtb(compatibles: &[&str]) -> [u8; 256] {
        let mut buf = [0u8; 256];
        let strings = b"compatible\0";
        let mut prop_val = [0u8; 96];
        let mut vlen = 0usize;
        for c in compatibles {
            let bytes = c.as_bytes();
            prop_val[vlen..vlen + bytes.len()].copy_from_slice(bytes);
            vlen += bytes.len();
            prop_val[vlen] = 0;
            vlen += 1;
        }
        let vlen_aligned = (vlen + 3) & !3;

        // Structure block at offset 56 (16-byte rsvmap terminator at 40..56).
        let off_rsv = 40usize;
        let off_struct = 56usize;
        let mut p = off_struct;
        buf[p..p + 4].copy_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
        p += 4;
        buf[p..p + 4].copy_from_slice(&0u32.to_be_bytes()); // empty root name + pad
        p += 4;
        buf[p..p + 4].copy_from_slice(&FDT_PROP.to_be_bytes());
        p += 4;
        buf[p..p + 4].copy_from_slice(&(vlen as u32).to_be_bytes());
        p += 4;
        buf[p..p + 4].copy_from_slice(&0u32.to_be_bytes()); // nameoff = 0 ("compatible")
        p += 4;
        buf[p..p + vlen].copy_from_slice(&prop_val[..vlen]);
        p += vlen_aligned;
        buf[p..p + 4].copy_from_slice(&FDT_END_NODE.to_be_bytes());
        p += 4;
        buf[p..p + 4].copy_from_slice(&FDT_END.to_be_bytes());
        p += 4;
        let size_struct = p - off_struct;

        let off_strings = p;
        buf[off_strings..off_strings + strings.len()].copy_from_slice(strings);
        let size_strings = strings.len();
        let total = off_strings + size_strings;

        buf[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&(total as u32).to_be_bytes());
        buf[8..12].copy_from_slice(&(off_struct as u32).to_be_bytes());
        buf[12..16].copy_from_slice(&(off_strings as u32).to_be_bytes());
        buf[16..20].copy_from_slice(&(off_rsv as u32).to_be_bytes());
        buf[20..24].copy_from_slice(&FDT_CURRENT_VERSION.to_be_bytes());
        buf[24..28].copy_from_slice(&FDT_MIN_SUPPORTED_VERSION.to_be_bytes());
        buf[28..32].copy_from_slice(&0u32.to_be_bytes());
        buf[32..36].copy_from_slice(&(size_strings as u32).to_be_bytes());
        buf[36..40].copy_from_slice(&(size_struct as u32).to_be_bytes());
        buf
    }

    #[test]
    fn validates_surface_pro_11_dtb_and_compatibles() {
        let dtb = build_test_dtb(SURFACE_PRO_11_COMPATIBLES);
        let hdr = validate_surface_pro_11_dtb(&dtb).unwrap();
        assert_eq!(hdr.version, 17);
        assert_eq!(hdr.last_comp_version, 16);
        assert!(root_compatible_matches(&dtb, "microsoft,denali").unwrap());
        assert!(!root_compatible_matches(&dtb, "qcom,sc8280xp").unwrap());
    }

    #[test]
    fn rejects_invalid_headers_and_wrong_compatible() {
        assert_eq!(
            parse_and_validate_fdt_header(&[0u8; 39]),
            Err(FdtError::TooShort)
        );

        let mut bad_magic = build_test_dtb(SURFACE_PRO_11_COMPATIBLES);
        bad_magic[0] = 0xde;
        assert_eq!(
            parse_and_validate_fdt_header(&bad_magic),
            Err(FdtError::BadMagic)
        );

        let mut bad_total = build_test_dtb(SURFACE_PRO_11_COMPATIBLES);
        bad_total[4..8].copy_from_slice(&999u32.to_be_bytes());
        assert_eq!(
            parse_and_validate_fdt_header(&bad_total),
            Err(FdtError::BadTotalSize)
        );

        let mut bad_ver = build_test_dtb(SURFACE_PRO_11_COMPATIBLES);
        bad_ver[20..24].copy_from_slice(&15u32.to_be_bytes());
        assert_eq!(
            parse_and_validate_fdt_header(&bad_ver),
            Err(FdtError::UnsupportedVersion)
        );

        let mut bad_align = build_test_dtb(SURFACE_PRO_11_COMPATIBLES);
        bad_align[8..12].copy_from_slice(&57u32.to_be_bytes());
        assert_eq!(
            parse_and_validate_fdt_header(&bad_align),
            Err(FdtError::BoundsOverflow)
        );

        let mut bad_overflow = build_test_dtb(SURFACE_PRO_11_COMPATIBLES);
        bad_overflow[36..40].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            parse_and_validate_fdt_header(&bad_overflow),
            Err(FdtError::BoundsOverflow)
        );

        let wrong_board = build_test_dtb(&["vendor,other-board"]);
        assert_eq!(
            validate_surface_pro_11_dtb(&wrong_board),
            Err(FdtError::MissingRootCompatible)
        );
    }

    #[test]
    fn computes_surface_pro_11_hidpi_gop_scale() {
        assert_eq!(recommended_gop_scale(1280, 800), 1);
        assert_eq!(
            recommended_gop_scale(SURFACE_PRO_11_NATIVE_WIDTH, SURFACE_PRO_11_NATIVE_HEIGHT),
            2
        );
        assert_eq!(recommended_gop_scale(5120, 2880), 3);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fdt_header_bounds_never_overflow_or_panic() {
        let dtb: [u8; FDT_HEADER_LEN] = kani::any();
        if let Ok(hdr) = parse_and_validate_fdt_header(&dtb) {
            assert!(hdr.totalsize >= FDT_HEADER_LEN);
            assert!(hdr.totalsize <= dtb.len());
            assert!(hdr.off_mem_rsvmap >= FDT_HEADER_LEN);
            assert!(hdr.off_mem_rsvmap % 8 == 0);
            assert!(hdr.off_mem_rsvmap <= hdr.totalsize);
            assert!(hdr.off_dt_struct >= FDT_HEADER_LEN);
            assert!(hdr.off_dt_struct % 4 == 0);
            assert!(hdr.off_dt_struct + hdr.size_dt_struct <= hdr.totalsize);
            assert!(hdr.off_dt_strings >= FDT_HEADER_LEN);
            assert!(hdr.off_dt_strings + hdr.size_dt_strings <= hdr.totalsize);
            assert!(hdr.version >= FDT_MIN_SUPPORTED_VERSION);
            assert!(hdr.version >= hdr.last_comp_version);
        }
    }

    #[kani::proof]
    fn kani_fdt_header_rejects_short_buf_and_bad_magic() {
        let mut dtb: [u8; FDT_HEADER_LEN] = kani::any();
        let short_len: usize = kani::any();
        if short_len < FDT_HEADER_LEN {
            assert_eq!(
                parse_and_validate_fdt_header(&dtb[..short_len]),
                Err(FdtError::TooShort)
            );
        }
        dtb[0] = 0x00;
        assert_eq!(parse_and_validate_fdt_header(&dtb), Err(FdtError::BadMagic));
    }

    #[kani::proof]
    fn kani_gop_scale_always_in_range() {
        let width: u32 = kani::any();
        let height: u32 = kani::any();
        let scale = recommended_gop_scale(width, height);
        assert!(scale >= 1 && scale <= 3);
    }
}

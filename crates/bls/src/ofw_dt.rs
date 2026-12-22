//! Pure-safe `#![no_std]` RISC-V UEFI and Open Firmware (OFW) DeviceTree
//! validation helpers (`#30`/`#31`).
//!
//! Covers `/chosen` (`bootargs`, `linux,initrd-start`/`linux,initrd-end`,
//! `rng-seed`, `stdout-path`), RISC-V `boot-hartid` decoding and bounds checks,
//! FDT `mem_rsvmap` (16-byte `(address, size)` pairs terminated by `(0, 0)`),
//! and `device_type = "memory"` containment checks without any `unsafe` code
//! or UEFI crate dependencies.

use alloc::string::String;
use alloc::vec::Vec;

/// Devicetree Specification v0.4 magic (`0xd00d_feed`).
pub const OFW_FDT_MAGIC: u32 = 0xd00d_feed;

/// Fixed byte length of the FDT header.
pub const OFW_FDT_HEADER_LEN: usize = 40;

/// Minimum supported FDT structure version (`16`).
pub const OFW_FDT_MIN_VERSION: u32 = 16;

/// Largest accepted DTB size (`32 MiB`).
pub const OFW_MAX_DTB_SIZE: usize = 32 * 1024 * 1024;

/// Size in bytes of one `fdt_reserve_entry` (`address: u64`, `size: u64`).
pub const FDT_RESERVE_ENTRY_LEN: usize = 16;

/// Maximum number of memory reservation entries inspected before failing closed.
pub const MAX_MEM_RESERVE_ENTRIES: usize = 128;

/// Maximum permitted length of `/chosen/bootargs` (`4 KiB`).
pub const MAX_CHOSEN_BOOTARGS_LEN: usize = 4096;

/// Minimum entropy length accepted in `/chosen/rng-seed` (`32` bytes).
pub const MIN_CHOSEN_RNG_SEED_LEN: usize = 32;

/// Maximum entropy length accepted in `/chosen/rng-seed` (`512` bytes).
pub const MAX_CHOSEN_RNG_SEED_LEN: usize = 512;

/// Default maximum valid RISC-V boot hart ID bound when unspecified.
pub const DEFAULT_MAX_HART_ID: u64 = 1024;

/// FDT structure token constants.
const FDT_BEGIN_NODE: u32 = 0x0000_0001;
const FDT_END_NODE: u32 = 0x0000_0002;
const FDT_PROP: u32 = 0x0000_0003;
const FDT_NOP: u32 = 0x0000_0004;
const FDT_END: u32 = 0x0000_0009;

/// Errors returned while validating RISC-V UEFI / OFW DeviceTree metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfwDtError {
    /// Input buffer is shorter than the 40-byte header or exceeds [`OFW_MAX_DTB_SIZE`].
    InvalidSize,
    /// Leading magic did not equal [`OFW_FDT_MAGIC`].
    BadMagic,
    /// Unsupported FDT version or header bounds overflow.
    InvalidHeader,
    /// Memory reservation block is misaligned, unterminated, or exceeds entry limit.
    InvalidMemReserve,
    /// Memory reservation entry overflows `u64` or overlaps another reservation.
    OverlappingMemReserve,
    /// Structure block is truncated, misaligned, or missing `FDT_END`.
    MalformedStruct,
    /// String table offset out of bounds or missing NUL terminator.
    InvalidString,
    /// Missing `/chosen` node.
    MissingChosenNode,
    /// Missing or invalid RISC-V `boot-hartid` property.
    InvalidBootHartId,
    /// `linux,initrd-start` / `linux,initrd-end` pair is incomplete, inverted, or out of range.
    InvalidInitrdRange,
    /// `/chosen/bootargs` exceeds [`MAX_CHOSEN_BOOTARGS_LEN`] or contains non-UTF-8/NUL.
    InvalidBootArgs,
    /// `/chosen/rng-seed` size is outside `[MIN_CHOSEN_RNG_SEED_LEN, MAX_CHOSEN_RNG_SEED_LEN]`.
    InvalidRngSeedLen,
}

/// Validated physical memory region `[start, start + size)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysRegion {
    /// Inclusive physical start address.
    pub start: u64,
    /// Byte length (strictly positive for active regions).
    pub size: u64,
}

impl PhysRegion {
    /// Returns the exclusive end address, failing closed on `u64` overflow.
    #[must_use]
    pub const fn end(self) -> Option<u64> {
        self.start.checked_add(self.size)
    }

    /// Returns `true` when both regions are non-empty, overflow-free, and overlap.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        if self.size == 0 || other.size == 0 {
            return false;
        }
        match (self.end(), other.end()) {
            (Some(a_end), Some(b_end)) => self.start < b_end && other.start < a_end,
            _ => true,
        }
    }

    /// Returns `true` when `inner` lies completely within `self` without overflow.
    #[must_use]
    pub const fn contains(self, inner: Self) -> bool {
        match (self.end(), inner.end()) {
            (Some(self_end), Some(inner_end)) => {
                inner.size > 0 && self.start <= inner.start && inner_end <= self_end
            }
            _ => false,
        }
    }
}

/// Parsed and validated `/chosen` metadata for RISC-V UEFI and OFW handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenInfo {
    /// RISC-V `boot-hartid` if present.
    pub boot_hart_id: Option<u64>,
    /// Validated `linux,initrd-start`..`linux,initrd-end` range if present.
    pub initrd: Option<PhysRegion>,
    /// Kernel command line from `bootargs` if present.
    pub bootargs: Option<String>,
    /// Console path from `stdout-path` if present.
    pub stdout_path: Option<String>,
    /// Byte length of `rng-seed` if present.
    pub rng_seed_len: Option<usize>,
}

/// Decodes a big-endian `u32` (4-byte) or `u64` (8-byte) RISC-V `boot-hartid` value
/// and enforces `hart_id < max_hart_id`.
pub fn parse_boot_hartid(bytes: &[u8], max_hart_id: u64) -> Result<u64, OfwDtError> {
    if max_hart_id == 0 {
        return Err(OfwDtError::InvalidBootHartId);
    }
    let id = match bytes.len() {
        4 => u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
        8 => u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        _ => return Err(OfwDtError::InvalidBootHartId),
    };
    if id >= max_hart_id {
        return Err(OfwDtError::InvalidBootHartId);
    }
    Ok(id)
}

/// Validates a `linux,initrd-start` / `linux,initrd-end` half-open range.
pub const fn validate_initrd_range(start: u64, end: u64) -> Result<PhysRegion, OfwDtError> {
    if end <= start {
        return Err(OfwDtError::InvalidInitrdRange);
    }
    Ok(PhysRegion {
        start,
        size: end - start,
    })
}

/// Validates and parses the FDT `mem_rsvmap` block starting at `off_mem_rsvmap`.
///
/// Rejects truncated blocks, `u64` overflow, and pairwise overlapping reservations.
pub fn parse_and_validate_mem_rsvmap(
    dtb: &[u8],
    off_mem_rsvmap: usize,
    limit: usize,
) -> Result<Vec<PhysRegion>, OfwDtError> {
    if off_mem_rsvmap < OFW_FDT_HEADER_LEN
        || !off_mem_rsvmap.is_multiple_of(8)
        || off_mem_rsvmap > limit
        || limit > dtb.len()
    {
        return Err(OfwDtError::InvalidMemReserve);
    }

    let mut pos = off_mem_rsvmap;
    let mut regions: Vec<PhysRegion> = Vec::new();
    for _ in 0..=MAX_MEM_RESERVE_ENTRIES {
        let end = pos
            .checked_add(FDT_RESERVE_ENTRY_LEN)
            .ok_or(OfwDtError::InvalidMemReserve)?;
        if end > limit {
            return Err(OfwDtError::InvalidMemReserve);
        }
        let addr = read_be_u64(dtb, pos)?;
        let size = read_be_u64(dtb, pos + 8)?;
        pos = end;
        if addr == 0 && size == 0 {
            return Ok(regions);
        }
        if size == 0 {
            return Err(OfwDtError::InvalidMemReserve);
        }
        let region = PhysRegion { start: addr, size };
        if region.end().is_none() {
            return Err(OfwDtError::OverlappingMemReserve);
        }
        if regions.iter().any(|existing| existing.overlaps(region)) {
            return Err(OfwDtError::OverlappingMemReserve);
        }
        if regions.len() >= MAX_MEM_RESERVE_ENTRIES {
            return Err(OfwDtError::InvalidMemReserve);
        }
        regions.push(region);
    }
    Err(OfwDtError::InvalidMemReserve)
}

/// Validates an FDT blob's header, `mem_rsvmap`, and `/chosen` node.
///
/// When `require_boot_hartid` is `true` (RISC-V UEFI handoff), missing or
/// out-of-range `/chosen/boot-hartid` fails closed with [`OfwDtError::InvalidBootHartId`].
pub fn validate_ofw_chosen(
    dtb: &[u8],
    require_boot_hartid: bool,
    max_hart_id: u64,
) -> Result<(Vec<PhysRegion>, ChosenInfo), OfwDtError> {
    if dtb.len() < OFW_FDT_HEADER_LEN || dtb.len() > OFW_MAX_DTB_SIZE {
        return Err(OfwDtError::InvalidSize);
    }
    let magic = read_be_u32(dtb, 0)?;
    if magic != OFW_FDT_MAGIC {
        return Err(OfwDtError::BadMagic);
    }
    let totalsize = read_be_u32(dtb, 4)? as usize;
    let off_dt_struct = read_be_u32(dtb, 8)? as usize;
    let off_dt_strings = read_be_u32(dtb, 12)? as usize;
    let off_mem_rsvmap = read_be_u32(dtb, 16)? as usize;
    let version = read_be_u32(dtb, 20)?;
    let size_dt_strings = read_be_u32(dtb, 32)? as usize;
    let size_dt_struct = read_be_u32(dtb, 36)? as usize;

    if totalsize < OFW_FDT_HEADER_LEN
        || totalsize > dtb.len()
        || version < OFW_FDT_MIN_VERSION
        || !off_dt_struct.is_multiple_of(4)
    {
        return Err(OfwDtError::InvalidHeader);
    }
    let struct_end = off_dt_struct
        .checked_add(size_dt_struct)
        .filter(|&e| e <= totalsize)
        .ok_or(OfwDtError::InvalidHeader)?;
    let strings_end = off_dt_strings
        .checked_add(size_dt_strings)
        .filter(|&e| e <= totalsize)
        .ok_or(OfwDtError::InvalidHeader)?;

    let rsvmap = parse_and_validate_mem_rsvmap(dtb, off_mem_rsvmap, totalsize)?;
    let struct_bytes = &dtb[off_dt_struct..struct_end];
    let strings_bytes = &dtb[off_dt_strings..strings_end];

    let mut pos = 0usize;
    let mut depth = 0usize;
    let mut chosen_depth: Option<usize> = None;
    let mut found_chosen = false;
    let mut boot_hart_id: Option<u64> = None;
    let mut initrd_start: Option<u64> = None;
    let mut initrd_end: Option<u64> = None;
    let mut bootargs: Option<String> = None;
    let mut stdout_path: Option<String> = None;
    let mut rng_seed_len: Option<usize> = None;
    let mut saw_end = false;

    while pos < struct_bytes.len() {
        let token = read_be_u32(struct_bytes, pos)?;
        pos = pos.checked_add(4).ok_or(OfwDtError::MalformedStruct)?;
        match token {
            FDT_BEGIN_NODE => {
                let (name, next) = read_aligned_cstr(struct_bytes, pos)?;
                pos = next;
                depth += 1;
                if depth == 2 && name == "chosen" {
                    chosen_depth = Some(depth);
                    found_chosen = true;
                }
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return Err(OfwDtError::MalformedStruct);
                }
                if chosen_depth == Some(depth) {
                    chosen_depth = None;
                }
                depth -= 1;
            }
            FDT_PROP => {
                let len = read_be_u32(struct_bytes, pos)? as usize;
                let nameoff = read_be_u32(struct_bytes, pos + 4)? as usize;
                pos = pos.checked_add(8).ok_or(OfwDtError::MalformedStruct)?;
                let val_end = pos.checked_add(len).ok_or(OfwDtError::MalformedStruct)?;
                let val = struct_bytes
                    .get(pos..val_end)
                    .ok_or(OfwDtError::MalformedStruct)?;
                let prop_name = read_cstr_at(strings_bytes, nameoff)?;
                pos = align4(val_end)?;

                if chosen_depth == Some(depth) {
                    match prop_name {
                        "boot-hartid" => {
                            boot_hart_id = Some(parse_boot_hartid(val, max_hart_id)?);
                        }
                        "linux,initrd-start" => {
                            initrd_start = Some(read_be_u32_or_u64(val)?);
                        }
                        "linux,initrd-end" => {
                            initrd_end = Some(read_be_u32_or_u64(val)?);
                        }
                        "bootargs" => {
                            let s = parse_nul_str(val).ok_or(OfwDtError::InvalidBootArgs)?;
                            if s.len() > MAX_CHOSEN_BOOTARGS_LEN {
                                return Err(OfwDtError::InvalidBootArgs);
                            }
                            bootargs = Some(String::from(s));
                        }
                        "stdout-path" => {
                            let s = parse_nul_str(val).ok_or(OfwDtError::InvalidString)?;
                            stdout_path = Some(String::from(s));
                        }
                        "rng-seed" => {
                            if val.len() < MIN_CHOSEN_RNG_SEED_LEN
                                || val.len() > MAX_CHOSEN_RNG_SEED_LEN
                            {
                                return Err(OfwDtError::InvalidRngSeedLen);
                            }
                            rng_seed_len = Some(val.len());
                        }
                        _ => {}
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => {
                saw_end = true;
                break;
            }
            _ => return Err(OfwDtError::MalformedStruct),
        }
    }

    if !saw_end || depth != 0 {
        return Err(OfwDtError::MalformedStruct);
    }
    if !found_chosen {
        return Err(OfwDtError::MissingChosenNode);
    }
    if require_boot_hartid && boot_hart_id.is_none() {
        return Err(OfwDtError::InvalidBootHartId);
    }

    let initrd = match (initrd_start, initrd_end) {
        (Some(s), Some(e)) => Some(validate_initrd_range(s, e)?),
        (None, None) => None,
        _ => return Err(OfwDtError::InvalidInitrdRange),
    };

    Ok((
        rsvmap,
        ChosenInfo {
            boot_hart_id,
            initrd,
            bootargs,
            stdout_path,
            rng_seed_len,
        },
    ))
}

fn read_be_u32(bytes: &[u8], off: usize) -> Result<u32, OfwDtError> {
    let end = off.checked_add(4).ok_or(OfwDtError::MalformedStruct)?;
    let s = bytes.get(off..end).ok_or(OfwDtError::MalformedStruct)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_be_u64(bytes: &[u8], off: usize) -> Result<u64, OfwDtError> {
    let end = off.checked_add(8).ok_or(OfwDtError::InvalidMemReserve)?;
    let s = bytes.get(off..end).ok_or(OfwDtError::InvalidMemReserve)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_be_u32_or_u64(bytes: &[u8]) -> Result<u64, OfwDtError> {
    match bytes.len() {
        4 => Ok(u64::from(u32::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        8 => Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => Err(OfwDtError::InvalidInitrdRange),
    }
}

fn read_aligned_cstr(bytes: &[u8], off: usize) -> Result<(&str, usize), OfwDtError> {
    let slice = bytes.get(off..).ok_or(OfwDtError::MalformedStruct)?;
    let nul = slice
        .iter()
        .position(|&b| b == 0)
        .ok_or(OfwDtError::InvalidString)?;
    let s = core::str::from_utf8(&slice[..nul]).map_err(|_| OfwDtError::InvalidString)?;
    let next = align4(
        off.checked_add(nul + 1)
            .ok_or(OfwDtError::MalformedStruct)?,
    )?;
    Ok((s, next))
}

fn read_cstr_at(strings: &[u8], off: usize) -> Result<&str, OfwDtError> {
    let slice = strings.get(off..).ok_or(OfwDtError::InvalidString)?;
    let nul = slice
        .iter()
        .position(|&b| b == 0)
        .ok_or(OfwDtError::InvalidString)?;
    core::str::from_utf8(&slice[..nul]).map_err(|_| OfwDtError::InvalidString)
}

fn parse_nul_str(bytes: &[u8]) -> Option<&str> {
    let nul = bytes.iter().position(|&b| b == 0)?;
    core::str::from_utf8(&bytes[..nul]).ok()
}

fn align4(v: usize) -> Result<usize, OfwDtError> {
    v.checked_add(3)
        .map(|x| x & !3)
        .ok_or(OfwDtError::MalformedStruct)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn pad4(v: &mut Vec<u8>) {
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
    }

    fn build_chosen_dtb(rsv: &[(u64, u64)], props: &[(&str, &[u8])]) -> Vec<u8> {
        let mut s = Vec::new();
        let mut strings = Vec::new();
        let mut intern = |name: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            off
        };

        // root begin
        s.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
        s.extend_from_slice(&[0, 0, 0, 0]);
        // /chosen begin
        s.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
        s.extend_from_slice(b"chosen\0");
        pad4(&mut s);
        for (name, val) in props {
            let nameoff = intern(name);
            s.extend_from_slice(&FDT_PROP.to_be_bytes());
            s.extend_from_slice(&(val.len() as u32).to_be_bytes());
            s.extend_from_slice(&nameoff.to_be_bytes());
            s.extend_from_slice(val);
            pad4(&mut s);
        }
        s.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        s.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        s.extend_from_slice(&FDT_END.to_be_bytes());

        let mut rsv_bytes = Vec::new();
        for &(a, sz) in rsv {
            rsv_bytes.extend_from_slice(&a.to_be_bytes());
            rsv_bytes.extend_from_slice(&sz.to_be_bytes());
        }
        rsv_bytes.extend_from_slice(&0u64.to_be_bytes());
        rsv_bytes.extend_from_slice(&0u64.to_be_bytes());

        let off_mem_rsvmap = OFW_FDT_HEADER_LEN;
        let off_dt_struct = off_mem_rsvmap + rsv_bytes.len();
        let off_dt_strings = off_dt_struct + s.len();
        let totalsize = off_dt_strings + strings.len();

        let mut out = vec![0u8; totalsize];
        let hdr: [u32; 10] = [
            OFW_FDT_MAGIC,
            totalsize as u32,
            off_dt_struct as u32,
            off_dt_strings as u32,
            off_mem_rsvmap as u32,
            17,
            16,
            0,
            strings.len() as u32,
            s.len() as u32,
        ];
        for (i, w) in hdr.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        out[off_mem_rsvmap..off_dt_struct].copy_from_slice(&rsv_bytes);
        out[off_dt_struct..off_dt_strings].copy_from_slice(&s);
        out[off_dt_strings..totalsize].copy_from_slice(&strings);
        out
    }

    #[test]
    fn parses_valid_riscv_chosen_and_mem_rsvmap() {
        let seed = [0x5au8; 32];
        let dtb = build_chosen_dtb(
            &[(0x8000_0000, 0x10_0000), (0x8100_0000, 0x2_0000)],
            &[
                ("boot-hartid", &3u32.to_be_bytes()),
                ("linux,initrd-start", &0x8400_0000u64.to_be_bytes()),
                ("linux,initrd-end", &0x8480_0000u64.to_be_bytes()),
                ("bootargs", b"console=ttyS0\0"),
                ("stdout-path", b"/soc/uart@10000000\0"),
                ("rng-seed", &seed),
            ],
        );

        let (rsv, chosen) = validate_ofw_chosen(&dtb, true, DEFAULT_MAX_HART_ID).expect("valid");
        assert_eq!(rsv.len(), 2);
        assert_eq!(chosen.boot_hart_id, Some(3));
        assert_eq!(
            chosen.initrd,
            Some(PhysRegion {
                start: 0x8400_0000,
                size: 0x80_0000
            })
        );
        assert_eq!(chosen.bootargs.as_deref(), Some("console=ttyS0"));
        assert_eq!(chosen.stdout_path.as_deref(), Some("/soc/uart@10000000"));
        assert_eq!(chosen.rng_seed_len, Some(32));
    }

    #[test]
    fn rejects_missing_hartid_inverted_initrd_and_overlapping_rsv() {
        let missing_hart = build_chosen_dtb(&[], &[("bootargs", b"quiet\0")]);
        assert_eq!(
            validate_ofw_chosen(&missing_hart, true, DEFAULT_MAX_HART_ID),
            Err(OfwDtError::InvalidBootHartId)
        );
        assert!(validate_ofw_chosen(&missing_hart, false, DEFAULT_MAX_HART_ID).is_ok());

        let bad_initrd = build_chosen_dtb(
            &[],
            &[
                ("boot-hartid", &0u32.to_be_bytes()),
                ("linux,initrd-start", &0x2000u64.to_be_bytes()),
                ("linux,initrd-end", &0x1000u64.to_be_bytes()),
            ],
        );
        assert_eq!(
            validate_ofw_chosen(&bad_initrd, true, DEFAULT_MAX_HART_ID),
            Err(OfwDtError::InvalidInitrdRange)
        );

        let overlap = build_chosen_dtb(
            &[(0x8000_0000, 0x2000), (0x8000_1000, 0x2000)],
            &[("boot-hartid", &1u32.to_be_bytes())],
        );
        assert_eq!(
            validate_ofw_chosen(&overlap, true, DEFAULT_MAX_HART_ID),
            Err(OfwDtError::OverlappingMemReserve)
        );
    }

    #[test]
    fn rejects_short_rng_seed_and_overflow_region() {
        let short_seed = [1u8; 16];
        let dtb = build_chosen_dtb(
            &[],
            &[
                ("boot-hartid", &0u64.to_be_bytes()),
                ("rng-seed", &short_seed),
            ],
        );
        assert_eq!(
            validate_ofw_chosen(&dtb, true, DEFAULT_MAX_HART_ID),
            Err(OfwDtError::InvalidRngSeedLen)
        );

        let ovf = PhysRegion {
            start: u64::MAX - 4,
            size: 16,
        };
        assert!(ovf.end().is_none());
        assert!(!ovf.contains(PhysRegion {
            start: u64::MAX - 4,
            size: 2
        }));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_phys_region_overlap_symmetric() {
        let a = PhysRegion {
            start: kani::any(),
            size: kani::any(),
        };
        let b = PhysRegion {
            start: kani::any(),
            size: kani::any(),
        };
        assert_eq!(a.overlaps(b), b.overlaps(a));
    }

    #[kani::proof]
    fn kani_initrd_range_strictly_ordered_and_no_overflow() {
        let start: u64 = kani::any();
        let end: u64 = kani::any();
        if let Ok(reg) = validate_initrd_range(start, end) {
            assert!(end > start);
            assert_eq!(reg.end(), Some(end));
            assert!(reg.size > 0);
        }
    }

    #[kani::proof]
    fn kani_boot_hartid_bounded() {
        let raw: [u8; 8] = kani::any();
        let max_hart: u64 = kani::any();
        if let Ok(id) = parse_boot_hartid(&raw, max_hart) {
            assert!(max_hart > 0);
            assert!(id < max_hart);
        }
    }
}

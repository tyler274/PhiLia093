//! Pure-safe, checked Multiboot2 ELF64 and address-tag segment loading & page validation.
//!
//! Zero `unsafe`, zero heap allocation (`core` only).

use crate::{Multiboot2Error, ParsedHeader};

/// Maximum number of `PT_LOAD` / address-tag segments accepted in a single image.
pub const MAX_LOAD_SEGMENTS: usize = 16;

/// Hardware page granularity enforced for segment non-overlap checks (`4 KiB`).
pub const SEGMENT_PAGE_SIZE: u64 = 4096;

/// ELF magic prefix (`\x7fELF`).
const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
/// ELF class byte: 64-bit.
const ELF_CLASS_64: u8 = 2;
/// ELF data byte: little-endian.
const ELF_DATA_LE: u8 = 1;
/// ELF program header type: loadable segment (`PT_LOAD`).
const PT_LOAD: u32 = 1;
/// Minimum ELF64 header size in bytes.
const ELF64_HEADER_LEN: usize = 64;
/// Minimum ELF64 program header entry size in bytes.
const ELF64_PHDR_MIN_LEN: usize = 56;

/// Validated loadable segment mapping `[file_offset, file_offset + file_size)` into
/// physical region `[phys_addr, phys_addr + mem_size)` with zero-filled BSS tail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegment {
    /// Byte offset of segment payload within the source image buffer.
    pub file_offset: usize,
    /// Number of initialized bytes to copy from the source image buffer.
    pub file_size: usize,
    /// Target physical load address (must be non-zero).
    pub phys_addr: u64,
    /// Total in-memory footprint including trailing zero-initialized BSS (`>= file_size`).
    pub mem_size: u64,
}

impl LoadSegment {
    /// Empty placeholder slot used in fixed-size [`SegmentPlan`] arrays.
    pub const EMPTY: Self = Self {
        file_offset: 0,
        file_size: 0,
        phys_addr: 0,
        mem_size: 0,
    };

    /// Returns the overflow-safe, 4 KiB page-aligned half-open range `[page_start, page_end)`.
    pub const fn page_range(&self) -> Result<(u64, u64), Multiboot2Error> {
        if self.phys_addr == 0 || self.mem_size == 0 {
            return Err(Multiboot2Error::InvalidSegment);
        }
        let Some(byte_end) = self.phys_addr.checked_add(self.mem_size) else {
            return Err(Multiboot2Error::Overflow);
        };
        let mask = SEGMENT_PAGE_SIZE - 1;
        let page_start = self.phys_addr & !mask;
        let Some(rounded) = byte_end.checked_add(mask) else {
            return Err(Multiboot2Error::Overflow);
        };
        let page_end = rounded & !mask;
        Ok((page_start, page_end))
    }

    /// Returns `true` when `addr` falls within `[phys_addr, phys_addr + mem_size)`.
    #[must_use]
    pub const fn contains_addr(&self, addr: u64) -> bool {
        let Some(end) = self.phys_addr.checked_add(self.mem_size) else {
            return false;
        };
        addr >= self.phys_addr && addr < end
    }
}

/// Checks whether two byte intervals overlap at 4 KiB page granularity (overflow-safe).
pub const fn page_ranges_overlap(
    a_start: u64,
    a_len: u64,
    b_start: u64,
    b_len: u64,
) -> Result<bool, Multiboot2Error> {
    if a_len == 0 || b_len == 0 {
        return Ok(false);
    }
    let mask = SEGMENT_PAGE_SIZE - 1;
    let Some(a_end_raw) = a_start.checked_add(a_len) else {
        return Err(Multiboot2Error::Overflow);
    };
    let Some(a_end_round) = a_end_raw.checked_add(mask) else {
        return Err(Multiboot2Error::Overflow);
    };
    let Some(b_end_raw) = b_start.checked_add(b_len) else {
        return Err(Multiboot2Error::Overflow);
    };
    let Some(b_end_round) = b_end_raw.checked_add(mask) else {
        return Err(Multiboot2Error::Overflow);
    };
    let a_ps = a_start & !mask;
    let a_pe = a_end_round & !mask;
    let b_ps = b_start & !mask;
    let b_pe = b_end_round & !mask;
    Ok(a_ps < b_pe && b_ps < a_pe)
}

/// Bounded, validated segment-loading plan for a Multiboot2 kernel image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentPlan {
    /// Physical entry point verified to lie within one of the loaded segments.
    pub entry_phys: u64,
    /// Fixed array of segment slots; entries `[..count]` are active.
    pub segments: [LoadSegment; MAX_LOAD_SEGMENTS],
    /// Number of populated segments (`1..=MAX_LOAD_SEGMENTS`).
    pub count: usize,
}

impl SegmentPlan {
    /// Returns the slice of active loaded segments.
    #[must_use]
    pub fn active(&self) -> &[LoadSegment] {
        &self.segments[..self.count.min(MAX_LOAD_SEGMENTS)]
    }

    /// Validates all segments for bounds, `mem_size >= file_size`, overflow freedom,
    /// pairwise 4 KiB page non-overlap, and entry-point containment.
    pub fn validate(&self, image_len: usize) -> Result<(), Multiboot2Error> {
        if self.count == 0 || self.count > MAX_LOAD_SEGMENTS || self.entry_phys == 0 {
            return Err(Multiboot2Error::InvalidSegment);
        }
        let segs = &self.segments[..self.count];
        let mut entry_covered = false;
        let mut i = 0usize;
        while i < segs.len() {
            let s = segs[i];
            if s.phys_addr == 0 || s.mem_size == 0 {
                return Err(Multiboot2Error::InvalidSegment);
            }
            if s.mem_size < s.file_size as u64 {
                return Err(Multiboot2Error::InvalidSegment);
            }
            let Some(file_end) = s.file_offset.checked_add(s.file_size) else {
                return Err(Multiboot2Error::Overflow);
            };
            if file_end > image_len {
                return Err(Multiboot2Error::SegmentOutOfBounds);
            }
            let _ = s.page_range()?;
            if s.contains_addr(self.entry_phys) {
                entry_covered = true;
            }
            let mut j = i + 1;
            while j < segs.len() {
                if page_ranges_overlap(
                    s.phys_addr,
                    s.mem_size,
                    segs[j].phys_addr,
                    segs[j].mem_size,
                )? {
                    return Err(Multiboot2Error::OverlappingSegments);
                }
                j += 1;
            }
            i += 1;
        }
        if !entry_covered {
            return Err(Multiboot2Error::EntryOutsideSegments);
        }
        Ok(())
    }

    /// Returns `Err(OverlappingSegments)` if `[start, start + len)` shares any 4 KiB page
    /// with any loaded segment in this plan.
    pub fn ensure_region_disjoint(&self, start: u64, len: u64) -> Result<(), Multiboot2Error> {
        if len == 0 {
            return Ok(());
        }
        for s in self.active() {
            if page_ranges_overlap(s.phys_addr, s.mem_size, start, len)? {
                return Err(Multiboot2Error::OverlappingSegments);
            }
        }
        Ok(())
    }
}

/// Builds and validates a [`SegmentPlan`] from a Multiboot2 `AddressTag` (`type = 2`).
pub fn plan_address_tag_load(
    header: &ParsedHeader,
    image_len: usize,
) -> Result<SegmentPlan, Multiboot2Error> {
    let Some(addr) = header.address else {
        return Err(Multiboot2Error::InvalidSegment);
    };
    let Some(entry_u32) = header.entry_addr_efi64.or(header.entry_addr) else {
        return Err(Multiboot2Error::EntryOutsideSegments);
    };
    if addr.load_addr == 0 || addr.header_addr < addr.load_addr {
        return Err(Multiboot2Error::InvalidSegment);
    }
    let header_delta = (addr.header_addr - addr.load_addr) as usize;
    let Some(file_offset) = header.offset.checked_sub(header_delta) else {
        return Err(Multiboot2Error::SegmentOutOfBounds);
    };
    if file_offset >= image_len {
        return Err(Multiboot2Error::SegmentOutOfBounds);
    }
    let file_size = if addr.load_end_addr == 0 {
        image_len - file_offset
    } else if addr.load_end_addr >= addr.load_addr {
        (addr.load_end_addr - addr.load_addr) as usize
    } else {
        return Err(Multiboot2Error::InvalidSegment);
    };
    let mem_size = if addr.bss_end_addr == 0 {
        file_size as u64
    } else if addr.bss_end_addr >= addr.load_addr {
        u64::from(addr.bss_end_addr - addr.load_addr)
    } else {
        return Err(Multiboot2Error::InvalidSegment);
    };

    let mut segments = [LoadSegment::EMPTY; MAX_LOAD_SEGMENTS];
    segments[0] = LoadSegment {
        file_offset,
        file_size,
        phys_addr: u64::from(addr.load_addr),
        mem_size,
    };
    let plan = SegmentPlan {
        entry_phys: u64::from(entry_u32),
        segments,
        count: 1,
    };
    plan.validate(image_len)?;
    Ok(plan)
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, Multiboot2Error> {
    let end = off.checked_add(2).ok_or(Multiboot2Error::Overflow)?;
    let slice = bytes
        .get(off..end)
        .ok_or(Multiboot2Error::SegmentOutOfBounds)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, Multiboot2Error> {
    let end = off.checked_add(4).ok_or(Multiboot2Error::Overflow)?;
    let slice = bytes
        .get(off..end)
        .ok_or(Multiboot2Error::SegmentOutOfBounds)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, Multiboot2Error> {
    let end = off.checked_add(8).ok_or(Multiboot2Error::Overflow)?;
    let slice = bytes
        .get(off..end)
        .ok_or(Multiboot2Error::SegmentOutOfBounds)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Parses and validates `PT_LOAD` segments from a little-endian ELF64 image.
pub fn plan_elf64_load(
    image: &[u8],
    entry_override: Option<u32>,
) -> Result<SegmentPlan, Multiboot2Error> {
    if image.len() < ELF64_HEADER_LEN || image[0..4] != ELF_MAGIC {
        return Err(Multiboot2Error::InvalidSegment);
    }
    if image[4] != ELF_CLASS_64 || image[5] != ELF_DATA_LE {
        return Err(Multiboot2Error::InvalidSegment);
    }
    let e_entry = match entry_override {
        Some(e) if e != 0 => u64::from(e),
        _ => read_u64_le(image, 24)?,
    };
    let e_phoff_u64 = read_u64_le(image, 32)?;
    let e_phoff = usize::try_from(e_phoff_u64).map_err(|_| Multiboot2Error::Overflow)?;
    let e_phentsize = usize::from(read_u16_le(image, 54)?);
    let e_phnum = usize::from(read_u16_le(image, 56)?);
    if e_phentsize < ELF64_PHDR_MIN_LEN || e_phnum == 0 {
        return Err(Multiboot2Error::InvalidSegment);
    }
    let ph_table_bytes = e_phnum
        .checked_mul(e_phentsize)
        .ok_or(Multiboot2Error::Overflow)?;
    let ph_end = e_phoff
        .checked_add(ph_table_bytes)
        .ok_or(Multiboot2Error::Overflow)?;
    if ph_end > image.len() {
        return Err(Multiboot2Error::SegmentOutOfBounds);
    }

    let mut segments = [LoadSegment::EMPTY; MAX_LOAD_SEGMENTS];
    let mut count = 0usize;
    for i in 0..e_phnum {
        let base = e_phoff + i * e_phentsize;
        let p_type = read_u32_le(image, base)?;
        if p_type != PT_LOAD {
            continue;
        }
        if count >= MAX_LOAD_SEGMENTS {
            return Err(Multiboot2Error::TooManySegments);
        }
        let p_offset = usize::try_from(read_u64_le(image, base + 8)?)
            .map_err(|_| Multiboot2Error::Overflow)?;
        let p_paddr = read_u64_le(image, base + 24)?;
        let p_filesz = usize::try_from(read_u64_le(image, base + 32)?)
            .map_err(|_| Multiboot2Error::Overflow)?;
        let p_memsz = read_u64_le(image, base + 40)?;
        if p_memsz == 0 {
            continue;
        }
        segments[count] = LoadSegment {
            file_offset: p_offset,
            file_size: p_filesz,
            phys_addr: p_paddr,
            mem_size: p_memsz,
        };
        count += 1;
    }

    let plan = SegmentPlan {
        entry_phys: e_entry,
        segments,
        count,
    };
    plan.validate(image.len())?;
    Ok(plan)
}

/// Copies initialized bytes from `image` into `dst` and zeroes the trailing BSS bytes.
///
/// Fails closed if `seg` exceeds `image` or `dst`, or if `mem_size < file_size`.
pub fn copy_segment_checked(
    image: &[u8],
    seg: &LoadSegment,
    dst: &mut [u8],
) -> Result<(), Multiboot2Error> {
    let mem_len = usize::try_from(seg.mem_size).map_err(|_| Multiboot2Error::Overflow)?;
    if mem_len == 0 || mem_len < seg.file_size || dst.len() < mem_len {
        return Err(Multiboot2Error::SegmentOutOfBounds);
    }
    let file_end = seg
        .file_offset
        .checked_add(seg.file_size)
        .ok_or(Multiboot2Error::Overflow)?;
    let src = image
        .get(seg.file_offset..file_end)
        .ok_or(Multiboot2Error::SegmentOutOfBounds)?;
    dst[..seg.file_size].copy_from_slice(src);
    dst[seg.file_size..mem_len].fill(0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AddressTag, Architecture};

    fn make_elf64_image(segs: &[(u64, u64, &[u8])], entry: u64) -> [u8; 256] {
        let mut buf = [0u8; 256];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELF_CLASS_64;
        buf[5] = ELF_DATA_LE;
        buf[24..32].copy_from_slice(&entry.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());

        let mut data_off = 64 + segs.len() * 56;
        for (idx, (paddr, memsz, payload)) in segs.iter().enumerate() {
            let ph = 64 + idx * 56;
            buf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            buf[ph + 8..ph + 16].copy_from_slice(&(data_off as u64).to_le_bytes());
            buf[ph + 24..ph + 32].copy_from_slice(&paddr.to_le_bytes());
            buf[ph + 32..ph + 40].copy_from_slice(&(payload.len() as u64).to_le_bytes());
            buf[ph + 40..ph + 48].copy_from_slice(&memsz.to_le_bytes());
            buf[data_off..data_off + payload.len()].copy_from_slice(payload);
            data_off += payload.len();
        }
        buf
    }

    #[test]
    fn address_tag_plan_and_checked_copy_zeroes_bss() {
        let mut img = [0xAAu8; 64];
        img[16..24].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let hdr = ParsedHeader {
            offset: 16,
            architecture: Architecture::I386,
            header_length: 32,
            address: Some(AddressTag {
                header_addr: 0x0010_0000,
                load_addr: 0x0010_0000,
                load_end_addr: 0x0010_0008,
                bss_end_addr: 0x0010_0010,
            }),
            entry_addr: Some(0x0010_0000),
            entry_addr_efi32: None,
            entry_addr_efi64: None,
            framebuffer: None,
            console_flags: None,
            relocatable: None,
            module_align: false,
            keep_efi_boot_services: false,
        };
        let plan = plan_address_tag_load(&hdr, img.len()).expect("valid address tag");
        assert_eq!(plan.count, 1);
        assert_eq!(plan.entry_phys, 0x0010_0000);
        let mut dst = [0xFFu8; 16];
        copy_segment_checked(&img, &plan.segments[0], &mut dst).expect("checked copy");
        assert_eq!(&dst[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&dst[8..16], &[0u8; 8]);
        assert_eq!(
            plan.ensure_region_disjoint(0x0010_0f00, 64),
            Err(Multiboot2Error::OverlappingSegments)
        );
        assert!(plan.ensure_region_disjoint(0x0010_1000, 64).is_ok());
    }

    #[test]
    fn elf64_plan_accepts_disjoint_and_rejects_page_overlap_and_bad_entry() {
        let ok_img = make_elf64_image(
            &[(0x0010_0000, 32, &[0x11; 8]), (0x0020_0000, 16, &[0x22; 4])],
            0x0010_0004,
        );
        let plan = plan_elf64_load(&ok_img, None).expect("valid ELF64");
        assert_eq!(plan.count, 2);

        let page_overlap = make_elf64_image(
            &[(0x0010_0000, 16, &[0x11; 4]), (0x0010_0800, 16, &[0x22; 4])],
            0x0010_0000,
        );
        assert_eq!(
            plan_elf64_load(&page_overlap, None),
            Err(Multiboot2Error::OverlappingSegments)
        );

        let bad_entry = make_elf64_image(&[(0x0010_0000, 16, &[0x11; 4])], 0x0030_0000);
        assert_eq!(
            plan_elf64_load(&bad_entry, None),
            Err(Multiboot2Error::EntryOutsideSegments)
        );
    }
}

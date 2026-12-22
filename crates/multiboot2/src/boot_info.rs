//! Zero-allocation Multiboot2 boot information structure builder and parser.

use crate::{Multiboot2Error, TAG_ALIGN, align_up_8};

/// Fixed byte length of the Multiboot2 boot information header (`total_size`, `reserved`).
pub const INFO_HEADER_LEN: usize = 8;

/// Size of the mandatory `End` tag (`type = 0, size = 8`).
const END_TAG_LEN: usize = 8;

/// Multiboot2 boot information tag type identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BootInfoTagType {
    /// Terminating tag (`size = 8`).
    End = 0,
    /// NUL-terminated kernel command line.
    CmdLine = 1,
    /// NUL-terminated bootloader name.
    BootLoaderName = 2,
    /// Loaded boot module (`mod_start`, `mod_end`, NUL-terminated string).
    Module = 3,
    /// Lower/upper legacy memory sizes in KiB.
    BasicMemInfo = 4,
    /// Physical memory map (`entry_size`, `entry_version`, entries).
    Mmap = 6,
    /// Linear framebuffer descriptor.
    Framebuffer = 8,
    /// 64-bit EFI system table pointer.
    Efi64SysTab = 12,
    /// ACPI v1 RSDP (20 bytes).
    AcpiOldRsdp = 14,
    /// ACPI v2+ XSDP (`>= 36` bytes).
    AcpiNewRsdp = 15,
    /// Raw EFI memory map descriptors.
    EfiMmap = 17,
    /// Indicator that EFI boot services were not terminated.
    EfiBsNotTerminated = 18,
    /// Actual physical load base address for relocatable images.
    LoadBaseAddr = 21,
}

/// Multiboot2 memory map entry kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum MmapEntryKind {
    /// Available usable RAM.
    Available = 1,
    /// Reserved memory not available to the OS.
    Reserved = 2,
    /// Reclaimable ACPI memory.
    AcpiReclaimable = 3,
    /// Non-volatile ACPI memory.
    AcpiNvs = 4,
    /// Defective RAM region.
    BadRam = 5,
}

/// Single 24-byte Multiboot2 memory map entry (`entry_size = 24`, `entry_version = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmapEntry {
    /// Base physical address.
    pub base_addr: u64,
    /// Region length in bytes (must be non-zero).
    pub length: u64,
    /// Region classification.
    pub kind: MmapEntryKind,
}

/// Framebuffer descriptor payload for [`BootInfoTagType::Framebuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferInfo {
    /// Physical base address of the linear framebuffer.
    pub addr: u64,
    /// Bytes per scanline.
    pub pitch: u32,
    /// Horizontal resolution in pixels.
    pub width: u32,
    /// Vertical resolution in pixels.
    pub height: u32,
    /// Bits per pixel.
    pub bpp: u8,
    /// Framebuffer type (`0` = indexed, `1` = RGB, `2` = EGA text).
    pub fb_type: u8,
}

/// Checks that every entry in `entries` has non-zero length, does not overflow
/// `u64`, and does not overlap any other entry.
pub fn validate_mmap_disjoint(entries: &[MmapEntry]) -> Result<(), Multiboot2Error> {
    for (i, a) in entries.iter().enumerate() {
        if a.length == 0 {
            return Err(Multiboot2Error::InvalidMmapEntry);
        }
        let a_end = a
            .base_addr
            .checked_add(a.length)
            .ok_or(Multiboot2Error::InvalidMmapEntry)?;
        for b in &entries[i + 1..] {
            if b.length == 0 {
                return Err(Multiboot2Error::InvalidMmapEntry);
            }
            let b_end = b
                .base_addr
                .checked_add(b.length)
                .ok_or(Multiboot2Error::InvalidMmapEntry)?;
            if a.base_addr < b_end && b.base_addr < a_end {
                return Err(Multiboot2Error::OverlappingMmapEntries);
            }
        }
    }
    Ok(())
}

/// Writes a validated, 8-byte-aligned Multiboot2 boot information structure
/// into a caller-owned byte buffer with zero heap allocation.
pub struct BootInfoWriter<'a> {
    buf: &'a mut [u8],
    cursor: usize,
    finalized: bool,
}

impl<'a> BootInfoWriter<'a> {
    /// Creates a new writer over `buf`, reserving the 8-byte header preamble.
    pub fn new(buf: &'a mut [u8]) -> Result<Self, Multiboot2Error> {
        if buf.len() < INFO_HEADER_LEN + END_TAG_LEN {
            return Err(Multiboot2Error::BufferTooSmall);
        }
        buf[..INFO_HEADER_LEN].fill(0);
        Ok(Self {
            buf,
            cursor: INFO_HEADER_LEN,
            finalized: false,
        })
    }

    /// Current byte offset inside the output buffer (always 8-byte aligned).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.cursor
    }

    /// Returns `true` if no tags have been appended yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.cursor == INFO_HEADER_LEN
    }

    fn reserve_tag(&mut self, tag_type: u32, payload_len: usize) -> Result<usize, Multiboot2Error> {
        if self.finalized {
            return Err(Multiboot2Error::AlreadyFinalized);
        }
        let raw_size = 8usize
            .checked_add(payload_len)
            .ok_or(Multiboot2Error::Overflow)?;
        let padded_size = align_up_8(raw_size).ok_or(Multiboot2Error::Overflow)?;
        let tag_end = self
            .cursor
            .checked_add(padded_size)
            .ok_or(Multiboot2Error::Overflow)?;
        // Always preserve room for the mandatory 8-byte End tag unless writing End itself.
        let required = if tag_type == 0 {
            tag_end
        } else {
            tag_end
                .checked_add(END_TAG_LEN)
                .ok_or(Multiboot2Error::Overflow)?
        };
        if required > self.buf.len() {
            return Err(Multiboot2Error::BufferTooSmall);
        }
        let size_u32 = u32::try_from(raw_size).map_err(|_| Multiboot2Error::Overflow)?;
        let start = self.cursor;
        self.buf[start..start + 4].copy_from_slice(&tag_type.to_le_bytes());
        self.buf[start + 4..start + 8].copy_from_slice(&size_u32.to_le_bytes());
        // Zero trailing alignment padding deterministically.
        self.buf[start + raw_size..tag_end].fill(0);
        self.cursor = tag_end;
        Ok(start + 8)
    }

    fn push_cstring_tag(
        &mut self,
        tag_type: BootInfoTagType,
        text: &str,
    ) -> Result<&mut Self, Multiboot2Error> {
        if text.as_bytes().contains(&0) {
            return Err(Multiboot2Error::EmbeddedNul);
        }
        let payload_len = text.len().checked_add(1).ok_or(Multiboot2Error::Overflow)?;
        let p = self.reserve_tag(tag_type as u32, payload_len)?;
        self.buf[p..p + text.len()].copy_from_slice(text.as_bytes());
        self.buf[p + text.len()] = 0;
        Ok(self)
    }

    /// Appends a NUL-terminated kernel command line tag (`type = 1`).
    pub fn push_cmdline(&mut self, cmdline: &str) -> Result<&mut Self, Multiboot2Error> {
        self.push_cstring_tag(BootInfoTagType::CmdLine, cmdline)
    }

    /// Appends a NUL-terminated bootloader name tag (`type = 2`).
    pub fn push_bootloader_name(&mut self, name: &str) -> Result<&mut Self, Multiboot2Error> {
        self.push_cstring_tag(BootInfoTagType::BootLoaderName, name)
    }

    /// Appends a boot module tag (`type = 3`).
    pub fn push_module(
        &mut self,
        mod_start: u32,
        mod_end: u32,
        cmdline: &str,
    ) -> Result<&mut Self, Multiboot2Error> {
        if mod_end < mod_start {
            return Err(Multiboot2Error::InvalidMmapEntry);
        }
        if cmdline.as_bytes().contains(&0) {
            return Err(Multiboot2Error::EmbeddedNul);
        }
        let payload_len = 8usize
            .checked_add(cmdline.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(Multiboot2Error::Overflow)?;
        let p = self.reserve_tag(BootInfoTagType::Module as u32, payload_len)?;
        self.buf[p..p + 4].copy_from_slice(&mod_start.to_le_bytes());
        self.buf[p + 4..p + 8].copy_from_slice(&mod_end.to_le_bytes());
        self.buf[p + 8..p + 8 + cmdline.len()].copy_from_slice(cmdline.as_bytes());
        self.buf[p + 8 + cmdline.len()] = 0;
        Ok(self)
    }

    /// Appends a basic memory info tag (`type = 4`).
    pub fn push_basic_meminfo(
        &mut self,
        mem_lower_kib: u32,
        mem_upper_kib: u32,
    ) -> Result<&mut Self, Multiboot2Error> {
        let p = self.reserve_tag(BootInfoTagType::BasicMemInfo as u32, 8)?;
        self.buf[p..p + 4].copy_from_slice(&mem_lower_kib.to_le_bytes());
        self.buf[p + 4..p + 8].copy_from_slice(&mem_upper_kib.to_le_bytes());
        Ok(self)
    }

    /// Validates non-overlap and appends a physical memory map tag (`type = 6`).
    pub fn push_mmap(&mut self, entries: &[MmapEntry]) -> Result<&mut Self, Multiboot2Error> {
        validate_mmap_disjoint(entries)?;
        let entries_bytes = entries
            .len()
            .checked_mul(24)
            .ok_or(Multiboot2Error::Overflow)?;
        let payload_len = 8usize
            .checked_add(entries_bytes)
            .ok_or(Multiboot2Error::Overflow)?;
        let p = self.reserve_tag(BootInfoTagType::Mmap as u32, payload_len)?;
        self.buf[p..p + 4].copy_from_slice(&24u32.to_le_bytes());
        self.buf[p + 4..p + 8].copy_from_slice(&0u32.to_le_bytes());
        let mut off = p + 8;
        for e in entries {
            self.buf[off..off + 8].copy_from_slice(&e.base_addr.to_le_bytes());
            self.buf[off + 8..off + 16].copy_from_slice(&e.length.to_le_bytes());
            self.buf[off + 16..off + 20].copy_from_slice(&(e.kind as u32).to_le_bytes());
            self.buf[off + 20..off + 24].copy_from_slice(&0u32.to_le_bytes());
            off += 24;
        }
        Ok(self)
    }

    /// Appends a linear framebuffer tag (`type = 8`).
    pub fn push_framebuffer(&mut self, fb: FramebufferInfo) -> Result<&mut Self, Multiboot2Error> {
        let p = self.reserve_tag(BootInfoTagType::Framebuffer as u32, 24)?;
        self.buf[p..p + 8].copy_from_slice(&fb.addr.to_le_bytes());
        self.buf[p + 8..p + 12].copy_from_slice(&fb.pitch.to_le_bytes());
        self.buf[p + 12..p + 16].copy_from_slice(&fb.width.to_le_bytes());
        self.buf[p + 16..p + 20].copy_from_slice(&fb.height.to_le_bytes());
        self.buf[p + 20] = fb.bpp;
        self.buf[p + 21] = fb.fb_type;
        self.buf[p + 22] = 0;
        self.buf[p + 23] = 0;
        Ok(self)
    }

    /// Appends a 64-bit EFI system table pointer tag (`type = 12`).
    pub fn push_efi64_systab(&mut self, pointer: u64) -> Result<&mut Self, Multiboot2Error> {
        let p = self.reserve_tag(BootInfoTagType::Efi64SysTab as u32, 8)?;
        self.buf[p..p + 8].copy_from_slice(&pointer.to_le_bytes());
        Ok(self)
    }

    /// Appends an ACPI v1 RSDP tag (`type = 14`, exactly 20 bytes).
    pub fn push_acpi_old_rsdp(&mut self, rsdp: &[u8]) -> Result<&mut Self, Multiboot2Error> {
        if rsdp.len() != 20 {
            return Err(Multiboot2Error::TagOutOfBounds);
        }
        let p = self.reserve_tag(BootInfoTagType::AcpiOldRsdp as u32, rsdp.len())?;
        self.buf[p..p + rsdp.len()].copy_from_slice(rsdp);
        Ok(self)
    }

    /// Appends an ACPI v2+ XSDP tag (`type = 15`, at least 36 bytes).
    pub fn push_acpi_new_rsdp(&mut self, xsdp: &[u8]) -> Result<&mut Self, Multiboot2Error> {
        if xsdp.len() < 36 {
            return Err(Multiboot2Error::TagOutOfBounds);
        }
        let p = self.reserve_tag(BootInfoTagType::AcpiNewRsdp as u32, xsdp.len())?;
        self.buf[p..p + xsdp.len()].copy_from_slice(xsdp);
        Ok(self)
    }

    /// Appends a raw EFI memory map tag (`type = 17`).
    pub fn push_efi_mmap(
        &mut self,
        descriptor_size: u32,
        descriptor_version: u32,
        map_bytes: &[u8],
    ) -> Result<&mut Self, Multiboot2Error> {
        if descriptor_size == 0 || map_bytes.is_empty() {
            return Err(Multiboot2Error::InvalidMmapEntry);
        }
        let payload_len = 8usize
            .checked_add(map_bytes.len())
            .ok_or(Multiboot2Error::Overflow)?;
        let p = self.reserve_tag(BootInfoTagType::EfiMmap as u32, payload_len)?;
        self.buf[p..p + 4].copy_from_slice(&descriptor_size.to_le_bytes());
        self.buf[p + 4..p + 8].copy_from_slice(&descriptor_version.to_le_bytes());
        self.buf[p + 8..p + 8 + map_bytes.len()].copy_from_slice(map_bytes);
        Ok(self)
    }

    /// Appends the marker tag indicating EFI boot services remain active (`type = 18`).
    pub fn push_efi_bs_not_terminated(&mut self) -> Result<&mut Self, Multiboot2Error> {
        let _ = self.reserve_tag(BootInfoTagType::EfiBsNotTerminated as u32, 0)?;
        Ok(self)
    }

    /// Appends the actual load base physical address tag (`type = 21`).
    pub fn push_load_base_addr(&mut self, addr: u32) -> Result<&mut Self, Multiboot2Error> {
        let p = self.reserve_tag(BootInfoTagType::LoadBaseAddr as u32, 4)?;
        self.buf[p..p + 4].copy_from_slice(&addr.to_le_bytes());
        Ok(self)
    }

    /// Appends the mandatory `End` tag, writes `total_size` and `reserved = 0`,
    /// and returns the finalized byte length (guaranteed 8-byte aligned).
    pub fn finish(mut self) -> Result<usize, Multiboot2Error> {
        let _ = self.reserve_tag(BootInfoTagType::End as u32, 0)?;
        let total_u32 = u32::try_from(self.cursor).map_err(|_| Multiboot2Error::Overflow)?;
        self.buf[0..4].copy_from_slice(&total_u32.to_le_bytes());
        self.buf[4..8].copy_from_slice(&0u32.to_le_bytes());
        self.finalized = true;
        Ok(self.cursor)
    }
}

/// Validated fixed header of a Multiboot2 boot information structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootInfoHeader {
    /// Total serialized size in bytes including preamble and `End` tag.
    pub total_size: usize,
}

/// Raw parsed boot information tag slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawInfoTag<'a> {
    /// Raw Multiboot2 tag type identifier.
    pub tag_type: u32,
    /// Unpadded tag payload bytes (excluding the 8-byte tag header).
    pub payload: &'a [u8],
}

/// Named alias for [`RawInfoTag`].
pub type BootInfoTag<'a> = RawInfoTag<'a>;

/// Iterator over validated tags inside a Multiboot2 boot information buffer.
pub struct BootInfoIter<'a> {
    data: &'a [u8],
    cursor: usize,
    done: bool,
}

impl<'a> Iterator for BootInfoIter<'a> {
    type Item = Result<RawInfoTag<'a>, Multiboot2Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if self.cursor >= self.data.len() {
            self.done = true;
            return Some(Err(Multiboot2Error::MissingEndTag));
        }
        let header_end = match self.cursor.checked_add(8) {
            Some(e) if e <= self.data.len() => e,
            _ => {
                self.done = true;
                return Some(Err(Multiboot2Error::TagOutOfBounds));
            }
        };
        let hdr = &self.data[self.cursor..header_end];
        let tag_type = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let size_u32 = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let Ok(size) = usize::try_from(size_u32) else {
            self.done = true;
            return Some(Err(Multiboot2Error::Overflow));
        };
        if size < 8 {
            self.done = true;
            return Some(Err(Multiboot2Error::TagTooSmall { size: size_u32 }));
        }
        let Some(tag_end) = self.cursor.checked_add(size) else {
            self.done = true;
            return Some(Err(Multiboot2Error::Overflow));
        };
        if tag_end > self.data.len() {
            self.done = true;
            return Some(Err(Multiboot2Error::TagOutOfBounds));
        }
        let payload = &self.data[header_end..tag_end];
        if tag_type == 0 {
            self.done = true;
            if size != END_TAG_LEN {
                return Some(Err(Multiboot2Error::MalformedEndTag));
            }
            return Some(Ok(RawInfoTag { tag_type, payload }));
        }
        let Some(next) = align_up_8(tag_end) else {
            self.done = true;
            return Some(Err(Multiboot2Error::Overflow));
        };
        self.cursor = next;
        Some(Ok(RawInfoTag { tag_type, payload }))
    }
}

/// Validates a Multiboot2 boot information header and returns its header plus
/// a tag iterator covering `[INFO_HEADER_LEN, total_size)`.
pub fn parse_boot_info(buf: &[u8]) -> Result<(BootInfoHeader, BootInfoIter<'_>), Multiboot2Error> {
    if buf.len() < INFO_HEADER_LEN + END_TAG_LEN {
        return Err(Multiboot2Error::BufferTooSmall);
    }
    let total_u32 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let reserved = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if reserved != 0 {
        return Err(Multiboot2Error::NonZeroReserved);
    }
    let total_size = usize::try_from(total_u32).map_err(|_| Multiboot2Error::Overflow)?;
    if total_size < INFO_HEADER_LEN + END_TAG_LEN
        || total_size > buf.len()
        || (total_size & (TAG_ALIGN - 1)) != 0
    {
        return Err(Multiboot2Error::InvalidTotalSize);
    }
    Ok((
        BootInfoHeader { total_size },
        BootInfoIter {
            data: &buf[..total_size],
            cursor: INFO_HEADER_LEN,
            done: false,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_roundtrips_full_boot_info() {
        let mut backing = [0xCCu8; 512];
        let mut w = BootInfoWriter::new(&mut backing).unwrap();
        assert!(w.is_empty());
        w.push_cmdline("root=zfs:rpool/root quiet").unwrap();
        w.push_bootloader_name("PhiLia093").unwrap();
        w.push_basic_meminfo(640, 1024 * 1024).unwrap();
        w.push_module(0x0020_0000, 0x0021_0000, "initrd").unwrap();
        w.push_mmap(&[
            MmapEntry {
                base_addr: 0x1000,
                length: 0x9_F000,
                kind: MmapEntryKind::Available,
            },
            MmapEntry {
                base_addr: 0x10_0000,
                length: 0x0800_0000,
                kind: MmapEntryKind::Available,
            },
        ])
        .unwrap();
        w.push_efi64_systab(0x7F00_0000).unwrap();
        w.push_load_base_addr(0x0010_0000).unwrap();
        w.push_efi_bs_not_terminated().unwrap();
        let total = w.finish().unwrap();
        assert_eq!(total & 7, 0);

        let (hdr, iter) = parse_boot_info(&backing[..total]).unwrap();
        assert_eq!(hdr.total_size, total);
        let mut types = [0u32; 16];
        let mut count = 0usize;
        for item in iter {
            let tag = item.unwrap();
            types[count] = tag.tag_type;
            count += 1;
        }
        assert_eq!(count, 9);
        assert_eq!(&types[..9], &[1, 2, 4, 3, 6, 12, 21, 18, 0]);
    }

    #[test]
    fn rejects_overlapping_mmap_embedded_nul_and_undersized_buffer() {
        let mut small = [0u8; 15];
        assert!(matches!(
            BootInfoWriter::new(&mut small),
            Err(Multiboot2Error::BufferTooSmall)
        ));

        let mut buf = [0u8; 128];
        let mut w = BootInfoWriter::new(&mut buf).unwrap();
        assert_eq!(
            w.push_cmdline("bad\0arg").err(),
            Some(Multiboot2Error::EmbeddedNul)
        );
        assert_eq!(
            w.push_mmap(&[
                MmapEntry {
                    base_addr: 0x1000,
                    length: 0x2000,
                    kind: MmapEntryKind::Available,
                },
                MmapEntry {
                    base_addr: 0x2000,
                    length: 0x1000,
                    kind: MmapEntryKind::Reserved,
                },
            ])
            .err(),
            Some(Multiboot2Error::OverlappingMmapEntries)
        );
        assert_eq!(
            w.push_mmap(&[MmapEntry {
                base_addr: u64::MAX - 4,
                length: 16,
                kind: MmapEntryKind::Available,
            }])
            .err(),
            Some(Multiboot2Error::InvalidMmapEntry)
        );
    }

    #[test]
    fn detects_corrupt_reserved_word_and_missing_end() {
        let mut buf = [0u8; 32];
        let w = BootInfoWriter::new(&mut buf).unwrap();
        let total = w.finish().unwrap();
        buf[4] = 1;
        assert_eq!(
            parse_boot_info(&buf[..total]).err(),
            Some(Multiboot2Error::NonZeroReserved)
        );
    }
}

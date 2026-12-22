//! Multiboot2 kernel image header scanner and tag parser.

use crate::{
    HEADER_TAG_FLAG_OPTIONAL, Multiboot2Error, TAG_ALIGN, align_up_8, verify_header_checksum,
};

/// Canonical Multiboot2 header magic (`0xE852_50D6`).
pub const HEADER_MAGIC: u32 = 0xE852_50D6;

/// Size of the fixed Multiboot2 header preamble (magic, arch, length, checksum).
pub const HEADER_LEN: usize = 16;

/// Maximum prefix of an image scanned for a Multiboot2 header (32 KiB per spec).
pub const MAX_HEADER_SEARCH_BYTES: usize = 32 * 1024;

/// Size of the mandatory `End` tag (`type = 0, flags = 0, size = 8`).
const END_TAG_LEN: usize = 8;

/// Supported Multiboot2 header architecture identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Architecture {
    /// 32-bit protected-mode i386 entry.
    I386 = 0,
    /// 32-bit MIPS entry.
    Mips32 = 4,
}

impl Architecture {
    fn from_raw(raw: u32) -> Result<Self, Multiboot2Error> {
        match raw {
            0 => Ok(Self::I386),
            4 => Ok(Self::Mips32),
            arch => Err(Multiboot2Error::UnsupportedArchitecture { arch }),
        }
    }
}

/// Multiboot2 header tag type codes defined by specification section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum HeaderTagType {
    /// Mandatory terminating tag.
    End = 0,
    /// Bootloader information request tag.
    InformationRequest = 1,
    /// Explicit load address tag.
    Address = 2,
    /// Protected-mode entry address tag.
    EntryAddress = 3,
    /// Console flags tag.
    ConsoleFlags = 4,
    /// Preferred framebuffer mode tag.
    Framebuffer = 5,
    /// Page-align loaded modules tag.
    ModuleAlign = 6,
    /// EFI boot services remain active tag.
    EfiBootServices = 7,
    /// EFI i386 entry point tag.
    EntryAddressEfi32 = 8,
    /// EFI amd64 entry point tag.
    EntryAddressEfi64 = 9,
    /// Relocatable header tag.
    Relocatable = 10,
}

/// Parsed Multiboot2 address header tag (`type = 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressTag {
    /// Physical address of the Multiboot2 header start.
    pub header_addr: u32,
    /// Physical address of the text segment start.
    pub load_addr: u32,
    /// Physical address of the data segment end (`0` = load whole file).
    pub load_end_addr: u32,
    /// Physical address of the BSS segment end (`0` = no BSS).
    pub bss_end_addr: u32,
}

/// Parsed Multiboot2 framebuffer header tag (`type = 5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferTag {
    /// Desired width in pixels (`0` = no preference).
    pub width: u32,
    /// Desired height in pixels (`0` = no preference).
    pub height: u32,
    /// Desired bits per pixel (`0` = no preference).
    pub depth: u32,
}

/// Parsed Multiboot2 relocatable header tag (`type = 10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocatableTag {
    /// Lowest physical load address.
    pub min_addr: u32,
    /// Highest physical load address.
    pub max_addr: u32,
    /// Required load alignment in bytes.
    pub align: u32,
    /// Relocation preference (`0` = none, `1` = lowest, `2` = highest).
    pub preference: u32,
}

/// High-level summary of a validated Multiboot2 image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedHeader {
    /// Byte offset of the header within the searched image prefix.
    pub offset: usize,
    /// Declared architecture field.
    pub architecture: Architecture,
    /// Declared total header length in bytes (including preamble and tags).
    pub header_length: usize,
    /// Optional load-address override tag.
    pub address: Option<AddressTag>,
    /// Optional legacy entry point tag (`type = 3`).
    pub entry_addr: Option<u32>,
    /// Optional EFI i386 entry point tag (`type = 8`).
    pub entry_addr_efi32: Option<u32>,
    /// Optional EFI amd64 entry point tag (`type = 9`).
    pub entry_addr_efi64: Option<u32>,
    /// Optional console flags tag (`type = 4`).
    pub console_flags: Option<u32>,
    /// Optional framebuffer request tag (`type = 5`).
    pub framebuffer: Option<FramebufferTag>,
    /// Optional relocatable placement tag (`type = 10`).
    pub relocatable: Option<RelocatableTag>,
    /// Whether `ModuleAlign` (`type = 6`) was present.
    pub module_align: bool,
    /// Whether `EfiBootServices` (`type = 7`) was present.
    pub keep_efi_boot_services: bool,
}

/// Individual parsed Multiboot2 header tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderTag<'a> {
    /// Terminating tag (`type = 0`).
    End,
    /// Requested boot info tag IDs (`type = 1`).
    InformationRequest(&'a [u8]),
    /// Load address tag (`type = 2`).
    Address(AddressTag),
    /// Entry point tag (`type = 3`).
    EntryAddress(u32),
    /// Console flags tag (`type = 4`).
    ConsoleFlags(u32),
    /// Framebuffer request tag (`type = 5`).
    Framebuffer(FramebufferTag),
    /// Page-align modules (`type = 6`).
    ModuleAlign,
    /// Keep EFI boot services active (`type = 7`).
    EfiBootServices,
    /// EFI i386 entry point (`type = 8`).
    EntryAddressEfi32(u32),
    /// EFI amd64 entry point (`type = 9`).
    EntryAddressEfi64(u32),
    /// Relocatable image constraint (`type = 10`).
    Relocatable(RelocatableTag),
    /// Unrecognized tag marked optional.
    UnknownOptional {
        /// Raw tag type code.
        tag_type: u16,
        /// Raw payload bytes after the 8-byte tag header.
        payload: &'a [u8],
    },
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, Multiboot2Error> {
    let end = off.checked_add(2).ok_or(Multiboot2Error::Overflow)?;
    let slice = buf.get(off..end).ok_or(Multiboot2Error::HeaderTooShort)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Multiboot2Error> {
    let end = off.checked_add(4).ok_or(Multiboot2Error::Overflow)?;
    let slice = buf.get(off..end).ok_or(Multiboot2Error::HeaderTooShort)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Scans the first [`MAX_HEADER_SEARCH_BYTES`] bytes of `image` on 8-byte
/// boundaries for a Multiboot2 header and validates its checksum and tags.
pub fn parse_header(image: &[u8]) -> Result<ParsedHeader, Multiboot2Error> {
    let search_limit = image.len().min(MAX_HEADER_SEARCH_BYTES);
    let mut off = 0usize;
    let found_off = loop {
        let end = match off.checked_add(HEADER_LEN) {
            Some(e) if e <= search_limit => e,
            _ => return Err(Multiboot2Error::HeaderNotFound),
        };
        let magic = read_u32_le(&image[..end], off)?;
        if magic == HEADER_MAGIC {
            break off;
        }
        off = off
            .checked_add(TAG_ALIGN)
            .ok_or(Multiboot2Error::Overflow)?;
    };

    let arch_raw = read_u32_le(image, found_off + 4)?;
    let architecture = Architecture::from_raw(arch_raw)?;
    let header_len_u32 = read_u32_le(image, found_off + 8)?;
    let checksum = read_u32_le(image, found_off + 12)?;

    if !verify_header_checksum(HEADER_MAGIC, arch_raw, header_len_u32, checksum) {
        return Err(Multiboot2Error::InvalidChecksum);
    }

    let header_length = usize::try_from(header_len_u32).map_err(|_| Multiboot2Error::Overflow)?;
    if header_length < HEADER_LEN + END_TAG_LEN {
        return Err(Multiboot2Error::HeaderTooShort);
    }
    if header_length & (TAG_ALIGN - 1) != 0 {
        return Err(Multiboot2Error::UnalignedHeader);
    }
    let header_end = found_off
        .checked_add(header_length)
        .ok_or(Multiboot2Error::Overflow)?;
    let header_slice = image
        .get(found_off..header_end)
        .ok_or(Multiboot2Error::HeaderOutOfBounds)?;

    let mut parsed = ParsedHeader {
        offset: found_off,
        architecture,
        header_length,
        address: None,
        entry_addr: None,
        entry_addr_efi32: None,
        entry_addr_efi64: None,
        console_flags: None,
        framebuffer: None,
        relocatable: None,
        module_align: false,
        keep_efi_boot_services: false,
    };

    let mut cursor = HEADER_LEN;
    let mut saw_end = false;
    while cursor < header_slice.len() {
        let tag_type = read_u16_le(header_slice, cursor)?;
        let flags = read_u16_le(header_slice, cursor + 2)?;
        let size_u32 = read_u32_le(header_slice, cursor + 4)?;
        let size = usize::try_from(size_u32).map_err(|_| Multiboot2Error::Overflow)?;
        if size < 8 {
            return Err(Multiboot2Error::TagTooSmall { size: size_u32 });
        }
        let tag_end = cursor.checked_add(size).ok_or(Multiboot2Error::Overflow)?;
        if tag_end > header_slice.len() {
            return Err(Multiboot2Error::TagOutOfBounds);
        }
        let payload = &header_slice[cursor + 8..tag_end];
        let optional = (flags & HEADER_TAG_FLAG_OPTIONAL) != 0;

        match parse_single_tag(tag_type, optional, size, payload)? {
            HeaderTag::End => {
                saw_end = true;
                break;
            }
            HeaderTag::InformationRequest(_) => {}
            HeaderTag::Address(addr) => parsed.address = Some(addr),
            HeaderTag::EntryAddress(ep) => parsed.entry_addr = Some(ep),
            HeaderTag::ConsoleFlags(cf) => parsed.console_flags = Some(cf),
            HeaderTag::Framebuffer(fb) => parsed.framebuffer = Some(fb),
            HeaderTag::ModuleAlign => parsed.module_align = true,
            HeaderTag::EfiBootServices => parsed.keep_efi_boot_services = true,
            HeaderTag::EntryAddressEfi32(ep) => parsed.entry_addr_efi32 = Some(ep),
            HeaderTag::EntryAddressEfi64(ep) => parsed.entry_addr_efi64 = Some(ep),
            HeaderTag::Relocatable(rel) => parsed.relocatable = Some(rel),
            HeaderTag::UnknownOptional { .. } => {}
        }

        cursor = align_up_8(tag_end).ok_or(Multiboot2Error::Overflow)?;
    }

    if !saw_end {
        return Err(Multiboot2Error::MissingEndTag);
    }

    Ok(parsed)
}

fn parse_single_tag(
    tag_type: u16,
    optional: bool,
    size: usize,
    payload: &[u8],
) -> Result<HeaderTag<'_>, Multiboot2Error> {
    match tag_type {
        0 => {
            if size != END_TAG_LEN {
                return Err(Multiboot2Error::MalformedEndTag);
            }
            Ok(HeaderTag::End)
        }
        1 => {
            if payload.len() & 3 != 0 {
                return Err(Multiboot2Error::TagOutOfBounds);
            }
            Ok(HeaderTag::InformationRequest(payload))
        }
        2 => {
            if size != 24 {
                return Err(Multiboot2Error::TagOutOfBounds);
            }
            Ok(HeaderTag::Address(AddressTag {
                header_addr: read_u32_le(payload, 0)?,
                load_addr: read_u32_le(payload, 4)?,
                load_end_addr: read_u32_le(payload, 8)?,
                bss_end_addr: read_u32_le(payload, 12)?,
            }))
        }
        3 => {
            if size != 12 {
                return Err(Multiboot2Error::TagOutOfBounds);
            }
            Ok(HeaderTag::EntryAddress(read_u32_le(payload, 0)?))
        }
        4 => {
            if size != 12 {
                return Err(Multiboot2Error::TagOutOfBounds);
            }
            Ok(HeaderTag::ConsoleFlags(read_u32_le(payload, 0)?))
        }
        5 => {
            if size != 20 {
                return Err(Multiboot2Error::TagOutOfBounds);
            }
            Ok(HeaderTag::Framebuffer(FramebufferTag {
                width: read_u32_le(payload, 0)?,
                height: read_u32_le(payload, 4)?,
                depth: read_u32_le(payload, 8)?,
            }))
        }
        6 => Ok(HeaderTag::ModuleAlign),
        7 => Ok(HeaderTag::EfiBootServices),
        8 => {
            if size != 12 {
                return Err(Multiboot2Error::TagOutOfBounds);
            }
            Ok(HeaderTag::EntryAddressEfi32(read_u32_le(payload, 0)?))
        }
        9 => {
            if size != 12 {
                return Err(Multiboot2Error::TagOutOfBounds);
            }
            Ok(HeaderTag::EntryAddressEfi64(read_u32_le(payload, 0)?))
        }
        10 => {
            if size != 24 {
                return Err(Multiboot2Error::TagOutOfBounds);
            }
            Ok(HeaderTag::Relocatable(RelocatableTag {
                min_addr: read_u32_le(payload, 0)?,
                max_addr: read_u32_le(payload, 4)?,
                align: read_u32_le(payload, 8)?,
                preference: read_u32_le(payload, 12)?,
            }))
        }
        _ if optional => Ok(HeaderTag::UnknownOptional { tag_type, payload }),
        _ => Err(Multiboot2Error::UnsupportedRequiredTag { tag_type }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute_header_checksum;

    fn build_header(prefix_pad: usize, arch: u32, tags: &[u8]) -> ([u8; 160], usize) {
        let mut buf = [0u8; 160];
        let total = HEADER_LEN + tags.len();
        let csum = compute_header_checksum(HEADER_MAGIC, arch, total as u32);
        buf[prefix_pad..prefix_pad + 4].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
        buf[prefix_pad + 4..prefix_pad + 8].copy_from_slice(&arch.to_le_bytes());
        buf[prefix_pad + 8..prefix_pad + 12].copy_from_slice(&(total as u32).to_le_bytes());
        buf[prefix_pad + 12..prefix_pad + 16].copy_from_slice(&csum.to_le_bytes());
        buf[prefix_pad + 16..prefix_pad + 16 + tags.len()].copy_from_slice(tags);
        (buf, prefix_pad + total)
    }

    #[test]
    fn parses_header_with_efi64_framebuffer_and_optional_tag() {
        let mut tags = [0u8; 64];
        // EFI64 entry tag (type=9, flags=0, size=12, entry=0x0010_2000), padded to 16.
        tags[0..2].copy_from_slice(&9u16.to_le_bytes());
        tags[4..8].copy_from_slice(&12u32.to_le_bytes());
        tags[8..12].copy_from_slice(&0x0010_2000u32.to_le_bytes());
        // Framebuffer tag (type=5, flags=1, size=20, 1920x1080x32), padded to 24.
        tags[16..18].copy_from_slice(&5u16.to_le_bytes());
        tags[18..20].copy_from_slice(&HEADER_TAG_FLAG_OPTIONAL.to_le_bytes());
        tags[20..24].copy_from_slice(&20u32.to_le_bytes());
        tags[24..28].copy_from_slice(&1920u32.to_le_bytes());
        tags[28..32].copy_from_slice(&1080u32.to_le_bytes());
        tags[32..36].copy_from_slice(&32u32.to_le_bytes());
        // Unknown optional tag (type=99, flags=1, size=8).
        tags[40..42].copy_from_slice(&99u16.to_le_bytes());
        tags[42..44].copy_from_slice(&HEADER_TAG_FLAG_OPTIONAL.to_le_bytes());
        tags[44..48].copy_from_slice(&8u32.to_le_bytes());
        // ModuleAlign (type=6, flags=0, size=8).
        tags[48..50].copy_from_slice(&6u16.to_le_bytes());
        tags[52..56].copy_from_slice(&8u32.to_le_bytes());
        // End tag (type=0, flags=0, size=8).
        tags[60..64].copy_from_slice(&8u32.to_le_bytes());

        let (buf, end) = build_header(16, 0, &tags);
        let parsed = parse_header(&buf[..end]).unwrap();
        assert_eq!(parsed.offset, 16);
        assert_eq!(parsed.architecture, Architecture::I386);
        assert_eq!(parsed.entry_addr_efi64, Some(0x0010_2000));
        assert_eq!(
            parsed.framebuffer,
            Some(FramebufferTag {
                width: 1920,
                height: 1080,
                depth: 32,
            })
        );
        assert!(parsed.module_align);
    }

    #[test]
    fn rejects_bad_checksum_missing_end_and_unknown_required_tag() {
        let end_tag = [0, 0, 0, 0, 8, 0, 0, 0];
        let (mut bad_csum, end) = build_header(0, 0, &end_tag);
        bad_csum[12] ^= 0xFF;
        assert_eq!(
            parse_header(&bad_csum[..end]),
            Err(Multiboot2Error::InvalidChecksum)
        );

        let no_end = [6, 0, 0, 0, 8, 0, 0, 0];
        let (buf_no_end, end_no) = build_header(0, 0, &no_end);
        assert_eq!(
            parse_header(&buf_no_end[..end_no]),
            Err(Multiboot2Error::MissingEndTag)
        );

        let req_unknown = [99, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0];
        let (buf_unk, end_unk) = build_header(0, 0, &req_unknown);
        assert_eq!(
            parse_header(&buf_unk[..end_unk]),
            Err(Multiboot2Error::UnsupportedRequiredTag { tag_type: 99 })
        );

        assert_eq!(parse_header(&[]), Err(Multiboot2Error::HeaderNotFound));
    }
}

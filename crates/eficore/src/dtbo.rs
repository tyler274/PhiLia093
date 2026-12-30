//! Pure-safe `#![no_std]` Flattened DeviceTree overlay (`.dtbo`) validator,
//! phandle relocator, and bounded applier.
//!
//! Reuses `philia093::fdt` header constants and validation. Zero `unsafe` code;
//! builds cleanly on `x86_64-unknown-uefi`, `aarch64-unknown-uefi`, host unit
//! tests, Miri, and Kani.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use philia093::fdt::{
    FDT_CURRENT_VERSION, FDT_HEADER_LEN, FDT_MAGIC, FdtError, FdtHeader, MAX_DTB_SIZE,
    parse_and_validate_fdt_header,
};

/// FDT structure token: begin node.
pub const FDT_BEGIN_NODE: u32 = 0x0000_0001;
/// FDT structure token: end node.
pub const FDT_END_NODE: u32 = 0x0000_0002;
/// FDT structure token: property.
pub const FDT_PROP: u32 = 0x0000_0003;
/// FDT structure token: no-op padding.
pub const FDT_NOP: u32 = 0x0000_0004;
/// FDT structure token: end of structure block.
pub const FDT_END: u32 = 0x0000_0009;

/// Maximum nested node depth allowed when parsing a DTB or `.dtbo`.
pub const MAX_FDT_DEPTH: usize = 64;

/// Maximum properties allowed per node or total overlay fragments.
pub const MAX_OVERLAY_FRAGMENTS: usize = 128;

/// Minimum byte length of an FDT `mem_rsvmap` block (one 16-byte zero terminator).
pub const FDT_RSVMAP_MIN_BYTES: usize = 16;

/// Maximum valid phandle value (Devicetree Spec reserves `0` and `0xffff_ffff`).
pub const MAX_VALID_PHANDLE: u32 = 0xffff_fffe;

/// Errors returned while validating or applying a `.dtbo` overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtboError {
    /// Base DTB or `.dtbo` failed FDT header validation.
    InvalidHeader(FdtError),
    /// FDT structure block is truncated or misaligned.
    TruncatedStruct,
    /// FDT structure block contains an unknown token.
    UnknownToken(u32),
    /// Missing `FDT_END` or unbalanced `FDT_BEGIN_NODE`/`FDT_END_NODE`.
    UnbalancedTree,
    /// Node nesting exceeded [`MAX_FDT_DEPTH`].
    MaxDepthExceeded,
    /// Node or property name is missing NUL termination or not valid UTF-8.
    InvalidString,
    /// Property `nameoff` fell outside the strings block.
    StringOffsetOutOfBounds,
    /// Header regions (`mem_rsvmap`, `dt_struct`, `dt_strings`) overlap.
    OverlappingRegions,
    /// Phandle value is reserved (`0`/`0xffff_ffff`) or relocation overflowed `u32`.
    PhandleOverflow,
    /// Overlay contains no valid `fragment@*` nodes.
    NoFragments,
    /// Overlay fragment count exceeded [`MAX_OVERLAY_FRAGMENTS`].
    TooManyFragments,
    /// Overlay fragment target path was not found in the base DTB.
    TargetNotFound,
    /// Merged DTB would exceed [`MAX_DTB_SIZE`].
    OutputTooLarge,
}

/// Parsed property inside an FDT node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdtProperty {
    /// Property name (for example `"compatible"` or `"phandle"`).
    pub name: String,
    /// Raw big-endian property value bytes.
    pub value: Vec<u8>,
}

/// Parsed tree representation of an FDT node (pure safe, bounded depth).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdtNode {
    /// Node name (empty string for root node).
    pub name: String,
    /// Properties attached directly to this node.
    pub props: Vec<FdtProperty>,
    /// Child nodes in declaration order.
    pub children: Vec<FdtNode>,
}

/// Summary metadata of a validated `.dtbo` overlay blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtboSummary {
    /// Validated header of the overlay blob.
    pub header: FdtHeader,
    /// Number of `fragment@*` nodes containing an `__overlay__` child.
    pub fragment_count: usize,
    /// Highest phandle observed in the overlay (`0` if none).
    pub max_phandle: u32,
    /// Whether `__fixups__` is present.
    pub has_fixups: bool,
    /// Whether `__symbols__` is present.
    pub has_symbols: bool,
}

/// Returns `true` when three half-open byte intervals are pairwise disjoint.
pub const fn is_region_triple_disjoint(
    a_start: usize,
    a_end: usize,
    b_start: usize,
    b_end: usize,
    c_start: usize,
    c_end: usize,
) -> bool {
    !ranges_overlap(a_start, a_end, b_start, b_end)
        && !ranges_overlap(a_start, a_end, c_start, c_end)
        && !ranges_overlap(b_start, b_end, c_start, c_end)
}

/// Checks that `mem_rsvmap`, `dt_struct`, and `dt_strings` are in bounds and pairwise disjoint.
pub fn validate_region_non_overlap(header: &FdtHeader) -> Result<(), DtboError> {
    let total = header.totalsize;
    let rsv_start = header.off_mem_rsvmap;
    let struct_start = header.off_dt_struct;
    let struct_len = header.size_dt_struct;
    let strings_start = header.off_dt_strings;
    let strings_len = header.size_dt_strings;

    let rsv_end = rsv_start
        .checked_add(FDT_RSVMAP_MIN_BYTES)
        .ok_or(DtboError::InvalidHeader(FdtError::BoundsOverflow))?;
    let struct_end = struct_start
        .checked_add(struct_len)
        .ok_or(DtboError::InvalidHeader(FdtError::BoundsOverflow))?;
    let strings_end = strings_start
        .checked_add(strings_len)
        .ok_or(DtboError::InvalidHeader(FdtError::BoundsOverflow))?;

    if rsv_start < FDT_HEADER_LEN
        || struct_start < FDT_HEADER_LEN
        || strings_start < FDT_HEADER_LEN
        || rsv_end > total
        || struct_end > total
        || strings_end > total
    {
        return Err(DtboError::InvalidHeader(FdtError::BoundsOverflow));
    }

    if !is_region_triple_disjoint(
        rsv_start,
        rsv_end,
        struct_start,
        struct_end,
        strings_start,
        strings_end,
    ) {
        return Err(DtboError::OverlappingRegions);
    }

    Ok(())
}

const fn ranges_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start < b_end && b_start < a_end
}

/// Computes a disjoint, overflow-safe phandle relocation delta for an overlay.
///
/// Every non-zero phandle `p` in the overlay maps to `p + delta`, guaranteeing
/// `base_max < p + delta <= MAX_VALID_PHANDLE` when `overlay_max > 0`.
pub const fn compute_phandle_delta(base_max: u32, overlay_max: u32) -> Result<u32, DtboError> {
    if overlay_max == 0 {
        return Ok(0);
    }
    if overlay_max > MAX_VALID_PHANDLE || base_max > MAX_VALID_PHANDLE {
        return Err(DtboError::PhandleOverflow);
    }
    match base_max.checked_add(overlay_max) {
        Some(sum) if sum <= MAX_VALID_PHANDLE => Ok(base_max),
        _ => Err(DtboError::PhandleOverflow),
    }
}

/// Parses an FDT v16/v17 blob into a bounded pure-safe [`FdtNode`] tree.
pub fn parse_fdt_tree(blob: &[u8]) -> Result<(FdtHeader, FdtNode), DtboError> {
    let header = parse_and_validate_fdt_header(blob).map_err(DtboError::InvalidHeader)?;
    validate_region_non_overlap(&header)?;

    let s_off = header.off_dt_struct;
    let s_end = s_off
        .checked_add(header.size_dt_struct)
        .ok_or(DtboError::TruncatedStruct)?;
    let struct_bytes = blob.get(s_off..s_end).ok_or(DtboError::TruncatedStruct)?;

    let str_off = header.off_dt_strings;
    let str_end = str_off
        .checked_add(header.size_dt_strings)
        .ok_or(DtboError::StringOffsetOutOfBounds)?;
    let strings_bytes = blob
        .get(str_off..str_end)
        .ok_or(DtboError::StringOffsetOutOfBounds)?;

    let mut pos = 0usize;
    let mut stack: Vec<FdtNode> = Vec::new();
    let mut root: Option<FdtNode> = None;
    let mut saw_end = false;

    while pos < struct_bytes.len() {
        let token = read_be_u32(struct_bytes, pos)?;
        pos = pos.checked_add(4).ok_or(DtboError::TruncatedStruct)?;
        match token {
            FDT_BEGIN_NODE => {
                if stack.len() >= MAX_FDT_DEPTH {
                    return Err(DtboError::MaxDepthExceeded);
                }
                let (name, next) = read_aligned_cstr(struct_bytes, pos)?;
                pos = next;
                stack.push(FdtNode {
                    name: String::from(name),
                    props: Vec::new(),
                    children: Vec::new(),
                });
            }
            FDT_END_NODE => {
                let node = stack.pop().ok_or(DtboError::UnbalancedTree)?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if root.replace(node).is_some() {
                    return Err(DtboError::UnbalancedTree);
                }
            }
            FDT_PROP => {
                let len = read_be_u32(struct_bytes, pos)? as usize;
                let nameoff_pos = pos.checked_add(4).ok_or(DtboError::TruncatedStruct)?;
                let nameoff = read_be_u32(struct_bytes, nameoff_pos)? as usize;
                pos = pos.checked_add(8).ok_or(DtboError::TruncatedStruct)?;
                let val_end = pos.checked_add(len).ok_or(DtboError::TruncatedStruct)?;
                let val = struct_bytes
                    .get(pos..val_end)
                    .ok_or(DtboError::TruncatedStruct)?;
                let name = read_cstr_at(strings_bytes, nameoff)?;
                pos = align4(val_end)?;
                let current = stack.last_mut().ok_or(DtboError::UnbalancedTree)?;
                current.props.push(FdtProperty {
                    name: String::from(name),
                    value: val.to_vec(),
                });
            }
            FDT_NOP => {}
            FDT_END => {
                saw_end = true;
                break;
            }
            other => return Err(DtboError::UnknownToken(other)),
        }
    }

    if !saw_end || !stack.is_empty() {
        return Err(DtboError::UnbalancedTree);
    }
    let root_node = root.ok_or(DtboError::UnbalancedTree)?;
    Ok((header, root_node))
}

/// Validates a `.dtbo` overlay blob and returns its summary metadata.
pub fn validate_dtbo(dtbo: &[u8]) -> Result<DtboSummary, DtboError> {
    let (header, root) = parse_fdt_tree(dtbo)?;
    let mut fragment_count = 0usize;
    let mut has_fixups = false;
    let mut has_symbols = false;

    for child in &root.children {
        if child.name == "__fixups__" {
            has_fixups = true;
        } else if child.name == "__symbols__" {
            has_symbols = true;
        } else if child.name.starts_with("fragment@")
            && child.children.iter().any(|c| c.name == "__overlay__")
        {
            fragment_count = fragment_count
                .checked_add(1)
                .ok_or(DtboError::TooManyFragments)?;
            if fragment_count > MAX_OVERLAY_FRAGMENTS {
                return Err(DtboError::TooManyFragments);
            }
        }
    }

    if fragment_count == 0 {
        return Err(DtboError::NoFragments);
    }

    let max_phandle = max_phandle_in_tree(&root)?;
    Ok(DtboSummary {
        header,
        fragment_count,
        max_phandle,
        has_fixups,
        has_symbols,
    })
}

/// Applies all `fragment@*` nodes targeting `target-path` from `dtbo` onto `base_dtb`,
/// relocating overlay phandles into a disjoint range and returning a validated FDT v17 blob.
pub fn apply_overlay(base_dtb: &[u8], dtbo: &[u8]) -> Result<Vec<u8>, DtboError> {
    apply_dtbo_overlay(base_dtb, dtbo)
}

/// Applies all `fragment@*` nodes targeting `target-path` from `dtbo` onto `base_dtb`,
/// relocating overlay phandles into a disjoint range and returning a validated FDT v17 blob.
pub fn apply_dtbo_overlay(base_dtb: &[u8], dtbo: &[u8]) -> Result<Vec<u8>, DtboError> {
    let (base_hdr, mut base_root) = parse_fdt_tree(base_dtb)?;
    let (_, overlay_root) = parse_fdt_tree(dtbo)?;

    let base_max = max_phandle_in_tree(&base_root)?;
    let overlay_max = max_phandle_in_tree(&overlay_root)?;
    let delta = compute_phandle_delta(base_max, overlay_max)?;

    let mut applied = 0usize;
    for frag in &overlay_root.children {
        if !frag.name.starts_with("fragment@") {
            continue;
        }
        let Some(overlay_node) = frag.children.iter().find(|c| c.name == "__overlay__") else {
            continue;
        };
        applied = applied.checked_add(1).ok_or(DtboError::TooManyFragments)?;
        if applied > MAX_OVERLAY_FRAGMENTS {
            return Err(DtboError::TooManyFragments);
        }

        let target_path = frag
            .props
            .iter()
            .find(|p| p.name == "target-path")
            .and_then(|p| parse_nul_terminated_str(&p.value))
            .ok_or(DtboError::TargetNotFound)?;

        let target_node =
            find_node_by_path_mut(&mut base_root, target_path).ok_or(DtboError::TargetNotFound)?;
        merge_overlay_node(target_node, overlay_node, delta)?;
    }

    if applied == 0 {
        return Err(DtboError::NoFragments);
    }

    let out = serialize_fdt_v17(&base_root, base_hdr.boot_cpuid_phys)?;
    if out.len() > MAX_DTB_SIZE {
        return Err(DtboError::OutputTooLarge);
    }
    // Re-validate serialized output before returning.
    parse_and_validate_fdt_header(&out).map_err(DtboError::InvalidHeader)?;
    Ok(out)
}

fn max_phandle_in_tree(root: &FdtNode) -> Result<u32, DtboError> {
    let mut max_val = 0u32;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        for prop in &node.props {
            if (prop.name == "phandle" || prop.name == "linux,phandle") && prop.value.len() == 4 {
                let val = u32::from_be_bytes([
                    prop.value[0],
                    prop.value[1],
                    prop.value[2],
                    prop.value[3],
                ]);
                if val == 0 || val > MAX_VALID_PHANDLE {
                    return Err(DtboError::PhandleOverflow);
                }
                if val > max_val {
                    max_val = val;
                }
            }
        }
        for child in &node.children {
            stack.push(child);
        }
    }
    Ok(max_val)
}

fn merge_overlay_node(
    dst: &mut FdtNode,
    src: &FdtNode,
    phandle_delta: u32,
) -> Result<(), DtboError> {
    for prop in &src.props {
        let mut value = prop.value.clone();
        if (prop.name == "phandle" || prop.name == "linux,phandle") && value.len() == 4 {
            let orig = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            let relocated = orig
                .checked_add(phandle_delta)
                .filter(|&v| v > 0 && v <= MAX_VALID_PHANDLE)
                .ok_or(DtboError::PhandleOverflow)?;
            value.copy_from_slice(&relocated.to_be_bytes());
        }
        if let Some(existing) = dst.props.iter_mut().find(|p| p.name == prop.name) {
            existing.value = value;
        } else {
            dst.props.push(FdtProperty {
                name: prop.name.clone(),
                value,
            });
        }
    }
    for child in &src.children {
        if let Some(existing) = dst.children.iter_mut().find(|c| c.name == child.name) {
            merge_overlay_node(existing, child, phandle_delta)?;
        } else {
            let mut cloned = FdtNode {
                name: child.name.clone(),
                props: Vec::new(),
                children: Vec::new(),
            };
            merge_overlay_node(&mut cloned, child, phandle_delta)?;
            dst.children.push(cloned);
        }
    }
    Ok(())
}

fn find_node_by_path_mut<'a>(root: &'a mut FdtNode, path: &str) -> Option<&'a mut FdtNode> {
    if path == "/" {
        return Some(root);
    }
    let rel = path.strip_prefix('/')?;
    let mut cur = root;
    for seg in rel.split('/') {
        if seg.is_empty() {
            return None;
        }
        cur = cur.children.iter_mut().find(|c| c.name == seg)?;
    }
    Some(cur)
}

/// Serializes an [`FdtNode`] tree into a canonical, 4-byte-aligned FDT v17 DTB buffer.
pub fn serialize_fdt_v17(root: &FdtNode, boot_cpuid_phys: u32) -> Result<Vec<u8>, DtboError> {
    let mut struct_buf = Vec::new();
    let mut strings_buf = Vec::new();
    encode_node(root, &mut struct_buf, &mut strings_buf, 0)?;
    struct_buf.extend_from_slice(&FDT_END.to_be_bytes());

    let off_mem_rsvmap = FDT_HEADER_LEN;
    // One empty 16-byte terminator entry in mem_rsvmap.
    let off_dt_struct = off_mem_rsvmap + 16;
    let size_dt_struct = struct_buf.len();
    let off_dt_strings = off_dt_struct
        .checked_add(size_dt_struct)
        .ok_or(DtboError::OutputTooLarge)?;
    let size_dt_strings = strings_buf.len();
    let totalsize = off_dt_strings
        .checked_add(size_dt_strings)
        .ok_or(DtboError::OutputTooLarge)?;
    if totalsize > MAX_DTB_SIZE {
        return Err(DtboError::OutputTooLarge);
    }

    let mut out = vec![0u8; totalsize];
    let fields: [u32; 10] = [
        FDT_MAGIC,
        totalsize as u32,
        off_dt_struct as u32,
        off_dt_strings as u32,
        off_mem_rsvmap as u32,
        FDT_CURRENT_VERSION,
        16,
        boot_cpuid_phys,
        size_dt_strings as u32,
        size_dt_struct as u32,
    ];
    for (i, word) in fields.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out[off_dt_struct..off_dt_struct + size_dt_struct].copy_from_slice(&struct_buf);
    out[off_dt_strings..off_dt_strings + size_dt_strings].copy_from_slice(&strings_buf);
    Ok(out)
}

fn encode_node(
    node: &FdtNode,
    struct_buf: &mut Vec<u8>,
    strings_buf: &mut Vec<u8>,
    depth: usize,
) -> Result<(), DtboError> {
    if depth >= MAX_FDT_DEPTH {
        return Err(DtboError::MaxDepthExceeded);
    }
    struct_buf.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    struct_buf.extend_from_slice(node.name.as_bytes());
    struct_buf.push(0);
    pad4(struct_buf);

    for prop in &node.props {
        let nameoff = intern_string(strings_buf, &prop.name)?;
        let prop_len = u32::try_from(prop.value.len()).map_err(|_| DtboError::OutputTooLarge)?;
        struct_buf.extend_from_slice(&FDT_PROP.to_be_bytes());
        struct_buf.extend_from_slice(&prop_len.to_be_bytes());
        struct_buf.extend_from_slice(&nameoff.to_be_bytes());
        struct_buf.extend_from_slice(&prop.value);
        pad4(struct_buf);
    }

    for child in &node.children {
        encode_node(child, struct_buf, strings_buf, depth + 1)?;
    }
    struct_buf.extend_from_slice(&FDT_END_NODE.to_be_bytes());
    Ok(())
}

fn intern_string(strings_buf: &mut Vec<u8>, s: &str) -> Result<u32, DtboError> {
    let needle = s.as_bytes();
    let mut start = 0usize;
    while start < strings_buf.len() {
        if let Some(rel) = strings_buf[start..].iter().position(|&b| b == 0) {
            if &strings_buf[start..start + rel] == needle {
                return u32::try_from(start).map_err(|_| DtboError::OutputTooLarge);
            }
            start += rel + 1;
        } else {
            break;
        }
    }
    let off = u32::try_from(strings_buf.len()).map_err(|_| DtboError::OutputTooLarge)?;
    strings_buf.extend_from_slice(needle);
    strings_buf.push(0);
    Ok(off)
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn read_be_u32(bytes: &[u8], off: usize) -> Result<u32, DtboError> {
    let end = off.checked_add(4).ok_or(DtboError::TruncatedStruct)?;
    let slice = bytes.get(off..end).ok_or(DtboError::TruncatedStruct)?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_aligned_cstr(bytes: &[u8], off: usize) -> Result<(&str, usize), DtboError> {
    let slice = bytes.get(off..).ok_or(DtboError::TruncatedStruct)?;
    let nul = slice
        .iter()
        .position(|&b| b == 0)
        .ok_or(DtboError::InvalidString)?;
    let s = core::str::from_utf8(&slice[..nul]).map_err(|_| DtboError::InvalidString)?;
    let next = align4(off.checked_add(nul + 1).ok_or(DtboError::TruncatedStruct)?)?;
    Ok((s, next))
}

fn read_cstr_at(strings: &[u8], off: usize) -> Result<&str, DtboError> {
    let slice = strings
        .get(off..)
        .ok_or(DtboError::StringOffsetOutOfBounds)?;
    let nul = slice
        .iter()
        .position(|&b| b == 0)
        .ok_or(DtboError::InvalidString)?;
    core::str::from_utf8(&slice[..nul]).map_err(|_| DtboError::InvalidString)
}

fn parse_nul_terminated_str(bytes: &[u8]) -> Option<&str> {
    let nul = bytes.iter().position(|&b| b == 0)?;
    core::str::from_utf8(&bytes[..nul]).ok()
}

fn align4(v: usize) -> Result<usize, DtboError> {
    v.checked_add(3)
        .map(|x| x & !3)
        .ok_or(DtboError::TruncatedStruct)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prop_str(name: &str, val: &str) -> FdtProperty {
        let mut bytes = val.as_bytes().to_vec();
        bytes.push(0);
        FdtProperty {
            name: String::from(name),
            value: bytes,
        }
    }

    fn prop_u32(name: &str, val: u32) -> FdtProperty {
        FdtProperty {
            name: String::from(name),
            value: val.to_be_bytes().to_vec(),
        }
    }

    #[test]
    fn validates_and_applies_dtbo_with_phandle_relocation() {
        let base_tree = FdtNode {
            name: String::new(),
            props: vec![
                prop_str("compatible", "elysia,board"),
                prop_u32("phandle", 1),
            ],
            children: vec![FdtNode {
                name: String::from("soc"),
                props: vec![prop_u32("phandle", 5)],
                children: Vec::new(),
            }],
        };
        let overlay_tree = FdtNode {
            name: String::new(),
            props: Vec::new(),
            children: vec![FdtNode {
                name: String::from("fragment@0"),
                props: vec![prop_str("target-path", "/soc")],
                children: vec![FdtNode {
                    name: String::from("__overlay__"),
                    props: vec![prop_str("status", "okay")],
                    children: vec![FdtNode {
                        name: String::from("panel@0"),
                        props: vec![
                            prop_str("compatible", "elysia,panel"),
                            prop_u32("phandle", 2),
                        ],
                        children: Vec::new(),
                    }],
                }],
            }],
        };

        let base_dtb = serialize_fdt_v17(&base_tree, 0).expect("base");
        let dtbo = serialize_fdt_v17(&overlay_tree, 0).expect("dtbo");
        let summary = validate_dtbo(&dtbo).expect("valid dtbo");
        assert_eq!(summary.fragment_count, 1);
        assert_eq!(summary.max_phandle, 2);

        let merged = apply_dtbo_overlay(&base_dtb, &dtbo).expect("merged");
        let (_, merged_tree) = parse_fdt_tree(&merged).expect("reparse");
        let soc = &merged_tree.children[0];
        assert_eq!(soc.name, "soc");
        let panel = soc
            .children
            .iter()
            .find(|c| c.name == "panel@0")
            .expect("panel");
        let phandle_prop = panel
            .props
            .iter()
            .find(|p| p.name == "phandle")
            .expect("phandle");
        // base_max = 5, overlay phandle = 2 -> relocated to 7 (strictly disjoint from 1..=5).
        assert_eq!(phandle_prop.value, 7u32.to_be_bytes());
    }

    #[test]
    fn rejects_phandle_overflow_and_missing_target() {
        assert_eq!(
            compute_phandle_delta(MAX_VALID_PHANDLE, 1),
            Err(DtboError::PhandleOverflow)
        );
        assert_eq!(compute_phandle_delta(5, 0), Ok(0));

        let base = serialize_fdt_v17(
            &FdtNode {
                name: String::new(),
                props: Vec::new(),
                children: Vec::new(),
            },
            0,
        )
        .expect("base");
        let dtbo = serialize_fdt_v17(
            &FdtNode {
                name: String::new(),
                props: Vec::new(),
                children: vec![FdtNode {
                    name: String::from("fragment@0"),
                    props: vec![prop_str("target-path", "/missing")],
                    children: vec![FdtNode {
                        name: String::from("__overlay__"),
                        props: Vec::new(),
                        children: Vec::new(),
                    }],
                }],
            },
            0,
        )
        .expect("dtbo");
        assert_eq!(
            apply_dtbo_overlay(&base, &dtbo),
            Err(DtboError::TargetNotFound)
        );
    }

    #[test]
    fn rejects_overlapping_header_regions() {
        let hdr = FdtHeader {
            totalsize: 256,
            off_dt_struct: 64,
            off_dt_strings: 96,
            off_mem_rsvmap: 40,
            version: 17,
            last_comp_version: 16,
            boot_cpuid_phys: 0,
            size_dt_strings: 64,
            size_dt_struct: 64,
        };
        assert_eq!(
            validate_region_non_overlap(&hdr),
            Err(DtboError::OverlappingRegions)
        );
    }

    #[test]
    fn rejects_mem_rsvmap_partial_overlap_and_truncated_terminator() {
        // rsvmap starts at 48, mandatory 16-byte terminator ends at 64 (OK).
        let ok = FdtHeader {
            totalsize: 256,
            off_dt_struct: 64,
            off_dt_strings: 128,
            off_mem_rsvmap: 48,
            version: 17,
            last_comp_version: 16,
            boot_cpuid_phys: 0,
            size_dt_strings: 64,
            size_dt_struct: 64,
        };
        assert_eq!(validate_region_non_overlap(&ok), Ok(()));

        // rsvmap starts at 56 -> terminator [56, 72) overlaps dt_struct [64, 128).
        let mut partial_overlap = ok;
        partial_overlap.off_mem_rsvmap = 56;
        assert_eq!(
            validate_region_non_overlap(&partial_overlap),
            Err(DtboError::OverlappingRegions)
        );

        // rsvmap starts at dt_struct start (64) -> full overlap.
        let mut same_start = ok;
        same_start.off_mem_rsvmap = 64;
        assert_eq!(
            validate_region_non_overlap(&same_start),
            Err(DtboError::OverlappingRegions)
        );

        // rsvmap starts at 248 -> [248, 264) exceeds totalsize 256.
        let mut truncated = ok;
        truncated.off_mem_rsvmap = 248;
        assert_eq!(
            validate_region_non_overlap(&truncated),
            Err(DtboError::InvalidHeader(FdtError::BoundsOverflow))
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_phandle_delta_disjoint_and_in_bounds() {
        let base_max: u32 = kani::any();
        let overlay_max: u32 = kani::any();
        if let Ok(delta) = compute_phandle_delta(base_max, overlay_max) {
            if overlay_max > 0 {
                assert_eq!(delta, base_max);
                assert!(base_max <= MAX_VALID_PHANDLE);
                assert!(overlay_max <= MAX_VALID_PHANDLE);
                assert!(base_max + overlay_max <= MAX_VALID_PHANDLE);
            }
        }
    }

    #[kani::proof]
    fn kani_ranges_overlap_is_symmetric() {
        let a_s: usize = kani::any();
        let a_e: usize = kani::any();
        let b_s: usize = kani::any();
        let b_e: usize = kani::any();
        assert_eq!(
            ranges_overlap(a_s, a_e, b_s, b_e),
            ranges_overlap(b_s, b_e, a_s, a_e)
        );
    }

    #[kani::proof]
    fn kani_region_triple_disjoint_sound() {
        let a_s: usize = kani::any();
        let a_e: usize = kani::any();
        let b_s: usize = kani::any();
        let b_e: usize = kani::any();
        let c_s: usize = kani::any();
        let c_e: usize = kani::any();
        if is_region_triple_disjoint(a_s, a_e, b_s, b_e, c_s, c_e) {
            assert!(!ranges_overlap(a_s, a_e, b_s, b_e));
            assert!(!ranges_overlap(a_s, a_e, c_s, c_e));
            assert!(!ranges_overlap(b_s, b_e, c_s, c_e));
        }
        assert!(is_region_triple_disjoint(40, 56, 56, 120, 120, 180));
        assert!(!is_region_triple_disjoint(56, 72, 64, 128, 128, 192));
    }
}

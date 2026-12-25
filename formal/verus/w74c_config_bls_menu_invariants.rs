//! Verus invariants for Wave 74C `PhiLia093` hostile ESP config, BLS path,
//! parsing expansion, menu geometry, and UEFI descriptor-range hardening
//! (`DAB-1294`, `DAB-1213`).

use vstd::prelude::*;

verus! {

pub const MAX_ESP_CONFIG_BYTES: usize = 262_144;
pub const MAX_CONFIG_ENTRIES: usize = 256;
pub const MAX_CONFIG_TOML_DEPTH: usize = 16;
pub const MAX_CONFIG_STRING_BYTES: usize = 4096;
pub const MAX_MATRIX_COMBINATIONS: usize = 4096;
pub const MAX_STAMP_OUTPUT_BYTES: usize = 65_536;
pub const MAX_BLS_PATH_BYTES: usize = 1024;
pub const MAX_FRAMEBUFFER_DIM: usize = 16_384;
pub const MAX_MENU_ENTRIES: usize = 65_536;
pub const PHYS_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const PHYS_POISON_32: u64 = 0xFFFF_FFFF;

pub open spec fn spec_config_size_ok(len: usize) -> bool {
    len <= MAX_ESP_CONFIG_BYTES
}

pub open spec fn spec_config_depth_ok(depth: usize) -> bool {
    depth <= MAX_CONFIG_TOML_DEPTH
}

pub open spec fn spec_config_entries_ok(count: usize) -> bool {
    count <= MAX_CONFIG_ENTRIES
}

pub open spec fn spec_config_str_ok(len: usize, has_ctrl: bool) -> bool {
    len <= MAX_CONFIG_STRING_BYTES && !has_ctrl
}

pub open spec fn spec_matrix_cap_ok(product: int) -> bool {
    0 <= product && product <= (MAX_MATRIX_COMBINATIONS as int)
}

pub open spec fn spec_stamp_size_ok(base: int, growth: int) -> bool {
    base >= 0 && growth >= 0 && base + growth <= (MAX_STAMP_OUTPUT_BYTES as int)
}

pub open spec fn spec_bls_path_ok(len: usize, has_ctrl: bool, has_traversal: bool, has_scheme: bool) -> bool {
    len > 0 && len <= MAX_BLS_PATH_BYTES && !has_ctrl && !has_traversal && !has_scheme
}

pub open spec fn spec_fb_req_ok(width: usize, height: usize, entries: usize) -> bool {
    width > 0 && width <= MAX_FRAMEBUFFER_DIM
        && height > 0 && height <= MAX_FRAMEBUFFER_DIM
        && entries <= MAX_MENU_ENTRIES
}

pub open spec fn spec_scroll_ok(offset: usize, visible: usize, total: usize) -> bool {
    visible > 0 && total > 0 && offset < total
}

pub open spec fn spec_phys_copy_range_ok(addr: u64, len: u64) -> bool {
    addr != 0u64
        && addr != PHYS_POISON_64
        && addr != PHYS_POISON_32
        && (addr as int) + (len as int) <= (PHYS_POISON_64 as int)
}

pub proof fn lemma_config_oversized_rejected(len: usize)
    requires
        len > MAX_ESP_CONFIG_BYTES,
    ensures
        !spec_config_size_ok(len),
{
}

pub proof fn lemma_config_nesting_bounded(depth: usize)
    requires
        depth > MAX_CONFIG_TOML_DEPTH,
    ensures
        !spec_config_depth_ok(depth),
{
}

pub proof fn lemma_config_entries_bounded(count: usize)
    requires
        count > MAX_CONFIG_ENTRIES,
    ensures
        !spec_config_entries_ok(count),
{
}

pub proof fn lemma_config_str_rejects_ctrl_and_oversize(len: usize, has_ctrl: bool)
    ensures
        spec_config_str_ok(len, has_ctrl) ==> (len <= MAX_CONFIG_STRING_BYTES && !has_ctrl),
{
}

pub proof fn lemma_matrix_product_overflow_rejected(a: u64, b: u64)
    requires
        a > 0u64,
        b > 0u64,
        (a as int) * (b as int) > (MAX_MATRIX_COMBINATIONS as int),
    ensures
        !spec_matrix_cap_ok((a as int) * (b as int)),
{
}

pub proof fn lemma_stamp_output_capped(base: int, growth: int)
    requires
        spec_stamp_size_ok(base, growth),
    ensures
        base + growth <= 65_536int,
{
}

pub proof fn lemma_bls_traversal_rejected(len: usize, has_ctrl: bool, has_scheme: bool)
    ensures
        !spec_bls_path_ok(len, has_ctrl, true, has_scheme),
{
}

pub proof fn lemma_bls_ctrl_and_scheme_rejected(len: usize)
    ensures
        !spec_bls_path_ok(len, true, false, false),
        !spec_bls_path_ok(len, false, false, true),
        !spec_bls_path_ok(0usize, false, false, false),
{
}

pub proof fn lemma_fb_zero_and_oversize_rejected(width: usize, height: usize, entries: usize)
    ensures
        !spec_fb_req_ok(0usize, height, entries),
        !spec_fb_req_ok(width, 0usize, entries),
        entries > MAX_MENU_ENTRIES ==> !spec_fb_req_ok(width, height, entries),
{
}

pub proof fn lemma_scroll_bounds_valid(offset: usize, visible: usize, total: usize)
    ensures
        spec_scroll_ok(offset, visible, total) ==> (visible > 0 && offset < total),
{
}

pub proof fn lemma_phys_copy_rejects_null_and_poison(len: u64)
    ensures
        !spec_phys_copy_range_ok(0u64, len),
        !spec_phys_copy_range_ok(PHYS_POISON_64, len),
        !spec_phys_copy_range_ok(PHYS_POISON_32, len),
{
}

pub proof fn lemma_phys_copy_no_wraparound(addr: u64, len: u64)
    requires
        spec_phys_copy_range_ok(addr, len),
    ensures
        (addr as int) + (len as int) <= 0xFFFF_FFFF_FFFF_FFFFint,
{
}

} // verus!

fn main() {}

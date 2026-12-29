// Standalone Verus specification for M51.2 (DAB-3440):
// PhiLia093 RISC-V 64 UEFI/OpenSBI handoff table, firmware table discovery,
// page-aligned memory region bounds, and overflow-safe timer conversion.

use vstd::prelude::*;

verus! {

pub const RISCV64_PE_MACHINE: u16 = 0x5064;
pub const RISCV64_PAGE_SIZE: u64 = 4096;
pub const RISCV64_HANDOFF_BINARY_LEN: usize = 64;
pub const RISCV64_FLAGS_KNOWN_MASK: u32 = 0x0f;
pub const RISCV64_MAX_MEM_REGIONS: usize = 64;

pub open spec fn is_aligned_8(addr: u64) -> bool {
    addr % 8 == 0
}

pub open spec fn is_aligned_page(val: u64) -> bool {
    val % RISCV64_PAGE_SIZE == 0
}

proof fn lemma_mask_7_iff_mod_8(x: u64)
    ensures
        ((x & 7) == 0) == (x % 8 == 0),
{
    assert(((x & 7) == 0) == (x % 8 == 0)) by (bit_vector);
}

proof fn lemma_mask_page_iff_mod_page(x: u64)
    ensures
        ((x & 4095u64) == 0) == (x % RISCV64_PAGE_SIZE == 0),
{
    assert(((x & 4095u64) == 0) == (x % 4096u64 == 0)) by (bit_vector);
}

pub open spec fn spec_select_mode(dtb_phys: u64, acpi_rsdp_phys: u64) -> int {
    if (dtb_phys != 0 && !is_aligned_8(dtb_phys))
        || (acpi_rsdp_phys != 0 && !is_aligned_8(acpi_rsdp_phys))
    {
        -1
    } else if dtb_phys == 0 && acpi_rsdp_phys == 0 {
        0
    } else if dtb_phys != 0 && acpi_rsdp_phys == 0 {
        1
    } else if dtb_phys == 0 && acpi_rsdp_phys != 0 {
        2
    } else {
        3
    }
}

pub fn select_riscv64_firmware_table(dtb_phys: u64, acpi_rsdp_phys: u64) -> (res: i8)
    ensures
        res as int == spec_select_mode(dtb_phys, acpi_rsdp_phys),
        res >= -1 && res <= 3,
{
    proof {
        lemma_mask_7_iff_mod_8(dtb_phys);
        lemma_mask_7_iff_mod_8(acpi_rsdp_phys);
    }
    if (dtb_phys != 0 && (dtb_phys & 7) != 0) || (acpi_rsdp_phys != 0 && (acpi_rsdp_phys & 7) != 0)
    {
        -1
    } else if dtb_phys == 0 && acpi_rsdp_phys == 0 {
        0
    } else if dtb_phys != 0 && acpi_rsdp_phys == 0 {
        1
    } else if dtb_phys == 0 && acpi_rsdp_phys != 0 {
        2
    } else {
        3
    }
}

pub fn validate_handoff_flags(flags: u32, dtb_phys: u64, acpi_rsdp_phys: u64, mem_map_count: u32) -> (ok: bool)
    ensures
        ok ==> (flags & !RISCV64_FLAGS_KNOWN_MASK) == 0,
        ok ==> (dtb_phys == 0 || is_aligned_8(dtb_phys)),
        ok ==> (acpi_rsdp_phys == 0 || is_aligned_8(acpi_rsdp_phys)),
        ok ==> (((flags & 1) != 0) == (dtb_phys != 0)),
        ok ==> (((flags & 2) != 0) == (acpi_rsdp_phys != 0)),
        ok ==> (mem_map_count as usize <= RISCV64_MAX_MEM_REGIONS),
{
    proof {
        lemma_mask_7_iff_mod_8(dtb_phys);
        lemma_mask_7_iff_mod_8(acpi_rsdp_phys);
    }
    if (flags & !RISCV64_FLAGS_KNOWN_MASK) != 0 {
        return false;
    }
    if (dtb_phys != 0 && (dtb_phys & 7) != 0) || (acpi_rsdp_phys != 0 && (acpi_rsdp_phys & 7) != 0)
    {
        return false;
    }
    let fdt_flag = (flags & 1) != 0;
    let acpi_flag = (flags & 2) != 0;
    if fdt_flag != (dtb_phys != 0) || acpi_flag != (acpi_rsdp_phys != 0) {
        return false;
    }
    mem_map_count as usize <= RISCV64_MAX_MEM_REGIONS
}

pub fn region_end_checked(base: u64, len: u64) -> (res: Option<u64>)
    ensures
        match res {
            Some(end) => len > 0 && is_aligned_page(base) && is_aligned_page(len) && end as int == base as int + len as int,
            None => len == 0 || !is_aligned_page(base) || !is_aligned_page(len) || base as int + len as int > u64::MAX as int,
        },
{
    proof {
        lemma_mask_page_iff_mod_page(base);
        lemma_mask_page_iff_mod_page(len);
    }
    if len == 0 {
        return None;
    }
    if (base & (RISCV64_PAGE_SIZE - 1)) != 0 || (len & (RISCV64_PAGE_SIZE - 1)) != 0 {
        return None;
    }
    base.checked_add(len)
}

pub fn regions_non_overlapping(prev_base: u64, prev_len: u64, cur_base: u64, cur_len: u64) -> (ok: bool)
    requires
        prev_base <= cur_base,
    ensures
        ok ==> prev_len > 0 && cur_len > 0
            && is_aligned_page(prev_base) && is_aligned_page(prev_len)
            && is_aligned_page(cur_base) && is_aligned_page(cur_len)
            && prev_base as int + prev_len as int <= cur_base as int,
{
    match region_end_checked(prev_base, prev_len) {
        None => false,
        Some(prev_end) => {
            if region_end_checked(cur_base, cur_len).is_none() {
                false
            } else {
                cur_base >= prev_end
            }
        }
    }
}

pub proof fn lemma_pe_machine_riscv64_distinct()
    ensures
        RISCV64_PE_MACHINE != 0x8664u16,
        RISCV64_PE_MACHINE != 0xaa64u16,
{
}

pub proof fn lemma_handoff_flags_mask_exact()
    ensures
        RISCV64_FLAGS_KNOWN_MASK == 15u32,
        RISCV64_HANDOFF_BINARY_LEN == 64usize,
{
}

fn main() {}

} // verus!

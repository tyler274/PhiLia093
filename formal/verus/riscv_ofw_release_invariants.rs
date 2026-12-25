//! Unbounded Verus formal invariants for Wave 63B:
//! - RISC-V UEFI / OFW DeviceTree `boot-hartid` bound & `initrd` range validity
//! - Shrink-only stale-brand allowlist ceiling monotonicity
//! - Non-overlapping `mem_rsvmap` reservation check (overflow-free)
//! - Publishable crate count release-readiness gate

use vstd::prelude::*;

verus! {

pub spec const PRIOR_MAX_ALLOWLIST: u64 = 77;
pub spec const NEW_MAX_ALLOWLIST: u64 = 63;
pub spec const PUBLISHABLE_CRATE_COUNT: u64 = 9;
pub spec const DEFAULT_MAX_HART_ID: u32 = 4096;

pub open spec fn region_end_valid(start: u64, size: u64) -> bool {
    size > 0 && start <= u64::MAX - size
}

pub open spec fn regions_disjoint(a_start: u64, a_size: u64, b_start: u64, b_size: u64) -> bool {
    region_end_valid(a_start, a_size)
        && region_end_valid(b_start, b_size)
        && (a_start + a_size <= b_start || b_start + b_size <= a_start)
}

pub proof fn lemma_allowlist_ceiling_strictly_shrank()
    ensures
        NEW_MAX_ALLOWLIST < PRIOR_MAX_ALLOWLIST,
        PRIOR_MAX_ALLOWLIST - NEW_MAX_ALLOWLIST == 14,
{
}

pub fn check_hart_id_and_initrd(
    hart_id: u32,
    max_hart_id: u32,
    initrd_start: u64,
    initrd_end: u64,
) -> (res: Result<(), u8>)
    ensures
        res.is_ok() <==> (hart_id <= max_hart_id && initrd_start < initrd_end),
{
    if hart_id > max_hart_id {
        return Err(1);
    }
    if initrd_start >= initrd_end {
        return Err(2);
    }
    Ok(())
}

pub fn check_regions_disjoint(a_start: u64, a_size: u64, b_start: u64, b_size: u64) -> (res: Result<(), u8>)
    ensures
        res.is_ok() <==> regions_disjoint(a_start, a_size, b_start, b_size),
{
    if a_size == 0 || b_size == 0 {
        return Err(1);
    }
    let a_end = match a_start.checked_add(a_size) {
        Some(v) => v,
        None => return Err(2),
    };
    let b_end = match b_start.checked_add(b_size) {
        Some(v) => v,
        None => return Err(2),
    };
    if a_end <= b_start || b_end <= a_start {
        Ok(())
    } else {
        Err(3)
    }
}

pub fn check_release_gate(
    allowlist_entries: u64,
    allowlist_ceiling: u64,
    packaged_ok: u64,
    required_crates: u64,
) -> (ready: bool)
    ensures
        ready <==> (
            allowlist_entries <= allowlist_ceiling
                && allowlist_ceiling <= PRIOR_MAX_ALLOWLIST
                && packaged_ok == required_crates
                && required_crates == PUBLISHABLE_CRATE_COUNT
        ),
{
    allowlist_entries <= allowlist_ceiling
        && allowlist_ceiling <= 77
        && packaged_ok == required_crates
        && required_crates == 9
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        regions_disjoint(0x8000_0000u64, 0x20_0000u64, 0x8400_0000u64, 0x40_0000u64),
        !regions_disjoint(0x8000_0000u64, 0x2000u64, 0x8000_1000u64, 0x2000u64),
{
}

fn main() {}

} // verus!

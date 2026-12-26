//! Standalone Verus invariants for PhiLia093 FPGA bitstream trust-anchor handoff (Wave 83 Track 83E, DAB-1432).

use vstd::prelude::*;

verus! {

pub const FPGA_HANDOFF_BINARY_LEN: usize = 128;
pub const FPGA_MAX_PCR_INDEX: u32 = 23;
pub const FPGA_FLAGS_KNOWN_MASK: u16 = 0x0007;

pub open spec fn valid_handoff(flags: u16, pcr_index: u32, pubkey_nonzero: bool) -> bool {
    ((flags & !FPGA_FLAGS_KNOWN_MASK) == 0)
        && (pcr_index <= FPGA_MAX_PCR_INDEX)
        && pubkey_nonzero
}

pub open spec fn epoch_accepted(floor: u64, candidate: u64) -> bool {
    candidate >= floor
}

pub proof fn proof_wire_layout_sums_to_128()
    ensures
        8 + 2 + 2 + 4 + 8 + 32 + 48 + 20 + 4 == FPGA_HANDOFF_BINARY_LEN,
{
}

pub proof fn proof_valid_handoff_rejects_unknown_flags(flags: u16, pcr_index: u32, pubkey_nonzero: bool)
    requires
        valid_handoff(flags, pcr_index, pubkey_nonzero),
    ensures
        (flags & !FPGA_FLAGS_KNOWN_MASK) == 0,
        pcr_index <= FPGA_MAX_PCR_INDEX,
        pubkey_nonzero,
{
}

pub proof fn proof_zero_pubkey_always_rejected(flags: u16, pcr_index: u32)
    ensures
        !valid_handoff(flags, pcr_index, false),
{
}

pub proof fn proof_pcr_above_23_rejected(flags: u16, pcr_index: u32, pubkey_nonzero: bool)
    requires
        pcr_index > FPGA_MAX_PCR_INDEX,
    ensures
        !valid_handoff(flags, pcr_index, pubkey_nonzero),
{
}

pub proof fn proof_epoch_monotonic_advance(floor: u64, mid: u64, next: u64)
    requires
        epoch_accepted(floor, mid),
        epoch_accepted(mid, next),
    ensures
        epoch_accepted(floor, next),
        next >= floor,
{
}

pub proof fn proof_epoch_rollback_rejected(floor: u64, stale: u64)
    requires
        stale < floor,
    ensures
        !epoch_accepted(floor, stale),
{
}

pub proof fn proof_epoch_reflexive(floor: u64)
    ensures
        epoch_accepted(floor, floor),
{
}

} // verus!

fn main() {}

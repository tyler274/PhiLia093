// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Unbounded Verus SMT proofs for runtime `multiboot2` action Secure Boot
// gating, handover latch absorbing-exit semantics, and pointer validation
// (`DAB-1097`, `DAB-1095`).
//
// Zero escapes (`assume` / `admit` / `external_body` / `unsafe` / `axiom`).

use vstd::prelude::*;

verus! {

pub open spec fn mb2_sb_allowed(
    sb_enforcing: bool,
    sb_enabled: bool,
    sig_verified: bool,
    has_sha256: bool,
) -> bool {
    if sb_enforcing {
        sig_verified && has_sha256
    } else if sb_enabled {
        sig_verified || has_sha256
    } else {
        true
    }
}

pub proof fn proof_enforcing_sb_requires_both(
    sb_enabled: bool,
    sig_verified: bool,
    has_sha256: bool,
)
    ensures
        mb2_sb_allowed(true, sb_enabled, sig_verified, has_sha256)
            == (sig_verified && has_sha256),
{
}

pub proof fn proof_enabled_sb_rejects_unverified(sb_enforcing: bool)
    ensures
        !mb2_sb_allowed(sb_enforcing, true, false, false),
{
}

pub open spec fn mb2_ptrs_valid(entry: nat, info_pa: nat, max_u32: nat) -> bool {
    entry > 0 && info_pa > 0 && (info_pa % 8 == 0) && entry <= max_u32 && info_pa <= max_u32
}

pub proof fn proof_mb2_ptrs_aligned_and_bounded(entry: nat, info_pa: nat, max_u32: nat)
    requires
        mb2_ptrs_valid(entry, info_pa, max_u32),
    ensures
        entry != 0,
        info_pa != 0,
        info_pa % 8 == 0,
        info_pa <= max_u32,
{
}

// Latch states: 0 = IDLE, 1 = STAGED, 2 = EXITED (absorbing), 3 = ABORTED.
pub open spec fn mb2_latch_step(cur: nat, next: nat) -> bool {
    (cur == 0 && next == 1)
        || (cur == 1 && (next == 2 || next == 3))
        || (cur == 3 && next == 0)
}

pub proof fn proof_exited_state_is_absorbing(next: nat)
    ensures
        !mb2_latch_step(2, next),
{
}

pub open spec fn mb2_next_gen(g: nat, max_g: nat) -> nat {
    if g >= max_g { 1 } else { g + 1 }
}

pub proof fn proof_mb2_next_gen_stays_valid(g: nat, max_g: nat)
    requires
        max_g >= 1,
        1 <= g,
        g <= max_g,
    ensures
        1 <= mb2_next_gen(g, max_g),
        mb2_next_gen(g, max_g) <= max_g,
        max_g > 1 ==> mb2_next_gen(g, max_g) != g,
{
}

pub proof fn proof_mb2_action_non_vacuous_witnesses()
    ensures
        mb2_sb_allowed(true, true, true, true),
        !mb2_sb_allowed(true, true, true, false),
        !mb2_sb_allowed(false, true, false, false),
        mb2_sb_allowed(false, false, false, false),
        mb2_ptrs_valid(0x10_0000, 0x20_0000, 0xffff_ffff),
        !mb2_ptrs_valid(0x10_0000, 0x20_0001, 0xffff_ffff),
        mb2_latch_step(0, 1) && mb2_latch_step(1, 2) && !mb2_latch_step(2, 0),
{
}

} // verus!

fn main() {}

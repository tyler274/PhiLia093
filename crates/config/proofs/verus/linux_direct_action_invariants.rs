// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Unbounded Verus SMT proofs for runtime `linux-direct` action Secure Boot
// gating, handover pointer alignment/bound validation, and absorbing-exit latch
// semantics (`DAB-1098`, `DAB-1095`).
//
// Zero escapes (`assume` / `admit` / `external_body` / `unsafe` / `axiom`).

use vstd::prelude::*;

verus! {

pub open spec fn ld_sb_allowed(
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

pub proof fn proof_ld_enforcing_sb_requires_both(
    sb_enabled: bool,
    sig_verified: bool,
    has_sha256: bool,
)
    ensures
        ld_sb_allowed(true, sb_enabled, sig_verified, has_sha256)
            == (sig_verified && has_sha256),
{
}

pub proof fn proof_ld_enabled_sb_rejects_unverified(sb_enforcing: bool)
    ensures
        !ld_sb_allowed(sb_enforcing, true, false, false),
{
}

pub open spec fn ld_x86_ptrs_valid(entry: nat, boot_params: nat, max_u32: nat) -> bool {
    entry > 0 && boot_params > 0 && (boot_params % 4096 == 0) && boot_params <= max_u32
}

pub proof fn proof_ld_x86_ptrs_aligned_and_bounded(entry: nat, boot_params: nat, max_u32: nat)
    requires
        ld_x86_ptrs_valid(entry, boot_params, max_u32),
    ensures
        entry != 0,
        boot_params != 0,
        boot_params % 4096 == 0,
        boot_params <= max_u32,
{
}

pub open spec fn ld_arm64_ptrs_valid(entry: nat, fdt: nat) -> bool {
    entry > 0 && fdt > 0 && (entry % 0x20_0000 == 0) && (fdt % 8 == 0)
}

pub proof fn proof_ld_arm64_ptrs_aligned(entry: nat, fdt: nat)
    requires
        ld_arm64_ptrs_valid(entry, fdt),
    ensures
        entry != 0,
        fdt != 0,
        entry % 0x20_0000 == 0,
        fdt % 8 == 0,
{
}

// Latch states: 0 = IDLE, 1 = STAGED, 2 = EXITED (absorbing), 3 = ABORTED.
pub open spec fn ld_latch_step(cur: nat, next: nat) -> bool {
    (cur == 0 && next == 1)
        || (cur == 1 && (next == 2 || next == 3))
        || (cur == 3 && next == 0)
}

pub proof fn proof_ld_exited_state_is_absorbing(next: nat)
    ensures
        !ld_latch_step(2, next),
{
}

pub open spec fn ld_next_gen(g: nat, max_g: nat) -> nat {
    if g >= max_g { 1 } else { g + 1 }
}

pub proof fn proof_ld_next_gen_stays_valid(g: nat, max_g: nat)
    requires
        max_g >= 1,
        1 <= g,
        g <= max_g,
    ensures
        1 <= ld_next_gen(g, max_g),
        ld_next_gen(g, max_g) <= max_g,
        max_g > 1 ==> ld_next_gen(g, max_g) != g,
{
}

pub proof fn proof_ld_action_non_vacuous_witnesses()
    ensures
        ld_sb_allowed(true, true, true, true),
        !ld_sb_allowed(true, true, true, false),
        !ld_sb_allowed(false, true, false, false),
        ld_sb_allowed(false, false, false, false),
        ld_x86_ptrs_valid(0x0100_0000, 0x0020_0000, 0xffff_ffff),
        !ld_x86_ptrs_valid(0x0100_0000, 0x0020_0001, 0xffff_ffff),
        ld_arm64_ptrs_valid(0x4000_0000, 0x4800_0000),
        !ld_arm64_ptrs_valid(0x4000_1000, 0x4800_0000),
        ld_latch_step(0, 1) && ld_latch_step(1, 2) && !ld_latch_step(2, 0),
{
}

} // verus!

fn main() {}

// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Unbounded Verus SMT proofs for runtime `chainload` `uki-url` and `.dtbo`
// policy enforcement and generation-tagged fetch-latch invariants (`DAB-1096`, `DAB-1095`).
//
// Zero escapes (`assume` / `admit` / `external_body` / `unsafe` / `axiom`).

use vstd::prelude::*;

verus! {

pub open spec fn chainload_uki_url_allowed_spec(
    is_https: bool,
    is_http: bool,
    allow_http: bool,
    sb_enforcing: bool,
    has_sha256: bool,
) -> bool {
    if is_https == is_http {
        false
    } else if is_http && (!allow_http || sb_enforcing) {
        false
    } else if sb_enforcing && !has_sha256 {
        false
    } else {
        true
    }
}

pub open spec fn chainload_dtbo_allowed_spec(
    sb_enforcing: bool,
    sb_enabled: bool,
    overlay_count: nat,
) -> bool {
    overlay_count == 0 || (!sb_enforcing && !sb_enabled)
}

pub proof fn proof_enforcing_sb_forbids_http(
    allow_http: bool,
    has_sha256: bool,
)
    ensures
        !chainload_uki_url_allowed_spec(false, true, allow_http, true, has_sha256),
{
}

pub proof fn proof_enforcing_sb_requires_sha256(
    is_https: bool,
    is_http: bool,
    allow_http: bool,
)
    ensures
        !chainload_uki_url_allowed_spec(is_https, is_http, allow_http, true, false),
{
}

pub proof fn proof_http_requires_opt_in_and_non_enforcing(
    allow_http: bool,
    sb_enforcing: bool,
    has_sha256: bool,
)
    requires
        chainload_uki_url_allowed_spec(false, true, allow_http, sb_enforcing, has_sha256),
    ensures
        allow_http && !sb_enforcing,
{
}

pub proof fn proof_sb_forbids_nonzero_overlays(
    sb_enforcing: bool,
    sb_enabled: bool,
    overlay_count: nat,
)
    requires
        overlay_count > 0,
        sb_enforcing || sb_enabled,
    ensures
        !chainload_dtbo_allowed_spec(sb_enforcing, sb_enabled, overlay_count),
{
}

pub open spec fn latch_valid_state(state: nat) -> bool {
    state <= 3
}

pub open spec fn latch_next_gen(gen: nat, max_gen: nat) -> nat {
    if gen >= max_gen { 1 } else { gen + 1 }
}

pub proof fn proof_latch_reset_stays_nonzero(gen: nat, max_gen: nat)
    requires
        max_gen >= 1,
        1 <= gen,
        gen <= max_gen,
    ensures
        1 <= latch_next_gen(gen, max_gen),
        latch_next_gen(gen, max_gen) <= max_gen,
        max_gen > 1 ==> latch_next_gen(gen, max_gen) != gen,
{
}

pub proof fn proof_chainload_policy_non_vacuous_witnesses()
    ensures
        chainload_uki_url_allowed_spec(true, false, false, true, true),
        !chainload_uki_url_allowed_spec(true, false, false, true, false),
        !chainload_uki_url_allowed_spec(false, true, true, true, true),
        chainload_uki_url_allowed_spec(false, true, true, false, false),
        chainload_dtbo_allowed_spec(true, true, 0),
        !chainload_dtbo_allowed_spec(true, false, 1),
        !chainload_dtbo_allowed_spec(false, true, 2),
        chainload_dtbo_allowed_spec(false, false, 3),
        latch_valid_state(0) && latch_valid_state(3) && !latch_valid_state(4),
{
}

} // verus!

fn main() {}

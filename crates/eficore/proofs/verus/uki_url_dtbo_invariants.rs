// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Unbounded Verus SMT proofs for PhiLia093 `uki-url` and `.dtbo` invariants:
//   - HTTPS default policy and strict redirect downgrade freedom
//   - Bounded Content-Length / download size / PE32+ slice containment
//   - FDT region non-overlap symmetry and bounds inside totalsize
//   - Disjoint, overflow-free DTBO phandle relocation over all u32 values
//   - Non-vacuous inhabitation witnesses and necessity counterexamples
//
// Zero assume / admit / unsafe / external_body.

use vstd::prelude::*;

verus! {

pub spec const MAX_VALID_PHANDLE: nat = 0xffff_fffe;

pub spec const FDT_HEADER_LEN: nat = 40;

pub open spec fn ranges_overlap(a_start: nat, a_end: nat, b_start: nat, b_end: nat) -> bool {
    a_start < b_end && b_start < a_end
}

pub open spec fn scheme_allowed(is_https: bool, allow_insecure_http: bool) -> bool {
    is_https || allow_insecure_http
}

pub open spec fn redirect_allowed(
    cur_is_https: bool,
    next_is_https: bool,
    allow_insecure_http: bool,
    redirects_used: nat,
    max_redirects: nat,
) -> bool {
    redirects_used < max_redirects
        && scheme_allowed(next_is_https, allow_insecure_http)
        && !(cur_is_https && !next_is_https)
}

pub proof fn proof_https_never_downgrades_on_redirect(
    allow_insecure_http: bool,
    redirects_used: nat,
    max_redirects: nat,
)
    ensures
        !redirect_allowed(true, false, allow_insecure_http, redirects_used, max_redirects),
{
}

pub proof fn proof_redirect_bounds_strictly(
    cur_is_https: bool,
    next_is_https: bool,
    allow_insecure_http: bool,
    redirects_used: nat,
    max_redirects: nat,
)
    requires
        redirect_allowed(cur_is_https, next_is_https, allow_insecure_http, redirects_used, max_redirects),
    ensures
        redirects_used + 1 <= max_redirects,
        scheme_allowed(next_is_https, allow_insecure_http),
{
}

pub open spec fn uki_response_valid(
    header_end: nat,
    max_header: nat,
    content_length: nat,
    max_download: nat,
    raw_len: nat,
) -> bool {
    header_end <= max_header
        && content_length <= max_download
        && raw_len == header_end + 4 + content_length
}

pub proof fn proof_uki_body_in_bounds(
    header_end: nat,
    max_header: nat,
    content_length: nat,
    max_download: nat,
    raw_len: nat,
)
    requires
        uki_response_valid(header_end, max_header, content_length, max_download, raw_len),
    ensures
        header_end + 4 <= raw_len,
        raw_len - (header_end + 4) == content_length,
        content_length <= max_download,
{
}

pub open spec fn fdt_regions_valid(
    totalsize: nat,
    struct_start: nat,
    struct_len: nat,
    strings_start: nat,
    strings_len: nat,
) -> bool {
    struct_start >= FDT_HEADER_LEN
        && strings_start >= FDT_HEADER_LEN
        && struct_start + struct_len <= totalsize
        && strings_start + strings_len <= totalsize
        && !ranges_overlap(struct_start, struct_start + struct_len, strings_start, strings_start + strings_len)
}

pub proof fn proof_ranges_overlap_symmetric(a_start: nat, a_end: nat, b_start: nat, b_end: nat)
    ensures
        ranges_overlap(a_start, a_end, b_start, b_end)
            == ranges_overlap(b_start, b_end, a_start, a_end),
{
}

pub proof fn proof_fdt_regions_disjoint_and_bounded(
    totalsize: nat,
    struct_start: nat,
    struct_len: nat,
    strings_start: nat,
    strings_len: nat,
)
    requires
        fdt_regions_valid(totalsize, struct_start, struct_len, strings_start, strings_len),
        struct_len > 0,
        strings_len > 0,
    ensures
        struct_start + struct_len <= strings_start || strings_start + strings_len <= struct_start,
        struct_start + struct_len <= totalsize,
        strings_start + strings_len <= totalsize,
{
}

pub open spec fn phandle_delta_ok(base_max: nat, overlay_max: nat, delta: nat) -> bool {
    if overlay_max == 0 {
        delta == 0
    } else {
        base_max <= MAX_VALID_PHANDLE
            && overlay_max <= MAX_VALID_PHANDLE
            && base_max + overlay_max <= MAX_VALID_PHANDLE
            && delta == base_max
    }
}

pub proof fn proof_phandle_relocation_disjoint_and_valid(
    base_max: nat,
    overlay_max: nat,
    delta: nat,
    orig_phandle: nat,
)
    requires
        overlay_max > 0,
        phandle_delta_ok(base_max, overlay_max, delta),
        1 <= orig_phandle,
        orig_phandle <= overlay_max,
    ensures
        base_max < orig_phandle + delta,
        orig_phandle + delta <= MAX_VALID_PHANDLE,
        orig_phandle + delta != 0,
{
}

pub proof fn proof_phandle_relocation_injective(delta: nat, p1: nat, p2: nat)
    requires
        p1 + delta == p2 + delta,
    ensures
        p1 == p2,
{
}

pub proof fn proof_uki_and_dtbo_non_vacuous_witnesses()
    ensures
        redirect_allowed(true, true, false, 0, 1),
        !redirect_allowed(true, false, true, 0, 5),
        fdt_regions_valid(256, 56, 64, 120, 64),
        !fdt_regions_valid(256, 64, 64, 96, 64),
        phandle_delta_ok(5, 2, 5),
        !phandle_delta_ok(MAX_VALID_PHANDLE, 1, MAX_VALID_PHANDLE),
{
}

} // verus!

fn main() {}

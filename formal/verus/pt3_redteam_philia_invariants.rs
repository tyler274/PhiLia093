use vstd::prelude::*;

verus! {

spec const FDT_RSVMAP_MIN_BYTES: usize = 16;

spec fn ranges_overlap_spec(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start < b_end && b_start < a_end
}

fn is_region_triple_disjoint(
    a_start: usize,
    a_end: usize,
    b_start: usize,
    b_end: usize,
    c_start: usize,
    c_end: usize,
) -> (res: bool)
    ensures
        res <==> (
            !ranges_overlap_spec(a_start, a_end, b_start, b_end)
            && !ranges_overlap_spec(a_start, a_end, c_start, c_end)
            && !ranges_overlap_spec(b_start, b_end, c_start, c_end)
        ),
{
    let ab = a_start < b_end && b_start < a_end;
    let ac = a_start < c_end && c_start < a_end;
    let bc = b_start < c_end && c_start < b_end;
    !ab && !ac && !bc
}

spec fn equivocation_guarded_spec(
    trusted_version: u64,
    has_trusted_digest: bool,
    digest_differs: bool,
    candidate_version: u64,
) -> bool {
    let effective_changed = if has_trusted_digest {
        digest_differs
    } else {
        trusted_version > 0
    };
    candidate_version > 0
        && candidate_version >= trusted_version
        && !(effective_changed && candidate_version == trusted_version)
}

proof fn lemma_rsvmap_partial_overlap_rejected()
    ensures
        ranges_overlap_spec(56, (56 + FDT_RSVMAP_MIN_BYTES) as usize, 64, 128),
        ranges_overlap_spec(64, (64 + FDT_RSVMAP_MIN_BYTES) as usize, 64, 128),
        !ranges_overlap_spec(48, (48 + FDT_RSVMAP_MIN_BYTES) as usize, 64, 128),
{
}

proof fn lemma_digestless_nonzero_requires_strict_advance(
    trusted_version: u64,
    candidate_version: u64,
)
    requires
        trusted_version > 0,
        equivocation_guarded_spec(trusted_version, false, false, candidate_version),
    ensures
        candidate_version > trusted_version,
{
}

proof fn lemma_non_vacuity()
    ensures
        equivocation_guarded_spec(4, false, false, 5),
        !equivocation_guarded_spec(5, false, false, 5),
        equivocation_guarded_spec(5, true, false, 5),
        !equivocation_guarded_spec(5, true, true, 5),
        !equivocation_guarded_spec(0, false, false, 0),
        FDT_RSVMAP_MIN_BYTES == 16,
{
}

} // verus!

fn main() {}

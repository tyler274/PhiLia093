use vstd::prelude::*;

verus! {

spec fn page_count_spec(byte_len: int, page_size: int) -> int
    recommends page_size > 0
{
    (byte_len + page_size - 1) / page_size
}

spec fn ranges_overlap_spec(a_start: int, a_len: int, b_start: int, b_len: int) -> bool {
    a_len > 0 && b_len > 0 && a_start < b_start + b_len && b_start < a_start + a_len
}

spec fn subrange_valid(total: int, offset: int, len: int) -> bool {
    offset >= 0 && len >= 0 && offset + len <= total
}

spec fn buffer_fill_ok(src_len: int, out_cap: int, out_is_null: bool) -> bool {
    !out_is_null && out_cap >= src_len && src_len >= 0
}

spec fn is_pow2_aligned(addr: u64, align: u64) -> bool {
    align > 0 && (align & sub(align, 1)) == 0 && (addr & sub(align, 1)) == 0
}

proof fn lemma_page_count_covers_len(byte_len: int, page_size: int)
    requires
        byte_len >= 0,
        page_size > 0,
    ensures
        page_count_spec(byte_len, page_size) * page_size >= byte_len,
{
    assert(((byte_len + page_size - 1) / page_size) * page_size >= byte_len) by (nonlinear_arith)
        requires byte_len >= 0, page_size > 0;
}

proof fn lemma_page_count_minimal(byte_len: int, page_size: int)
    requires
        byte_len >= 0,
        page_size > 0,
    ensures
        page_count_spec(byte_len, page_size) * page_size - byte_len < page_size,
{
    assert(((byte_len + page_size - 1) / page_size) * page_size - byte_len < page_size) by (nonlinear_arith)
        requires byte_len >= 0, page_size > 0;
}

proof fn lemma_page_count_zero(page_size: int)
    requires
        page_size > 0,
    ensures
        page_count_spec(0, page_size) == 0,
{
    assert((page_size - 1) / page_size == 0) by (nonlinear_arith)
        requires page_size > 0;
}

proof fn lemma_page_count_monotone(a: int, b: int, page_size: int)
    requires
        0 <= a <= b,
        page_size > 0,
    ensures
        page_count_spec(a, page_size) <= page_count_spec(b, page_size),
{
    assert((a + page_size - 1) / page_size <= (b + page_size - 1) / page_size) by (nonlinear_arith)
        requires 0 <= a <= b, page_size > 0;
}

proof fn lemma_page_count_exact_multiple(k: int, page_size: int)
    requires
        k >= 0,
        page_size > 0,
    ensures
        page_count_spec(k * page_size, page_size) == k,
{
    assert((k * page_size + page_size - 1) / page_size == k) by (nonlinear_arith)
        requires k >= 0, page_size > 0;
}

proof fn lemma_overlap_symmetric(a_start: int, a_len: int, b_start: int, b_len: int)
    ensures
        ranges_overlap_spec(a_start, a_len, b_start, b_len)
            == ranges_overlap_spec(b_start, b_len, a_start, a_len),
{
}

proof fn lemma_overlap_empty_false(a_start: int, b_start: int, b_len: int)
    ensures
        !ranges_overlap_spec(a_start, 0, b_start, b_len),
{
}

proof fn lemma_overlap_adjacent_disjoint(a_start: int, a_len: int, b_len: int)
    requires
        a_len >= 0,
        b_len >= 0,
    ensures
        !ranges_overlap_spec(a_start, a_len, a_start + a_len, b_len),
{
}

proof fn lemma_subrange_end_bounded(total: int, offset: int, len: int)
    requires
        subrange_valid(total, offset, len),
    ensures
        offset <= offset + len <= total,
{
}

proof fn lemma_buffer_fill_null_rejected(src_len: int, out_cap: int)
    ensures
        !buffer_fill_ok(src_len, out_cap, true),
{
}

proof fn lemma_buffer_fill_short_rejected(src_len: int, out_cap: int)
    requires
        out_cap < src_len,
    ensures
        !buffer_fill_ok(src_len, out_cap, false),
{
}

proof fn lemma_zero_is_always_pow2_aligned(align: u64)
    requires
        align > 0,
        (align & sub(align, 1)) == 0,
    ensures
        is_pow2_aligned(0u64, align),
{
    assert((0u64 & sub(align, 1u64)) == 0u64) by (bit_vector);
}

} // verus!

fn main() {}

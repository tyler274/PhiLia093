// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Unbounded Verus SMT proofs for PhiLia093 memtest-core planner and engine
// invariants (matching crates/memtest-core/src/{planner.rs,engines.rs}):
//   - Power-of-two align_down / align_up bounds and aligned subspan containment
//   - Checked 64-bit page-count/address range overflow safety
//   - Safety-margin exclusion separation (non-conventional & explicit exclusions)
//   - Modulo-20 stride bounds, residue preservation, and offset disjointness
//   - Word-address, block-move half-split, and Rowhammer index bounds
//   - Sorted adjacent-disjoint spans imply pairwise disjointness for all i < j
//   - Non-vacuous inhabitation witness and necessity counterexample
//
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod alignment_and_span {
    use vstd::arithmetic::div_mod::{lemma_fundamental_div_mod, lemma_mod_multiples_basic};
    use vstd::prelude::*;

    pub spec const PAGE_SIZE: nat = 4096;
    pub spec const DEFAULT_LOW_FLOOR: nat = 0x0010_0000;
    pub spec const DEFAULT_MARGIN_BYTES: nat = 65536;
    pub spec const MODULO_STRIDE: nat = 20;

    /// Half-open physical address interval `[start, end)`.
    pub struct Span {
        pub start: nat,
        pub end: nat,
    }

    pub open spec fn span_valid(s: Span) -> bool {
        s.start < s.end
    }

    pub open spec fn span_disjoint(a: Span, b: Span) -> bool {
        a.end <= b.start || b.end <= a.start
    }

    pub open spec fn spec_align_down(value: nat, align: nat) -> nat {
        (value / align) * align
    }

    pub open spec fn spec_align_up(value: nat, align: nat) -> nat {
        if value % align == 0 {
            value
        } else {
            ((value / align) + 1) * align
        }
    }

    pub open spec fn sat_sub(a: nat, b: nat) -> nat {
        if a >= b { (a - b) as nat } else { 0 }
    }

    pub open spec fn sat_add_u64(a: nat, b: nat) -> nat {
        if a + b <= u64::MAX as nat { a + b } else { u64::MAX as nat }
    }

    /// `spec_align_down(value, align)` is aligned and tightly bounds `value` from below.
    pub proof fn lemma_align_down_bounds(value: nat, align: nat)
        requires
            align > 0,
        ensures
            spec_align_down(value, align) <= value,
            value < spec_align_down(value, align) + align,
            spec_align_down(value, align) % align == 0,
    {
        let q = value / align;
        let r = value % align;
        lemma_fundamental_div_mod(value as int, align as int);
        lemma_mod_multiples_basic(q as int, align as int);
        assert(value == q * align + r && r < align);
    }

    /// `spec_align_up(value, align)` is aligned and tightly bounds `value` from above.
    pub proof fn lemma_align_up_bounds(value: nat, align: nat)
        requires
            align > 0,
        ensures
            value <= spec_align_up(value, align),
            spec_align_up(value, align) < value + align,
            spec_align_up(value, align) % align == 0,
    {
        let q = value / align;
        let r = value % align;
        if r == 0 {
            assert(spec_align_up(value, align) == value);
        } else {
            lemma_fundamental_div_mod(value as int, align as int);
            lemma_mod_multiples_basic((q + 1) as int, align as int);
            assert(((q + 1) * align) == q * align + align) by (nonlinear_arith);
        }
    }

    /// Aligning inward from `[lo, hi)` yields a strictly contained, aligned, non-empty span.
    pub proof fn lemma_align_up_down_subspan(lo: nat, hi: nat, align: nat)
        requires
            align > 0,
            spec_align_up(lo, align) < spec_align_down(hi, align),
        ensures
            lo <= spec_align_up(lo, align),
            spec_align_down(hi, align) <= hi,
            spec_align_up(lo, align) % align == 0,
            spec_align_down(hi, align) % align == 0,
            (spec_align_down(hi, align) - spec_align_up(lo, align)) >= align,
    {
        lemma_align_up_bounds(lo, align);
        lemma_align_down_bounds(hi, align);
        let s = spec_align_up(lo, align);
        let e = spec_align_down(hi, align);
        lemma_fundamental_div_mod(s as int, align as int);
        lemma_fundamental_div_mod(e as int, align as int);
        let qs = s / align;
        let qe = e / align;
        assert(s == qs * align && e == qe * align);
        assert(qs < qe) by (nonlinear_arith)
            requires
                align > 0,
                s == qs * align,
                e == qe * align,
                s < e;
        let diff = (qe - qs) as nat;
        assert(diff >= 1);
        assert(e - s == diff * align) by (nonlinear_arith)
            requires
                s == qs * align,
                e == qe * align,
                qs < qe,
                diff == qe - qs;
        assert(e - s >= align) by (nonlinear_arith)
            requires
                e - s == diff * align,
                diff >= 1,
                align > 0;
    }

    /// Checked 64-bit descriptor end calculation preserves monotonicity and exact byte length.
    pub proof fn lemma_span_checked_end_overflow_safe(phys_start: u64, page_count: u64)
        requires
            page_count as nat * PAGE_SIZE <= u64::MAX as nat,
            phys_start as nat + page_count as nat * PAGE_SIZE <= u64::MAX as nat,
        ensures
            (phys_start as nat) <= (phys_start as nat) + (page_count as nat) * PAGE_SIZE,
            (phys_start as nat) + (page_count as nat) * PAGE_SIZE <= u64::MAX as nat,
            ((phys_start as nat) + (page_count as nat) * PAGE_SIZE) - (phys_start as nat)
                == (page_count as nat) * PAGE_SIZE,
            page_count > 0
                ==> (phys_start as nat) < (phys_start as nat) + (page_count as nat) * PAGE_SIZE,
    {
        assert(page_count > 0 ==> page_count as nat * PAGE_SIZE >= PAGE_SIZE)
            by (nonlinear_arith)
            requires
                PAGE_SIZE == 4096;
    }

    /// A span disjoint from the margin-expanded exclusion stays disjoint and separated by `margin`.
    pub proof fn lemma_subtract_margin_excludes_expanded(
        s: Span,
        ex: Span,
        margin: nat,
    )
        requires
            span_valid(s),
            span_valid(ex),
            ex.end <= u64::MAX as nat,
            span_disjoint(s, Span { start: sat_sub(ex.start, margin), end: sat_add_u64(ex.end, margin) }),
        ensures
            span_disjoint(s, ex),
            ex.start >= margin && s.end <= sat_sub(ex.start, margin) ==> ex.start - s.end >= margin,
            ex.end + margin <= u64::MAX as nat && s.start >= sat_add_u64(ex.end, margin) ==> s.start - ex.end >= margin,
    {
        let lo = sat_sub(ex.start, margin);
        let hi = sat_add_u64(ex.end, margin);
        assert(lo <= ex.start);
        assert(ex.end <= hi || hi == u64::MAX as nat);
        if s.end <= lo {
            assert(s.end <= ex.start);
        } else {
            assert(hi <= s.start);
            assert(ex.end <= u64::MAX as nat ==> ex.end <= hi);
        }
    }

    /// Modulo-20 stride indices stay strictly inside `[0, len)` and preserve their residue class.
    pub proof fn lemma_modulo_stride_bounds_and_disjointness(
        len: nat,
        offset1: nat,
        offset2: nat,
        k1: nat,
        k2: nat,
    )
        requires
            offset1 < MODULO_STRIDE,
            offset2 < MODULO_STRIDE,
            offset1 + k1 * MODULO_STRIDE < len,
            offset2 + k2 * MODULO_STRIDE < len,
        ensures
            (offset1 + k1 * MODULO_STRIDE) % MODULO_STRIDE == offset1,
            offset1 != offset2 ==> (offset1 + k1 * MODULO_STRIDE) != (offset2 + k2 * MODULO_STRIDE),
            k1 < k2 ==> (offset1 + k1 * MODULO_STRIDE) < (offset1 + k2 * MODULO_STRIDE),
    {
        assert((offset1 + k1 * MODULO_STRIDE) % MODULO_STRIDE == offset1) by (nonlinear_arith)
            requires
                offset1 < 20,
                MODULO_STRIDE == 20;
        assert((offset2 + k2 * MODULO_STRIDE) % MODULO_STRIDE == offset2) by (nonlinear_arith)
            requires
                offset2 < 20,
                MODULO_STRIDE == 20;
        assert(k1 < k2 ==> offset1 + k1 * MODULO_STRIDE < offset1 + k2 * MODULO_STRIDE)
            by (nonlinear_arith)
            requires
                MODULO_STRIDE == 20;
    }

    /// Engine word-address, block-move half-split, and Rowhammer indices stay in bounds without overflow.
    pub proof fn lemma_engine_index_and_word_addr_bounds(base: u64, len: nat, index: nat)
        requires
            index < len,
            base as nat + len * 8 <= u64::MAX as nat,
        ensures
            base as nat + index * 8 + 8 <= base as nat + len * 8,
            base as nat + index * 8 + 8 <= u64::MAX as nat,
            len >= 4 ==> (len / 2) + (len / 2) <= len,
            len >= 3 ==> (
                (if len >= 24 { 8nat } else { 1nat }) > 0
                    && (if len >= 24 { 8nat } else { 1nat }) * 2 < len
            ),
    {
        assert(index * 8 + 8 <= len * 8) by (nonlinear_arith)
            requires
                index < len;
        assert(len >= 4 ==> (len / 2) + (len / 2) <= len) by (nonlinear_arith);
    }

    /// Adjacent-disjoint sorted spans are pairwise disjoint for all `0 <= i < j < spans.len()`.
    pub proof fn lemma_sorted_disjoint_pairwise(spans: Seq<Span>, i: int, j: int)
        requires
            0 <= i && i < j && j < spans.len(),
            forall|k: int| 0 <= k && k < spans.len() ==> #[trigger] span_valid(spans[k]),
            forall|k: int| 0 <= k && k + 1 < spans.len() ==> (#[trigger] spans[k]).end <= spans[k + 1].start,
        ensures
            spans[i].end <= spans[j].start,
            span_disjoint(spans[i], spans[j]),
        decreases j - i,
    {
        if j == i + 1 {
            assert(spans[i].end <= spans[i + 1].start);
        } else {
            lemma_sorted_disjoint_pairwise(spans, i, j - 1);
            assert(span_valid(spans[j - 1]));
            assert(spans[j - 1].end <= spans[j].start);
        }
    }

    /// Non-vacuous inhabitation witness and necessity counterexample for span planning invariants.
    pub proof fn lemma_memtest_witness_and_counterexample()
        ensures
            span_valid(Span { start: 0x0010_0000, end: 0x001F_0000 }),
            span_disjoint(
                Span { start: 0x0010_0000, end: 0x001F_0000 },
                Span { start: 0x0020_0000, end: 0x0020_4000 },
            ),
            !span_disjoint(
                Span { start: 0x001F_8000, end: 0x0020_1000 },
                Span { start: 0x0020_0000, end: 0x0020_4000 },
            ),
            spec_align_up(0x0010_0001, PAGE_SIZE) == 0x0010_1000,
            spec_align_down(0x0010_1FFF, PAGE_SIZE) == 0x0010_1000,
    {
        assert(spec_align_up(0x0010_0001, 4096) == 0x0010_1000) by (nonlinear_arith);
        assert(spec_align_down(0x0010_1FFF, 4096) == 0x0010_1000) by (nonlinear_arith);
    }
}

fn main() {}

} // verus!

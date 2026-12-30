/-
  PhiLia093 Formal Verification: Memtest Planner Range & Non-Overlap Invariants

  Cross-reference:
    crates/memtest-core/src/planner.rs:10 (`PAGE_SIZE`, `TestSpan::overlaps`,
    `MemoryRegionDesc::checked_end`, `plan_test_spans`)

  Pure Lean 4 core only (zero Mathlib, zero unverified axioms).
  Models half-open physical spans `[start, end)`, 4 KiB page alignment,
  64-bit overflow-safe end computation, pairwise disjointness, and exclusion
  of protected firmware/caller ranges with safety margins.
-/

namespace PhiLia093.MemtestRanges

/-- Standard UEFI 4 KiB page size in bytes. -/
def pageSize : Nat := 4096

/-- Exclusive 64-bit address bound (`2^64`). -/
def u64Limit : Nat := 18446744073709551616

/-- Half-open physical address span `[start, finish)`. -/
structure Span where
  start : Nat
  finish : Nat
  deriving Repr, DecidableEq

/-- Well-formed, non-empty, 4 KiB page-aligned span fitting strictly in 64-bit addresses. -/
def isValidSpan (s : Span) : Prop :=
  s.start < s.finish ∧
  s.finish ≤ u64Limit ∧
  s.start % pageSize = 0 ∧
  s.finish % pageSize = 0

/-- Half-open interval overlap predicate matching `TestSpan::overlaps`. -/
def overlaps (a b : Span) : Prop :=
  a.start < b.finish ∧ b.start < a.finish

/-- Decidable boolean version of `overlaps`. -/
def overlapsB (a b : Span) : Bool :=
  (a.start < b.finish) && (b.start < a.finish)

/-- Checked exclusive end calculation matching `MemoryRegionDesc::checked_end`. -/
def checkedEnd (physStart pageCount : Nat) : Option Nat :=
  let bytes := pageCount * pageSize
  if bytes < u64Limit ∧ physStart + bytes < u64Limit then
    some (physStart + bytes)
  else
    none

/-- Pairwise disjointness across a list of planned test spans. -/
def pairwiseDisjoint : List Span -> Prop
  | [] => True
  | s :: rest => (∀ t ∈ rest, ¬ overlaps s t) ∧ pairwiseDisjoint rest

/-- A span is completely clear of an exclusion interval expanded by `margin`. -/
def clearOfExclusion (s ex : Span) (margin : Nat) : Prop :=
  let lo := ex.start - margin
  let hi := ex.finish + margin
  ¬ (s.start < hi ∧ lo < s.finish)

/-- Overlap symmetry: `a` overlaps `b` iff `b` overlaps `a`. -/
theorem overlaps_symm (a b : Span) : overlaps a b ↔ overlaps b a := by
  unfold overlaps
  exact ⟨fun ⟨h1, h2⟩ => ⟨h2, h1⟩, fun ⟨h1, h2⟩ => ⟨h2, h1⟩⟩

/-- Boolean `overlapsB` faithfully reflects propositional `overlaps`. -/
theorem overlapsB_iff_overlaps (a b : Span) : overlapsB a b = true ↔ overlaps a b := by
  simp [overlapsB, overlaps, Bool.and_eq_true, decide_eq_true_eq]

/-- Strictly ordered consecutive spans (`a.finish ≤ b.start`) cannot overlap. -/
theorem ordered_spans_disjoint (a b : Span) (h : a.finish ≤ b.start) : ¬ overlaps a b := by
  intro ⟨_, h2⟩
  exact Nat.not_lt_of_ge h h2

/-- Overflow safety: whenever `checkedEnd` returns `some endAddr`, the end fits in `u64`
    and equals `physStart + pageCount * pageSize`. -/
theorem checkedEnd_no_overflow (physStart pageCount endAddr : Nat)
    (h : checkedEnd physStart pageCount = some endAddr) :
    endAddr = physStart + pageCount * pageSize ∧ endAddr < u64Limit := by
  unfold checkedEnd at h
  dsimp at h
  by_cases hc : pageCount * pageSize < u64Limit ∧ physStart + pageCount * pageSize < u64Limit
  · simp [hc] at h
    subst h
    exact ⟨rfl, hc.2⟩
  · simp [hc] at h

/-- A valid span has strictly positive length and at least one full 4 KiB page. -/
theorem valid_span_has_positive_pages (s : Span) (h : isValidSpan s) :
    pageSize ≤ s.finish - s.start := by
  rcases h with ⟨hlt, _, hs, hf⟩
  unfold pageSize at *
  omega

/-- Margin monotonicity: clearing an exclusion with margin `m2` implies clearing it
    with any smaller margin `m1 ≤ m2`. -/
theorem clearOfExclusion_mono (s ex : Span) (m1 m2 : Nat)
    (hle : m1 ≤ m2) (hc : clearOfExclusion s ex m2) :
    clearOfExclusion s ex m1 := by
  unfold clearOfExclusion at *
  dsimp only at *
  intro ⟨h1, h2⟩
  apply hc
  constructor <;> omega

-- ============================================================================
-- Non-Vacuity Witnesses and Falsification Counterexamples
-- ============================================================================

/-- Witness: two aligned 64 KiB spans starting at 1 MiB and 2 MiB are valid and disjoint. -/
def witnessSpanA : Span := { start := 0x100000, finish := 0x110000 }
def witnessSpanB : Span := { start := 0x200000, finish := 0x210000 }

theorem witness_span_a_valid : isValidSpan witnessSpanA := by
  refine ⟨by decide, by decide, by decide, by decide⟩

theorem witness_plan_disjoint : pairwiseDisjoint [witnessSpanA, witnessSpanB] := by
  constructor
  · intro t ht
    cases ht with
    | head =>
        exact ordered_spans_disjoint witnessSpanA witnessSpanB (by decide)
    | tail _ hnil => cases hnil
  · constructor
    · intro t ht; cases ht
    · trivial

/-- Witness: `checkedEnd` accepts a valid region and rejects a 64-bit wrapping region. -/
theorem witness_checkedEnd_accepts : checkedEnd 0x100000 16 = some 0x110000 := by
  decide

theorem witness_checkedEnd_rejects_overflow :
    checkedEnd (u64Limit - 4096) 2 = none := by
  decide

/-- Counterexample showing overlap rejection is necessary: two overlapping spans fail
    `pairwiseDisjoint`. -/
def witnessOverlapping : Span := { start := 0x108000, finish := 0x120000 }

theorem counterexample_overlapping_spans_detected :
    overlapsB witnessSpanA witnessOverlapping = true := by
  decide

end PhiLia093.MemtestRanges

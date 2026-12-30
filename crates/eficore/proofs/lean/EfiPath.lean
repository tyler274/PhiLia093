/-
  PhiLia093 Formal Verification: EFI Path Normalization & Traversal Rejection

  Cross-reference:
    crates/eficore/src/path.rs:120 (`resolve_path`, `device_path_subpath`)

  Pure Lean 4 core only (zero Mathlib, zero unverified axioms).
  Models slash-separated UEFI media file path segments, canonical root-anchored
  normalization, and fail-closed rejection of parent-directory traversal (`..`),
  empty/NUL segments, and unanchored escape attempts.
-/

namespace PhiLia093.EfiPath

/-- Abstract classification of a single EFI path component. -/
inductive Segment where
  | empty : Segment
  | curDir : Segment
  | parentDir : Segment
  | valid : Nat -> Segment
  | invalidNul : Segment
  deriving Repr, DecidableEq

/-- Raw parsed EFI path as a list of segments. -/
abbrev RawPath := List Segment

/-- Normalized safe EFI path containing only non-empty, non-traversal `valid` segments. -/
def isSafeSegment (s : Segment) : Bool :=
  match s with
  | Segment.valid _ => true
  | _ => false

/-- Predicate asserting a path contains no traversal (`..`), empty, `.`, or NUL segments. -/
def isNormalized (p : RawPath) : Prop :=
  ∀ s ∈ p, isSafeSegment s = true

/-- Fail-closed EFI path normalizer:
    - Rejects `parentDir` (`..`) and `invalidNul` immediately (`none`).
    - Drops redundant `empty` (duplicate `\`) and `curDir` (`.`) segments.
    - Preserves `valid` segments in order. -/
def normalize : RawPath -> Option RawPath
  | [] => some []
  | Segment.empty :: rest => normalize rest
  | Segment.curDir :: rest => normalize rest
  | Segment.parentDir :: _ => none
  | Segment.invalidNul :: _ => none
  | (Segment.valid k) :: rest =>
      match normalize rest with
      | some norm => some (Segment.valid k :: norm)
      | none => none

/-- Returns `true` if a raw path contains any `parentDir` (`..`) segment. -/
def hasTraversal : RawPath -> Bool
  | [] => false
  | Segment.parentDir :: _ => true
  | _ :: rest => hasTraversal rest

/-- Returns `true` if a raw path contains any NUL-poisoned segment. -/
def hasInvalidNul : RawPath -> Bool
  | [] => false
  | Segment.invalidNul :: _ => true
  | _ :: rest => hasInvalidNul rest

/-- Soundness: every segment of a successfully normalized path is safe (`valid _`). -/
theorem normalize_sound (raw norm : RawPath) (h : normalize raw = some norm) :
    isNormalized norm := by
  induction raw generalizing norm with
  | nil =>
      simp [normalize] at h
      subst h
      intro s hs
      cases hs
  | cons seg rest ih =>
      cases seg with
      | empty => exact ih norm h
      | curDir => exact ih norm h
      | parentDir => simp [normalize] at h
      | invalidNul => simp [normalize] at h
      | valid k =>
          simp only [normalize] at h
          cases hr : normalize rest with
          | none => simp [hr] at h
          | some tail =>
              simp [hr] at h
              subst h
              intro s hs
              cases hs with
              | head => rfl
              | tail _ ht => exact ih tail hr s ht

/-- Security property: any path containing `..` traversal is strictly rejected. -/
theorem normalize_rejects_traversal (raw : RawPath) (h : hasTraversal raw = true) :
    normalize raw = none := by
  induction raw with
  | nil => simp [hasTraversal] at h
  | cons seg rest ih =>
      cases seg with
      | parentDir => rfl
      | invalidNul => rfl
      | empty => exact ih (by simpa [hasTraversal] using h)
      | curDir => exact ih (by simpa [hasTraversal] using h)
      | valid k =>
          have ht : normalize rest = none := ih (by simpa [hasTraversal] using h)
          simp [normalize, ht]

/-- Security property: any path containing a NUL byte segment is strictly rejected. -/
theorem normalize_rejects_nul (raw : RawPath) (h : hasInvalidNul raw = true) :
    normalize raw = none := by
  induction raw with
  | nil => simp [hasInvalidNul] at h
  | cons seg rest ih =>
      cases seg with
      | parentDir => rfl
      | invalidNul => rfl
      | empty => exact ih (by simpa [hasInvalidNul] using h)
      | curDir => exact ih (by simpa [hasInvalidNul] using h)
      | valid k =>
          have ht : normalize rest = none := ih (by simpa [hasInvalidNul] using h)
          simp [normalize, ht]

/-- Idempotence: normalizing an already normalized path returns it unchanged. -/
theorem normalize_idempotent (raw norm : RawPath) (h : normalize raw = some norm) :
    normalize norm = some norm := by
  have hsafe := normalize_sound raw norm h
  clear h raw
  induction norm with
  | nil => rfl
  | cons seg rest ih =>
      have hs := hsafe seg (List.mem_cons_self ..)
      cases seg with
      | empty => simp [isSafeSegment] at hs
      | curDir => simp [isSafeSegment] at hs
      | parentDir => simp [isSafeSegment] at hs
      | invalidNul => simp [isSafeSegment] at hs
      | valid k =>
          have hr : isNormalized rest := fun s hs' => hsafe s (List.mem_cons_of_mem _ hs')
          simp [normalize, ih hr]

-- ============================================================================
-- Non-Vacuity Witnesses and Falsification Counterexamples
-- ============================================================================

/-- Witness: `\EFI\\.\BOOT\BOOTX64.EFI` normalizes to `[EFI, BOOT, BOOTX64.EFI]`. -/
def witnessRawValid : RawPath :=
  [Segment.empty, Segment.valid 1, Segment.empty, Segment.curDir, Segment.valid 2, Segment.valid 3]

def witnessExpectedValid : RawPath :=
  [Segment.valid 1, Segment.valid 2, Segment.valid 3]

theorem witness_normalize_valid_ok : normalize witnessRawValid = some witnessExpectedValid := by
  decide

/-- Witness: `\EFI\BOOT\..\SECRET.EFI` is rejected (`none`). -/
def witnessTraversal : RawPath :=
  [Segment.valid 1, Segment.valid 2, Segment.parentDir, Segment.valid 9]

theorem witness_traversal_rejected : normalize witnessTraversal = none := by
  decide

/-- Counterexample showing why `parentDir` rejection is necessary: a naive normalizer
    that skips `parentDir` silently lets `\EFI\BOOT\..\SECRET.EFI` pass as safe. -/
def naiveNormalize : RawPath -> Option RawPath
  | [] => some []
  | Segment.empty :: rest => naiveNormalize rest
  | Segment.curDir :: rest => naiveNormalize rest
  | Segment.parentDir :: rest => naiveNormalize rest
  | Segment.invalidNul :: _ => none
  | (Segment.valid k) :: rest =>
      match naiveNormalize rest with
      | some norm => some (Segment.valid k :: norm)
      | none => none

theorem counterexample_naive_normalizer_accepts_traversal :
    naiveNormalize witnessTraversal = some [Segment.valid 1, Segment.valid 2, Segment.valid 9] := by
  decide

end PhiLia093.EfiPath

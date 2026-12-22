/-
  PhiLia093 Formal Verification: Boot Entry Ordering & Tie-Break Determinism

  Cross-reference:
    crates/bls/src/lib.rs:525 (`sort_bls`)
    crates/menu-core/src/state.rs (menu selection stability)

  Pure Lean 4 core only (zero Mathlib, zero unverified axioms).
  Models the exact lexicographic ordering used by `sort_bls`:
    1. Healthy entries (`isBad = false`) strictly precede bad entries (`isBad = true`).
    2. Entries with a `sortKey` strictly precede entries without one.
    3. When both carry a `sortKey`: compare `sortKey` asc, `machineId` asc,
       `version` desc, `profileNumber` asc.
    4. Final tie-breakers: `entryName` desc, `profileNumber` asc,
       `triesLeft` desc, `triesDone` asc.
-/

namespace PhiLia093.BootOrder

/-- Compact numeric model of a BLS boot entry's sorting key fields. -/
structure BootEntry where
  isBad : Bool
  sortKey : Option Nat
  machineId : Nat
  version : Nat
  entryName : Nat
  profileNumber : Nat
  triesLeft : Nat
  triesDone : Nat
  deriving Repr, DecidableEq

/-- Lexicographic order relation matching `sort_bls` in `crates/bls/src/lib.rs`. -/
def cmpNatAsc (a b : Nat) : Ordering :=
  compare a b

def cmpNatDesc (a b : Nat) : Ordering :=
  compare b a

def cmpBoolAsc (a b : Bool) : Ordering :=
  match a, b with
  | false, true => Ordering.lt
  | true, false => Ordering.gt
  | _, _ => Ordering.eq

def thenOrd (o1 o2 : Ordering) : Ordering :=
  match o1 with
  | Ordering.eq => o2
  | other => other

/-- Primary key comparison (`sortKey`, `machineId`, descending `version`, `profileNumber`). -/
def cmpPrimary (a b : BootEntry) : Ordering :=
  match a.sortKey, b.sortKey with
  | some ka, some kb =>
      thenOrd (cmpNatAsc ka kb)
        (thenOrd (cmpNatAsc a.machineId b.machineId)
          (thenOrd (cmpNatDesc a.version b.version)
            (cmpNatAsc a.profileNumber b.profileNumber)))
  | some _, none => Ordering.lt
  | none, some _ => Ordering.gt
  | none, none => Ordering.eq

/-- Complete deterministic comparator matching `crates/bls/src/lib.rs:525`. -/
def cmpEntry (a b : BootEntry) : Ordering :=
  thenOrd (cmpBoolAsc a.isBad b.isBad)
    (thenOrd (cmpPrimary a b)
      (thenOrd (cmpNatDesc a.entryName b.entryName)
        (thenOrd (cmpNatAsc a.profileNumber b.profileNumber)
          (thenOrd (cmpNatDesc a.triesLeft b.triesLeft)
            (cmpNatAsc a.triesDone b.triesDone)))))

/-- Boolean `<=` induced by `cmpEntry`. -/
def leEntry (a b : BootEntry) : Prop :=
  cmpEntry a b ≠ Ordering.gt

/-- Boolean `<` induced by `cmpEntry`. -/
def ltEntry (a b : BootEntry) : Prop :=
  cmpEntry a b = Ordering.lt

/-- Reflexivity of `cmpNatAsc`. -/
theorem cmpNatAsc_refl (n : Nat) : cmpNatAsc n n = Ordering.eq := by
  simp [cmpNatAsc, compare, compareOfLessAndEq]

/-- Reflexivity of `cmpNatDesc`. -/
theorem cmpNatDesc_refl (n : Nat) : cmpNatDesc n n = Ordering.eq := by
  simp [cmpNatDesc, compare, compareOfLessAndEq]

/-- Reflexivity of `cmpBoolAsc`. -/
theorem cmpBoolAsc_refl (b : Bool) : cmpBoolAsc b b = Ordering.eq := by
  cases b <;> rfl

/-- Reflexivity of `cmpPrimary`. -/
theorem cmpPrimary_refl (e : BootEntry) : cmpPrimary e e = Ordering.eq := by
  unfold cmpPrimary
  cases e.sortKey with
  | none => rfl
  | some k => simp [thenOrd, cmpNatAsc_refl, cmpNatDesc_refl]

/-- Reflexivity: comparing any boot entry against itself yields `Ordering.eq`. -/
theorem cmpEntry_refl (e : BootEntry) : cmpEntry e e = Ordering.eq := by
  simp [cmpEntry, thenOrd, cmpBoolAsc_refl, cmpPrimary_refl, cmpNatAsc_refl, cmpNatDesc_refl]

/-- Determinism: `cmpEntry` is a pure function yielding identical results on equal inputs. -/
theorem cmpEntry_deterministic (a1 a2 b1 b2 : BootEntry)
    (ha : a1 = a2) (hb : b1 = b2) :
    cmpEntry a1 b1 = cmpEntry a2 b2 := by
  subst ha
  subst hb
  rfl

/-- Healthy entries (`isBad = false`) strictly precede bad entries (`isBad = true`),
    regardless of `sortKey`, `version`, or boot-counter values. -/
theorem healthy_precedes_bad (good bad : BootEntry)
    (hg : good.isBad = false) (hb : bad.isBad = true) :
    ltEntry good bad := by
  simp [ltEntry, cmpEntry, cmpBoolAsc, hg, hb, thenOrd]

/-- Among entries of equal health, a present `sortKey` strictly precedes `none`. -/
theorem sortKey_precedes_none (a b : BootEntry) (ka : Nat)
    (hbad : a.isBad = b.isBad) (ha : a.sortKey = some ka) (hb : b.sortKey = none) :
    ltEntry a b := by
  simp [ltEntry, cmpEntry, hbad, cmpBoolAsc_refl, cmpPrimary, ha, hb, thenOrd]

/-- Tie-break antisymmetry helper for `compare` on `Nat`. -/
theorem cmpNatAsc_swap (a b : Nat) : cmpNatAsc a b = (cmpNatAsc b a).swap := by
  simp only [cmpNatAsc, compare, compareOfLessAndEq]
  by_cases h1 : a < b
  · have h2 : ¬ (b < a) := Nat.lt_asymm h1
    have h3 : ¬ (b = a) := Nat.ne_of_gt h1
    simp [h1, h2, h3, Ordering.swap]
  · by_cases h2 : b < a
    · have h3 : ¬ (a = b) := Nat.ne_of_gt h2
      simp [h1, h2, h3, Ordering.swap]
    · have heq : a = b := Nat.le_antisymm (Nat.le_of_not_lt h2) (Nat.le_of_not_lt h1)
      subst heq
      simp [Ordering.swap]

/-- Tie-break antisymmetry helper for `cmpBoolAsc`. -/
theorem cmpBoolAsc_swap (a b : Bool) : cmpBoolAsc a b = (cmpBoolAsc b a).swap := by
  cases a <;> cases b <;> rfl

/-- Helper: `thenOrd` distributes over `Ordering.swap`. -/
theorem thenOrd_swap (o1 o2 : Ordering) :
    (thenOrd o1 o2).swap = thenOrd o1.swap o2.swap := by
  cases o1 <;> cases o2 <;> rfl

/-- Antisymmetry: swapping arguments swaps the resulting ordering. -/
theorem cmpEntry_swap (a b : BootEntry) :
    cmpEntry a b = (cmpEntry b a).swap := by
  unfold cmpEntry cmpPrimary cmpNatDesc
  rw [thenOrd_swap, thenOrd_swap, thenOrd_swap, thenOrd_swap, thenOrd_swap]
  rw [← cmpBoolAsc_swap a.isBad b.isBad]
  change thenOrd (cmpBoolAsc a.isBad b.isBad)
      (thenOrd
        (match a.sortKey, b.sortKey with
        | some ka, some kb =>
            thenOrd (cmpNatAsc ka kb)
              (thenOrd (cmpNatAsc a.machineId b.machineId)
                (thenOrd (cmpNatAsc b.version a.version)
                  (cmpNatAsc a.profileNumber b.profileNumber)))
        | some _, none => Ordering.lt
        | none, some _ => Ordering.gt
        | none, none => Ordering.eq)
        (thenOrd (cmpNatAsc b.entryName a.entryName)
          (thenOrd (cmpNatAsc a.profileNumber b.profileNumber)
            (thenOrd (cmpNatAsc b.triesLeft a.triesLeft)
              (cmpNatAsc a.triesDone b.triesDone))))) =
    thenOrd (cmpBoolAsc a.isBad b.isBad)
      (thenOrd
        (match b.sortKey, a.sortKey with
        | some ka, some kb =>
            thenOrd (cmpNatAsc ka kb)
              (thenOrd (cmpNatAsc b.machineId a.machineId)
                (thenOrd (cmpNatAsc a.version b.version)
                  (cmpNatAsc b.profileNumber a.profileNumber)))
        | some _, none => Ordering.lt
        | none, some _ => Ordering.gt
        | none, none => Ordering.eq).swap
        (thenOrd (cmpNatAsc a.entryName b.entryName).swap
          (thenOrd (cmpNatAsc b.profileNumber a.profileNumber).swap
            (thenOrd (cmpNatAsc a.triesLeft b.triesLeft).swap
              (cmpNatAsc b.triesDone a.triesDone).swap))))
  rw [← cmpNatAsc_swap b.entryName a.entryName]
  rw [← cmpNatAsc_swap a.profileNumber b.profileNumber]
  rw [← cmpNatAsc_swap b.triesLeft a.triesLeft]
  rw [← cmpNatAsc_swap a.triesDone b.triesDone]
  cases a.sortKey <;> cases b.sortKey
  · rfl
  · rfl
  · rfl
  · rename_i ka kb
    dsimp only
    rw [thenOrd_swap, thenOrd_swap, thenOrd_swap]
    rw [← cmpNatAsc_swap ka kb]
    rw [← cmpNatAsc_swap a.machineId b.machineId]
    rw [← cmpNatAsc_swap b.version a.version]
    rw [← cmpNatAsc_swap a.profileNumber b.profileNumber]

/-- If `cmpEntry a b = Ordering.eq`, then all sorting fields agree identically. -/
theorem cmpNatAsc_eq_iff (a b : Nat) : cmpNatAsc a b = Ordering.eq ↔ a = b := by
  constructor
  · intro h
    simp only [cmpNatAsc, compare, compareOfLessAndEq] at h
    by_cases h1 : a < b
    · simp [h1] at h
    · by_cases h2 : a = b
      · exact h2
      · simp [h1, h2] at h
  · intro h
    subst h
    exact cmpNatAsc_refl a

theorem cmpBoolAsc_eq_iff (a b : Bool) : cmpBoolAsc a b = Ordering.eq ↔ a = b := by
  cases a <;> cases b <;> simp [cmpBoolAsc]

theorem thenOrd_eq_eq {o1 o2 : Ordering} :
    thenOrd o1 o2 = Ordering.eq ↔ o1 = Ordering.eq ∧ o2 = Ordering.eq := by
  cases o1 <;> simp [thenOrd]

/-- Key-equivalence when `cmpEntry a b = Ordering.eq`: all fields actually inspected
    by `sort_bls` agree identically (`machineId` and `version` only when `sortKey` is present). -/
theorem cmpEntry_eq_implies_keys_eq (a b : BootEntry) (h : cmpEntry a b = Ordering.eq) :
    a.isBad = b.isBad ∧
    a.sortKey = b.sortKey ∧
    a.entryName = b.entryName ∧
    a.profileNumber = b.profileNumber ∧
    a.triesLeft = b.triesLeft ∧
    a.triesDone = b.triesDone ∧
    (a.sortKey.isSome = true → a.machineId = b.machineId ∧ a.version = b.version) := by
  rcases a with ⟨ba, ska, ma, va, na, pa, la, da⟩
  rcases b with ⟨bb, skb, mb, vb, nb, pb, lb, db⟩
  unfold cmpEntry cmpPrimary cmpNatDesc at h
  change thenOrd (cmpBoolAsc ba bb)
    (thenOrd _ (thenOrd (cmpNatAsc nb na) (thenOrd (cmpNatAsc pa pb) (thenOrd (cmpNatAsc lb la) (cmpNatAsc da db))))) = Ordering.eq at h
  rw [thenOrd_eq_eq, thenOrd_eq_eq, thenOrd_eq_eq, thenOrd_eq_eq, thenOrd_eq_eq] at h
  rcases h with ⟨hbad, hprim, hname, hprof, hleft, hdone⟩
  rw [cmpBoolAsc_eq_iff] at hbad
  rw [cmpNatAsc_eq_iff] at hname hprof hleft hdone
  refine ⟨hbad, ?_, hname.symm, hprof, hleft.symm, hdone, ?_⟩
  · cases ska <;> cases skb
    · rfl
    · simp at hprim
    · simp at hprim
    · rename_i ka kb
      dsimp only at hprim
      rw [thenOrd_eq_eq] at hprim
      rw [cmpNatAsc_eq_iff] at hprim
      exact congrArg some hprim.1
  · intro hsome
    cases ska <;> cases skb
    · simp at hsome
    · simp at hsome
    · simp at hprim
    · rename_i ka kb
      dsimp only at hprim
      change thenOrd (cmpNatAsc ka kb)
        (thenOrd (cmpNatAsc ma mb) (thenOrd (cmpNatAsc vb va) (cmpNatAsc pa pb))) = Ordering.eq at hprim
      rw [thenOrd_eq_eq, thenOrd_eq_eq, thenOrd_eq_eq] at hprim
      rcases hprim with ⟨_, hmid, hv, _⟩
      rw [cmpNatAsc_eq_iff] at hmid hv
      exact ⟨hmid, hv.symm⟩

-- ============================================================================
-- Non-Vacuity Witnesses and Falsification Counterexamples
-- ============================================================================

/-- Witness 1: Healthy entry without `sortKey` strictly beats a bad entry with `sortKey`. -/
def witnessHealthy : BootEntry :=
  { isBad := false, sortKey := none, machineId := 1, version := 1,
    entryName := 1, profileNumber := 0, triesLeft := 3, triesDone := 0 }

def witnessBad : BootEntry :=
  { isBad := true, sortKey := some 0, machineId := 0, version := 99,
    entryName := 99, profileNumber := 0, triesLeft := 0, triesDone := 3 }

theorem witness_healthy_beats_bad : ltEntry witnessHealthy witnessBad := by
  unfold ltEntry
  decide

/-- Witness 2: Newer version strictly beats older version under identical `sortKey` and `machineId`. -/
def witnessNewer : BootEntry :=
  { isBad := false, sortKey := some 1, machineId := 7, version := 612,
    entryName := 1, profileNumber := 0, triesLeft := 3, triesDone := 0 }

def witnessOlder : BootEntry :=
  { isBad := false, sortKey := some 1, machineId := 7, version := 611,
    entryName := 2, profileNumber := 0, triesLeft := 3, triesDone := 0 }

theorem witness_newer_version_first : ltEntry witnessNewer witnessOlder := by
  unfold ltEntry
  decide

/-- Counterexample showing `isBad` check is necessary: dropping it lets `witnessBad`
    outrank `witnessHealthy` solely due to `sortKey = some 0`. -/
def cmpEntryWithoutBadCheck (a b : BootEntry) : Ordering :=
  thenOrd (cmpPrimary a b)
    (thenOrd (cmpNatDesc a.entryName b.entryName)
      (thenOrd (cmpNatAsc a.profileNumber b.profileNumber)
        (thenOrd (cmpNatDesc a.triesLeft b.triesLeft)
          (cmpNatAsc a.triesDone b.triesDone))))

theorem counterexample_missing_bad_check_fails :
    cmpEntryWithoutBadCheck witnessBad witnessHealthy = Ordering.lt := by
  decide

end PhiLia093.BootOrder

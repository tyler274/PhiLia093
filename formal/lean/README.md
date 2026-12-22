# PhiLia093 Lean 4 Formal Challenges

Pure-core Lean 4 certificate modules (zero Mathlib, zero unverified axioms)
modeling safety-critical bootloader invariants in `PhiLia093`.

## Refinement Cross-Reference

| Lean Module | Theorem / Witness | Rust Target | Property |
| --- | --- | --- | --- |
| `BootOrder.lean` | `cmpEntry_refl`, `cmpEntry_deterministic`, `cmpEntry_swap`, `cmpEntry_eq_implies_keys_eq` | `crates/bls/src/lib.rs` (`sort_bls`) | Total deterministic ordering and tie-break stability |
| `BootOrder.lean` | `healthy_precedes_bad`, `sortKey_precedes_none` | `crates/bls/src/lib.rs` (`sort_bls`) | Healthy entries beat bad entries; present `sortKey` beats `none` |
| `BootOrder.lean` | `witness_healthy_beats_bad`, `witness_newer_version_first`, `counterexample_missing_bad_check_fails` | `crates/menu-core/src/state.rs` | Non-vacuity witnesses and necessity counterexample |
| `EfiPath.lean` | `normalize_sound`, `normalize_rejects_traversal`, `normalize_rejects_nul`, `normalize_idempotent` | `crates/eficore/src/path.rs` (`resolve_path`) | Canonical safe segments, strict `..` and NUL rejection, idempotence |
| `EfiPath.lean` | `witness_normalize_valid_ok`, `witness_traversal_rejected`, `counterexample_naive_normalizer_accepts_traversal` | `crates/eficore/src/path.rs` (`device_path_subpath`) | Non-vacuity witnesses and naive-skip counterexample |
| `MemtestRanges.lean` | `overlaps_symm`, `overlapsB_iff_overlaps`, `ordered_spans_disjoint` | `crates/memtest-core/src/planner.rs` (`TestSpan::overlaps`) | Half-open overlap symmetry and disjointness |
| `MemtestRanges.lean` | `checkedEnd_no_overflow`, `valid_span_has_positive_pages`, `clearOfExclusion_mono` | `crates/memtest-core/src/planner.rs` (`MemoryRegionDesc::checked_end`) | 64-bit overflow safety, page positivity, exclusion margin monotonicity |
| `MemtestRanges.lean` | `witness_span_a_valid`, `witness_plan_disjoint`, `witness_checkedEnd_accepts`, `witness_checkedEnd_rejects_overflow`, `counterexample_overlapping_spans_detected` | `crates/memtest-core/src/planner.rs` (`plan_test_spans`) | Non-vacuity witnesses and overlap detection counterexample |

## Independent NDJSON Proof Refereeing (`leanexport` 3.1.0)

These modules are designed to plug into the independent proof referee introduced
in `elysian-realm` (`crates/elysian-proof-referee`, Wave `41K.1`, `DAB-752`):

1. Export declarations and proof terms via `leanexport` (`nixpkgs#lean4`
   `4.35.0`) to NDJSON format `3.1.0` without trusting precompiled `.olean`
   artifacts or executing untrusted `lakefile.lean` build scripts.
2. Run the referee's structural Challenge-vs-Solution comparator so renamed
   binders or helper definitions cannot weaken any target theorem.
3. Enforce the strict axiom allowlist (`propext`, `Classical.choice`,
   `Quot.sound`) and acyclic declaration DAG check.
4. Optionally cross-check exported terms against external independent Lean
   kernels (`leanchecker`, `nanoda_bin`, `con-leche`, `con-ron`) when installed.

Note: `leanexport` in `lean4-4.35.0` does not accept a `--version` flag (it
blocks waiting for input); probe presence via `command -v leanexport`.

## Local Verification

```bash
./hack/check-lean.sh --self-test
./hack/check-lean.sh --require-lean --check-links --json
```

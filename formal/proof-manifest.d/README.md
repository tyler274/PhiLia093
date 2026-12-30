# Drop-in Proof Manifest Fragments (`formal/proof-manifest.d/`)

All existing PhiLia093 Verus and Lean proofs have been colocated into their
owning crates under `crates/<crate>/proofs/{verus,lean}/` with sibling
`crates/<crate>/proofs/manifest.toml` manifests (DAB-3501).

Legacy drop-in `*.toml` fragment files placed under this directory remain
supported to avoid parallel-PR merge conflicts in `formal/proof-manifest.toml`.

Each fragment contains one or more `[[entry]]` tables using the exact same
schema as `formal/proof-manifest.toml`:

```toml
[[entry]]
proof = "formal/verus/my_feature_invariants.rs"
targets = ["crates/boot/src/my_feature.rs"]
symbols = ["MyType"]
binding = "model-bound"
```

Rules enforced by `scripts/check-proof-drift.py`:
- Drop-in fragments must NOT define `[ratchet]` (ceilings stay centralized in
  `formal/proof-manifest.toml`).
- Duplicate `proof` paths across `formal/proof-manifest.toml` and any fragment
  fail validation.
- All fragments are loaded in sorted filename order and validated identically.

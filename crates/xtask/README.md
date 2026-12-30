# xtask

Pure-Rust, zero-dependency (`#![forbid(unsafe_code)]`, `publish = false`) workspace verification, proof-discovery, and pre-commit hook installer for PhiLia093.

This crate is excluded from the UEFI workspace so `cargo build --target x86_64-unknown-uefi` and `cargo build --target aarch64-unknown-uefi` remain unaffected.

## Commands

```text
cargo run --manifest-path crates/xtask/Cargo.toml -- proofs verify [--verus] [--lean] [--kani] [--loom] [--miri]
cargo run --manifest-path crates/xtask/Cargo.toml -- check
cargo run --manifest-path crates/xtask/Cargo.toml -- hooks install [--dry-run] [--force]
```

- `proofs verify`: runs dual-mode manifest discovery (`formal/proof-manifest.toml`, `formal/proof-manifest.d/*.toml`, and crate-local `crates/<crate>/proofs/manifest.toml`) and monotonic proof-ratchet checks (`formal/proof-ratchet.json`, schema `philia093-proof-ratchet/v2`), then optionally invokes Verus, Lean, Kani, Loom, and Miri.
- `check`: runs `proofs verify` followed by `hack/tcb-unsafe-audit.sh` and `scripts/check-no-stale-brand-refs.sh`.
- `hooks install`: installs a pre-commit hook that invokes `cargo run --manifest-path crates/xtask/Cargo.toml -- check` (`--dry-run` prints the planned hook without writing; `--force` replaces an existing hook).

## Manifest discovery

Proof manifests may live in:

1. `formal/proof-manifest.toml` (global `[ratchet]` thresholds and any legacy entries).
2. `formal/proof-manifest.d/*.toml` (optional legacy drop-in fragments).
3. `crates/<crate>/proofs/manifest.toml` (colocated proof entries whose `proof` and `targets` paths resolve relative to the `proofs/` directory).

Proof files are discovered under `formal/verus/*.rs`, `formal/lean/**/*.lean`, `crates/*/verus/*.rs`, `crates/*/proofs/verus/*.rs`, and `crates/*/proofs/lean/**/*.lean`. `crates/xtask/` is always excluded from proof discovery and proof-ratchet scans.

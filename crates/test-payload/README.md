# `philia093-test-payload`

Minimal UKI-structured UEFI payload for legacy-boot Secure Boot and TPM2 verification

## Metadata

- **Repository:** [`tyler274/PhiLia093`](https://github.com/tyler274/PhiLia093)
- **Path:** `crates/test-payload`
- **Version:** `0.1.0-alpha.4`
- **License:** `Apache-2.0`
- **Properties:** `#![no_std]`, Binary crate

## Modules

- `src/driver.rs`
- `src/fail_uki.rs`
- `src/shim_stub.rs`

## Build & Test

```sh
cargo test -p philia093-test-payload
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*

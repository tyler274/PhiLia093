# `philia093-nixos-tool`

Declarative NixOS installer, UKI builder, and Secure Boot signer for legacy-boot

## Metadata

- **Repository:** [`tyler274/PhiLia093`](https://github.com/tyler274/PhiLia093)
- **Path:** `crates/nixos-tool`
- **Version:** `0.0.31`
- **License:** `Apache-2.0`
- **Properties:** `#![forbid(unsafe_code)]`, Binary crate

## Modules

- `src/config_gen.rs`
- `src/esp.rs`
- `src/manifest.rs`
- `src/pki.rs`
- `src/signing.rs`
- `src/uki.rs`

## Build & Test

```sh
cargo test -p philia093-nixos-tool
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*

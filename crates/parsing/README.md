# philia093-parsing

`philia093-parsing` provides UEFI-free string parsing, value stamping, and hashing utilities
for the [PhiLia093](https://github.com/tyler274/PhiLia093) UEFI bootloader.

This crate enforces `#![forbid(unsafe_code)]` and intentionally excludes `uefi` and `uefi-raw`
dependencies so all logic is unit-testable on standard hosts.

## Key Responsibilities

- Deterministic template/value stamping and placeholder substitution.
- Hex encoding/decoding and SHA-256 digest helpers used in configuration and policy checks.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/tyler274/PhiLia093/blob/main/LICENSE).

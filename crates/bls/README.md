# philia093-bls

`philia093-bls` provides UEFI-free Boot Loader Specification (BLS Type #1 and Type #2),
Unified Kernel Image (UKI) section/addon, boot-counting, and version-sorting utilities for the
[PhiLia093](https://github.com/tyler274/PhiLia093) UEFI bootloader.

This crate enforces `#![forbid(unsafe_code)]` and intentionally excludes `uefi` and `uefi-raw`
dependencies so all parsing, sorting, and validation logic is unit-testable on standard hosts.

## Key Responsibilities

- BLS Type #1 entry parsing and Type #2 UKI metadata extraction.
- Deterministic version ordering and boot-counting (`+tries-done`) filename parsing.
- UKI addon discovery (`.efi.extra.d/`) and command-line combination helpers.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/tyler274/PhiLia093/blob/main/LICENSE).

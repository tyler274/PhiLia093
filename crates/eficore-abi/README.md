# philia093-eficore-abi

`philia093-eficore-abi` (library name `eficore_abi`) isolates the audited low-level UEFI FFI
and hardware primitives used by the [PhiLia093](https://github.com/tyler274/PhiLia093) UEFI
bootloader.

This crate enforces `#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]` so
every `unsafe` boundary is minimal and explicitly documented with `SAFETY:` invariants, keeping
all higher-level crates (`philia093-eficore`, `philia093-boot`, `philia093-menu-core`, and
others) strictly `#![forbid(unsafe_code)]`.

## Key Responsibilities

- `ElyMalloc` (`mi_secure`) UEFI global allocator integration and memory-attribute protection.
- Minimal raw bindings for UEFI handles, configuration tables, RNG, and protocol opening.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/tyler274/PhiLia093/blob/main/LICENSE).

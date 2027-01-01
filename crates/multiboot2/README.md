# philia093-multiboot2

Pure-safe `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency Multiboot2 header parser and boot information tag builder for PhiLia093.

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Capabilities

- **Header parser (`header`)**: scans the first 32 KiB on 8-byte boundaries for `0xE852_50D6`, verifies architecture, `header_length`, modular 32-bit checksum, 8-byte aligned header tags (`InfoRequest`, `Address`, `EntryAddress`, `Flags`, `Framebuffer`, `ModuleAlign`, `EfiBootServices`, `EntryAddressEfi32`, `EntryAddressEfi64`, `Relocatable`, `End`), rejects unknown non-optional tags, and fails closed on truncation, overflow, or missing end tags.
- **Boot info builder and parser (`boot_info`)**: zero-allocation `BootInfoWriter` writing `CmdLine`, `BootLoaderName`, `Module`, `BasicMemInfo`, `Mmap` (with overlap/length checks), `Framebuffer`, `Efi64SysTab`, `AcpiOldRsdp`, `AcpiNewRsdp`, `EfiMmap`, `EfiBsNotTerminated`, `LoadBaseAddr`, and mandatory `End` tags with zeroed 8-byte alignment padding and exact `total_size` accounting.
- **Memory map checks**: canonical half-open interval overlap rejection (`validate_mmap_disjoint`) with checked 64-bit arithmetic.

## Usage

```sh
cargo test -p philia093-multiboot2 --target x86_64-unknown-linux-gnu
cargo check -p philia093-multiboot2 --target x86_64-unknown-uefi
cargo check -p philia093-multiboot2 --target aarch64-unknown-uefi
```

## Safety and Verification

- `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external crate dependencies.
- Verified with host unit tests, strict-provenance Miri Tree Borrows (leak detection ON), zero-`kani::assume` Kani/CBMC proofs, and unbounded Verus proofs (`formal/verus/multiboot2_invariants.rs`).

## Links and License

- Repository: https://github.com/tyler274/PhiLia093
- License: [Apache-2.0](../../LICENSE).

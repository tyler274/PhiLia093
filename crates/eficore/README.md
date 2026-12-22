# philia093-eficore

`philia093-eficore` (library name `eficore`) provides safe, high-level UEFI helpers for the
[PhiLia093](https://github.com/tyler274/PhiLia093) UEFI bootloader.

This crate enforces `#![forbid(unsafe_code)]`. All raw UEFI FFI and hardware-level `unsafe`
primitives are isolated in `philia093-eficore-abi`.

## Key Responsibilities

- Secure Boot variable posture inspection, driver blocklist anti-rollback, and image loading.
- TPM 2.0 PCR bank detection, SHA-256 PCR reads, and TCG2 event log measurement helpers.
- GOP framebuffer blitting, timer/event RAII wrappers, and Boot Loader Interface variables.
- Read-only OpenZFS `BlockIO` adapter backed by `philia093-zfs` and `elysia-zfs`.
- PhiLia093 handoff table installation, `EFI_RNG_PROTOCOL` seed handoff, and FDT helpers.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/tyler274/PhiLia093/blob/main/LICENSE).

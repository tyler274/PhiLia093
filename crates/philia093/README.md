# PhiLia093

`philia093` is the bootloader identity and boot-contract crate for
[PhiLia093](https://github.com/tyler274/PhiLia093), a hardened UEFI bootloader
with Secure Boot enforcement, Boot-on-ZFS, and pre-boot core isolation.

This crate is `#![no_std]`, zero-dependency, and `#![forbid(unsafe_code)]`. It
defines the shared version, boot-stage, security-posture, core-isolation policy,
boot-pool kind, and kernel handoff contract types that downstream tools and the
[Elysia](https://github.com/tyler274/Elysia) kernel can depend on without
pulling in UEFI firmware bindings.

API documentation is published at [docs.rs/philia093](https://docs.rs/philia093).

## Ecosystem

- [elysian-realm](https://github.com/tyler274/elysian-realm): OS distribution,
  NixOS integration, and formal verification harnesses.
- [Elysia](https://github.com/tyler274/Elysia): Pure-Rust kernel receiving the
  versioned `PhiLia093` boot handoff.
- [ElyLD](https://github.com/tyler274/ElyLD): Hardening linker for bare-metal
  and kernel builds.
- [ElyMalloc](https://github.com/tyler274/ElyMalloc): Hardened memory allocator
  suite.

## Wire ABI

The v1 UEFI Configuration Table handoff (`RawBootHandoffV1`) uses a fixed
64-byte little-endian layout under GUID `a393b963-0957-4bc2-a214-a0fd4489ebad`
(magic `PL093HND`, schema version `1`, IEEE 802.3 CRC-32).

> **Pre-release tag note (`PhiLia093` v1 ABI):** `PhiliaVersion::pre` (for
> example `"alpha.3"`) is **not** encoded in the fixed 64-byte v1 wire table and
> always decodes as `None`. Consumers checking exact wire equality compare
> `major`/`minor`/`patch` only; future pre-release wire encoding requires a new
> schema version.

## Roadmap

- Custom-key and Shim-chained UEFI Secure Boot enforcement with SBAT and `.vdb`
  driver blocklist anti-rollback (`PhiLia093` driver blocklist minimum epoch).
- TPM 2.0 measured boot covering configuration, policy, and kernel artifacts
  (PCR 5, PCR 7, PCR 11, and PCR 12).
- Core Isolation policy evaluation for pre-boot DMA locking and AMD SKINIT DRTM.
- Read-only OpenZFS Boot-on-ZFS (`single`, `mirror`, `raidz1`, snapshot boot)
  behind a Stage-1 FAT32 ESP fallback.
- Explicit, versioned handoff contract to the Elysia kernel.

## Upstream Attribution

`PhiLia093` was originally derived from [Edera Sprout](https://github.com/edera-dev/sprout) and preserves its Apache-2.0 license and copyright notices in [NOTICE](NOTICE) and [LICENSE](LICENSE).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

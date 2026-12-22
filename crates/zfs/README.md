# philia093-zfs

`philia093-zfs` provides UEFI-free, pure-Rust `#![no_std]` read-only OpenZFS helpers for the
[PhiLia093](https://github.com/tyler274/PhiLia093) UEFI bootloader, backed by
[`elysia-zfs`](https://github.com/tyler274/Elysia).

This crate enforces `#![forbid(unsafe_code)]` and intentionally excludes `uefi` and `uefi-raw`
dependencies so single-disk, mirror, and RAIDZ1 pool integration tests run directly on standard
hosts.

## Key Responsibilities

- `zfs:` URI parsing, dataset/snapshot resolution, and path normalization helpers.
- Multi-member mirror/RAIDZ1 failover wrapper over `elysia-zfs` block devices.
- Optional directory listing, existence probes, and exact/full file reads from live datasets
  and immutable snapshots.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/tyler274/PhiLia093/blob/main/LICENSE).

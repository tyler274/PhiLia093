# philia093-config

`philia093-config` defines the `#![no_std]` declarative TOML configuration schema for the
[PhiLia093](https://github.com/tyler274/PhiLia093) UEFI bootloader.

This crate enforces `#![forbid(unsafe_code)]` and has zero UEFI firmware dependencies so
configuration parsing and validation run directly on standard hosts.

## Key Responsibilities

- Bootloader options, menu styles, and `[menu.theme]` visual preset configuration.
- Boot entries, actions, driver loading, and removable/LiveUSB fallback settings.
- Security posture settings including Secure Boot, DMA/DRTM policies, and `elysian-eac` locking.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/tyler274/PhiLia093/blob/main/LICENSE).

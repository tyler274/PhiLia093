# demiurge

`demiurge` is an alias facade crate re-exporting [`philia093`](https://crates.io/crates/philia093),
the `#![no_std]`, `#![forbid(unsafe_code)]` bootloader identity and handoff contract crate for
the [PhiLia093](https://github.com/tyler274/PhiLia093) UEFI bootloader.

It provides the `demiurge` name on crates.io for downstream tools and kernels that want
secure boot posture, Boot-on-ZFS pool descriptors, and the fixed 64-byte `PL093HND` handoff ABI
without pulling in UEFI firmware bindings.

## Usage

```toml
[dependencies]
demiurge = "0.1.0-alpha.4"
```

```rust
use demiurge::{BootHandoffContract, BootPoolKind, PHILIA_BOOT_NAME};

assert_eq!(PHILIA_BOOT_NAME, "PhiLia093");
let contract = BootHandoffContract::new(BootPoolKind::ZfsBootPool);
assert!(contract.validate().is_ok());
```

## Upstream Attribution

PhiLia093 was originally derived from [Edera Sprout](https://github.com/edera-dev/sprout) and preserves its Apache-2.0 license and copyright notices in [NOTICE](../../NOTICE) and [LICENSE](../../LICENSE).

## License

Licensed under the [Apache License, Version 2.0](https://github.com/tyler274/PhiLia093/blob/main/LICENSE).

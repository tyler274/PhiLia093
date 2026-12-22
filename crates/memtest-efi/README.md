# philia093-memtest-efi

`#![no_std]` UEFI memory test and read-only boot-time hardware diagnostics
application (`philia093-memtest.efi`) for
[PhiLia093](https://github.com/tyler274/PhiLia093), targeting both
`x86_64-unknown-uefi` and `aarch64-unknown-uefi`.

## Features

- **Safe UEFI conventional RAM testing**: Delegates span selection to the
  `#![forbid(unsafe_code)]` `philia093-memtest-core` planner, excluding self
  image, stack, heap/allocator, GOP linear framebuffer, low memory, and all
  non-conventional descriptors with safety margins. Each tested span is
  explicitly reserved via `AllocatePages(AllocateAddress)` before access and
  released immediately afterward.
- **Full diagnostic suite**: Runs address tests, moving inversions
  (0/1, `0x55`/`0xAA`, 8/32/64-bit), walking 0s/1s, modulo-20, block move,
  `Xoshiro256++` random sequence, bit fade, and opt-in Rowhammer stress.
- **Read-only hardware diagnostics**:
  - CPU identification and cache geometry (`CPUID` on `x86_64`; `MIDR_EL1`,
    `CTR_EL0`, `CLIDR_EL1`, and `ID_AA64MMFR0_EL1` on `aarch64`).
  - `x86_64` MCA/MCE architectural check with guarded `IA32_MCG_CAP` read on
    bare metal (safely skipped under hypervisors).
  - UEFI memory-map breakdown by descriptor class.
  - SMBIOS 2.x/3.x Type 17 (`Memory Device`) DIMM slot and speed summary.
  - ACPI 1.0/2.0 RSDP and XSDT/RSDT table presence summary (`MCFG`, `IVRS`,
    `DMAR`, `MADT`, `SRAT`, `EINJ`, `BERT`, `HEST`, `FACP`).
  - Read-only PCIe configuration header enumeration and NVMe controller summary
    via `EFI_PCI_IO_PROTOCOL` (zero config writes).
- **Elysia GOP UI and structured serial output**: Renders a pearlescent-white,
  sakura-pink, and champagne-gold diagnostics dashboard via
  `philia093-menu-core::MenuPalette::elysia()`, falling back cleanly to
  UEFI ConOut/serial in headless environments and emitting `MEMTEST_PASS_OK`.

## Load Options

| Flag | Effect |
| --- | --- |
| `--fast` | Run the fast smoke suite (default 512 KiB window). |
| `--extended` | Run the extended suite including opt-in Rowhammer stress. |
| `--auto-exit` | Return cleanly to PhiLia093 after completion without waiting for a keypress. |
| `--max-kib=N` | Cap total tested RAM to `N` KiB (page-aligned). |
| `--max-mib=N` | Cap total tested RAM to `N` MiB (page-aligned). |
| `--seed=HEX` | Override the deterministic `Xoshiro256++` seed. |

## Build

```sh
cargo build --target x86_64-unknown-uefi -p philia093-memtest-efi
cargo build --target aarch64-unknown-uefi -p philia093-memtest-efi
```

## Safety Posture

Unsafe code is restricted to `src/hw_probe.rs` (CPU ID/cache probes, guarded
bare-metal MSR read, stack pointer capture, volatile reads/writes strictly
inside UEFI-allocated spans, bounded config-table reads, and read-only
`PciIoProtocol` config reads) with `#![deny(unsafe_op_in_unsafe_fn,
clippy::undocumented_unsafe_blocks)]` and safety comments on every block.
SMBIOS, ACPI, and memory-map parsers live in `src/diag.rs` with safe slice
bounds checks.

## Documentation and Repository

- Repository: [tyler274/PhiLia093](https://github.com/tyler274/PhiLia093)
- Architecture and verification guide:
  [Elysian Realm Book](https://github.com/tyler274/elysian-realm/tree/main/docs/book)

## License

Licensed under the Apache License, Version 2.0.

# philia093-build

`philia093-build` provides build-time code generators and handoff metadata formatters for the
[PhiLia093](https://github.com/tyler274/PhiLia093) UEFI bootloader.

This crate enforces `#![forbid(unsafe_code)]`.

## Key Responsibilities

- SBAT CSV validation, version stamping, and 512-byte section padding (`generate_sbat_module`).
- Host-side PNG decoding and premultiplied alpha box-area downscaling for the embedded
  transparent PhiLia093 emblem (`generate_logo_module`, gated off `target_os = "uefi"`).
- Deterministic `BootHandoffContract` key=value metadata formatting for build diagnostics.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/tyler274/PhiLia093/blob/main/LICENSE).

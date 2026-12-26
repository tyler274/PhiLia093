//! Audited low-level UEFI ABI, FFI, and hardware-register primitives for PhiLia093.
//!
//! All `unsafe` in `philia093-eficore` lives in this crate behind documented,
//! minimal safe APIs so `philia093-eficore` can enforce `#![forbid(unsafe_code)]`.

#![allow(rustdoc::bare_urls)]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]
#![no_std]
extern crate alloc;

/// Hardened UEFI global allocator backed by ElyMalloc.
pub mod allocator;

/// Low-level devicetree installation, firmware fixup, and page lifetime guard.
pub mod devicetree;

/// Safe RAII wrappers for UEFI timer events and bounded event waiting.
pub mod events;

/// EFI handle helpers.
pub mod handle;

/// Bounded UEFI `EFI_HTTP_PROTOCOL` transport shim for `uki-url` chainloading.
pub mod http;

/// Narrow handover validation and fail-closed boundary for stubless direct Linux boot.
pub mod linux_direct;

/// Raw UEFI `LoadImage`/`UnloadImage` and `StartImage` load-options primitives.
pub mod loader;

/// Logging support for EFI applications.
pub mod logger;

/// Raw UEFI `LoadFile2` media loader protocol registration.
pub mod media_loader;

/// Narrow x86_64 `ExitBootServices` + Multiboot2 handover trampoline.
pub mod multiboot2;

/// ACPI DMA-table probing and PhiLia093 binary configuration table installation.
pub mod philia;

/// Pure-safe overflow-checked buffer, page-rounding, alignment, and overlap helpers.
pub use philia093::safe_buf;

/// Shim lock protocol call and `EFI_SECURITY_ARCH{,2}` hook trampoline.
pub mod shim;

/// Architecture-specific hardware cycle/counter register reads.
pub mod timer;

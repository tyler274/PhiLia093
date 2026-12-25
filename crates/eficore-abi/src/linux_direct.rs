//! Narrow architecture handover boundary for stubless direct Linux boot (`DAB-1098`).
//!
//! Validates handover physical addresses and alignments for both `x86_64` `bzImage`
//! (`boot_params` in `RSI`, 64-bit entry) and `aarch64` `Image` (FDT in `x0`, 2 MiB-aligned
//! base). Fails closed without invoking `unsafe` or `ExitBootServices` until physical
//! segment relocation and firmware memory-map finalization are wired.

use anyhow::{Result, bail};
use core::convert::Infallible;

/// Required alignment for Linux `x86_64` `boot_params` zero page (`4 KiB`).
pub const X86_BOOT_PARAMS_ALIGN: u64 = 4096;
/// Required 2 MiB alignment for Linux `aarch64` `Image` base address.
pub const ARM64_KERNEL_BASE_ALIGN: u64 = 0x0020_0000;
/// Required 8-byte alignment for Flattened DeviceTree blobs on `aarch64`.
pub const ARM64_FDT_ALIGN: u64 = 8;

/// Validates `x86_64` direct Linux handover pointers before exiting Boot Services.
pub fn validate_x86_handover(kernel_entry_pa: u64, boot_params_pa: u64) -> Result<()> {
    if kernel_entry_pa == 0 || boot_params_pa == 0 {
        bail!("invalid x86_64 Linux handover address (must be non-zero)");
    }
    if !boot_params_pa.is_multiple_of(X86_BOOT_PARAMS_ALIGN) {
        bail!("x86_64 Linux boot_params address must be 4 KiB aligned");
    }
    if boot_params_pa > u64::from(u32::MAX) {
        bail!("x86_64 Linux boot_params address exceeds 32-bit range");
    }
    Ok(())
}

/// Validates `aarch64` direct Linux handover pointers before exiting Boot Services.
pub fn validate_arm64_handover(kernel_entry_pa: u64, fdt_pa: u64) -> Result<()> {
    if kernel_entry_pa == 0 || fdt_pa == 0 {
        bail!("invalid aarch64 Linux handover address (must be non-zero)");
    }
    if !kernel_entry_pa.is_multiple_of(ARM64_KERNEL_BASE_ALIGN) {
        bail!("aarch64 Linux kernel base must be 2 MiB aligned");
    }
    if !fdt_pa.is_multiple_of(ARM64_FDT_ALIGN) {
        bail!("aarch64 Linux FDT address must be 8-byte aligned");
    }
    Ok(())
}

/// Validates `x86_64` direct Linux handover pointers and fails closed prior to
/// `ExitBootServices` until physical segment relocation is implemented.
pub fn exit_boot_services_and_jump_x86(
    kernel_entry_pa: u64,
    boot_params_pa: u64,
) -> Result<Infallible> {
    validate_x86_handover(kernel_entry_pa, boot_params_pa)?;
    bail!(
        "x86_64 direct Linux segment relocation is not yet implemented; \
         refusing handover before ExitBootServices"
    )
}

/// Validates `aarch64` direct Linux handover pointers and fails closed prior to
/// `ExitBootServices` until physical segment relocation is implemented.
pub fn exit_boot_services_and_jump_arm64(kernel_entry_pa: u64, fdt_pa: u64) -> Result<Infallible> {
    validate_arm64_handover(kernel_entry_pa, fdt_pa)?;
    bail!(
        "aarch64 direct Linux segment relocation is not yet implemented; \
         refusing handover before ExitBootServices"
    )
}

//! Narrow architecture handover trampoline for Multiboot2 kernels (`DAB-1097`).
//!
//! On `x86_64`, validates entry and boot-info physical addresses while UEFI Boot
//! Services are still active, then performs `ExitBootServices` and jumps to the
//! kernel entry point with `EAX = magic` and `EBX = boot_info_pa`.
//! On non-`x86_64` targets (such as `aarch64`), returns a safe unsupported error.

use anyhow::{Result, bail};
use core::convert::Infallible;

/// Validates Multiboot2 handover pointers and, on `x86_64`, exits UEFI Boot Services
/// and transfers control to `entry_addr` with `EAX = magic`, `EBX = boot_info_pa`.
#[cfg(target_arch = "x86_64")]
pub fn exit_boot_services_and_jump(
    entry_addr: u64,
    boot_info_pa: u64,
    magic: u32,
) -> Result<Infallible> {
    if entry_addr == 0 || boot_info_pa == 0 || (boot_info_pa & 7) != 0 {
        bail!("invalid Multiboot2 entry or unaligned boot-info address");
    }
    if entry_addr > u64::from(u32::MAX) || boot_info_pa > u64::from(u32::MAX) {
        bail!("Multiboot2 entry or boot-info address exceeds 32-bit range");
    }
    let boot_info_32 = boot_info_pa as u32;
    // SAFETY: `entry_addr` and `boot_info_pa` were validated non-zero, 32-bit, and
    // 8-byte aligned above; the caller guarantees both buffers live in identity-mapped
    // loader memory and `exit_boot_services` is called once with no remaining BS users.
    // `rbx` is reserved by LLVM, so `boot_info_32` is staged via `esi` before jumping
    // with `options(noreturn)`.
    unsafe {
        let _mmap = uefi::boot::exit_boot_services(None);
        core::arch::asm!(
            "cli",
            "mov ebx, esi",
            "jmp {entry}",
            in("eax") magic,
            in("esi") boot_info_32,
            entry = in(reg) entry_addr,
            options(noreturn),
        );
    }
}

/// Safe unsupported stub on non-`x86_64` targets.
#[cfg(not(target_arch = "x86_64"))]
pub fn exit_boot_services_and_jump(
    _entry_addr: u64,
    _boot_info_pa: u64,
    _magic: u32,
) -> Result<Infallible> {
    bail!("Multiboot2 handover is only supported on x86_64")
}

//! Minimal audited `unsafe` UEFI memory and configuration-table primitives for PhiLia093.

use core::ffi::c_void;
use core::ptr::{self, NonNull};
use core::slice;
use core::sync::atomic::{Ordering, compiler_fence};
use philia093::rng::zeroize_slice;
use uefi::boot::{AllocateType, MemoryType, PAGE_SIZE};
use uefi_raw::Guid;

/// All-ones 64-bit poison physical address sentinel (`DAB-1213`).
pub const PHYS_POISON_ADDR_64: usize = usize::MAX;

/// Pure-safe validator for firmware/descriptor table copy ranges (`DAB-1213`).
///
/// Rejects null addresses, all-ones poison addresses, `0xFFFF_FFFF` (on 64-bit),
/// and `addr + len` wraparound.
#[must_use]
pub const fn validate_phys_copy_range(addr: usize, len: usize) -> bool {
    if addr == 0 || addr == PHYS_POISON_ADDR_64 {
        return false;
    }
    if core::mem::size_of::<usize>() >= 8 && addr == 0xFFFF_FFFF {
        return false;
    }
    addr.checked_add(len).is_some()
}

/// Copies `dst.len()` bytes from a validated non-zero firmware/configuration
/// table address into `dst`.
pub fn copy_phys_bytes(addr: usize, dst: &mut [u8]) {
    assert!(validate_phys_copy_range(addr, dst.len()));
    // SAFETY: Caller supplies a validated firmware/table address readable for `dst.len()` bytes.
    unsafe { ptr::copy_nonoverlapping(addr as *const u8, dst.as_mut_ptr(), dst.len()) };
}

/// Owned `ACPI_RECLAIM` configuration-table entry that restores the prior entry,
/// zeroizes the page, and frees it on `Drop`.
pub struct HandoffPage {
    guid: &'static Guid,
    pages: NonNull<u8>,
    original: *const c_void,
    installed: bool,
}

impl HandoffPage {
    /// Allocates a zero-filled `ACPI_RECLAIM` page, copies `bytes` at offset `0`, and installs
    /// it under `guid`.
    pub fn install(guid: &'static Guid, bytes: &[u8]) -> uefi::Result<Self> {
        assert!(bytes.len() <= PAGE_SIZE);
        let original = uefi::system::with_config_table(|tables| {
            tables
                .iter()
                .find(|e| e.guid == *guid)
                .map(|e| e.address)
                .unwrap_or(ptr::null())
        });
        let pages =
            uefi::boot::allocate_pages(AllocateType::AnyPages, MemoryType::ACPI_RECLAIM, 1)?;
        // SAFETY: `pages` is a freshly allocated writable page of `PAGE_SIZE` bytes.
        unsafe {
            ptr::write_bytes(pages.as_ptr(), 0, PAGE_SIZE);
            ptr::copy_nonoverlapping(bytes.as_ptr(), pages.as_ptr(), bytes.len());
        }
        let mut guard = Self {
            guid,
            pages,
            original,
            installed: false,
        };
        // SAFETY: `pages` stays allocated until `Drop` restores `original` and frees it.
        unsafe { uefi::boot::install_configuration_table(guid, guard.pages.as_ptr().cast()) }?;
        guard.installed = true;
        Ok(guard)
    }

    /// Physical/identity-mapped address of the installed table page.
    #[must_use]
    pub fn addr(&self) -> usize {
        self.pages.as_ptr() as usize
    }

    fn zeroize_and_fence(page: &mut [u8]) {
        zeroize_slice(page);
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for HandoffPage {
    fn drop(&mut self) {
        // SAFETY: Restores the saved prior entry (or removes it if null) first
        // so no observer reads a zeroed live table. `self.pages` is an
        // exclusively owned, page-aligned, initialized `PAGE_SIZE`-byte
        // allocation from `HandoffPage::install`; zeroize it before freeing so
        // callers such as `InstalledRandomSeed` never leave secrets in freed
        // `ACPI_RECLAIM` memory.
        unsafe {
            if self.installed {
                let _ = uefi::boot::install_configuration_table(self.guid, self.original);
            }
            Self::zeroize_and_fence(slice::from_raw_parts_mut(self.pages.as_ptr(), PAGE_SIZE));
            let _ = uefi::boot::free_pages(self.pages, 1);
        }
    }
}

/// Hardware probe results for AMD SKINIT DRTM, `VM_CR` lock, TPM2 DRTM locality,
/// and pre-boot DMA-lock readiness.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoreIsolationHwProbe {
    /// CPUID `0x8000_0001 ECX[12]` (`SKINIT`) reported supported.
    pub amd_skinit: bool,
    /// AMD `VM_CR` MSR (`0xC001_0114`) `LOCK` bit (`bit 3`) reported set.
    pub vm_cr_locked: bool,
    /// TPM2 TIS Locality 2 (`0xFED4_2000`) reported valid/available for DRTM.
    pub tpm2_drtm_locality: bool,
    /// Active pre-boot DMA-lock confirmed by hardware (never inferred from ACPI presence alone).
    pub preboot_dma_lock: bool,
}

/// Probes x86_64 CPUID `SKINIT`, `VM_CR` lock bit, and TPM2 DRTM locality;
/// returns all `false` on non-x86_64 targets.
#[must_use]
pub fn probe_core_isolation_hw(has_iommu_table: bool, tpm2_present: bool) -> CoreIsolationHwProbe {
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::__cpuid;
        const MSR_VM_CR: u32 = 0xC001_0114;
        const VM_CR_LOCK_BIT: u64 = 1 << 3;
        const TPM_ACCESS_0: usize = 0xFED4_0000;
        const TPM_ACCESS_2: usize = 0xFED4_2000;
        const TPM_REG_VALID_STS: u8 = 1 << 7;

        let mut out = CoreIsolationHwProbe::default();
        let basic = __cpuid(0);
        let is_amd = basic.ebx == 0x6874_7541 // "Auth"
            && basic.edx == 0x6974_6E65 // "enti"
            && basic.ecx == 0x444D_4163; // "cAMD"
        let max_ext = __cpuid(0x8000_0000).eax;
        let ext1 = if max_ext >= 0x8000_0001 {
            __cpuid(0x8000_0001)
        } else {
            return out;
        };
        let has_svm = (ext1.ecx & (1 << 2)) != 0;
        out.amd_skinit = is_amd && (ext1.ecx & (1 << 12)) != 0;
        // SAFETY: `rdmsr(MSR_VM_CR)` runs only when AuthenticAMD advertises both
        // SVM and SKINIT; TPM2 TIS MMIO reads run only when UEFI confirmed an
        // active TPM2 device and SKINIT support so non-TIS/non-AMD QEMU never faults.
        unsafe {
            if out.amd_skinit && has_svm {
                let lo: u32;
                let hi: u32;
                core::arch::asm!(
                    "rdmsr",
                    in("ecx") MSR_VM_CR,
                    out("eax") lo,
                    out("edx") hi,
                    options(nomem, nostack, preserves_flags),
                );
                let vm_cr = ((hi as u64) << 32) | (lo as u64);
                out.vm_cr_locked = (vm_cr & VM_CR_LOCK_BIT) != 0;
            }
            if tpm2_present && out.amd_skinit {
                let acc0 = ptr::read_volatile(TPM_ACCESS_0 as *const u8);
                if acc0 != 0x00 && acc0 != 0xFF {
                    let acc2 = ptr::read_volatile(TPM_ACCESS_2 as *const u8);
                    out.tpm2_drtm_locality = acc2 != 0xFF && (acc2 & TPM_REG_VALID_STS) != 0;
                }
            }
        }
        // ACPI IVRS/DMAR presence alone does not prove active pre-boot DMA lock;
        // require both an IOMMU table and locked SKINIT/DRTM posture.
        out.preboot_dma_lock = has_iommu_table && out.amd_skinit && out.vm_cr_locked;
        out
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (has_iommu_table, tpm2_present);
        CoreIsolationHwProbe::default()
    }
}

//! Tightly isolated, documented `unsafe` hardware probes and volatile RAM bus.
//!
//! Every `unsafe` block enforces `#![deny(unsafe_op_in_unsafe_fn,
//! clippy::undocumented_unsafe_blocks)]` and documents its invariants.

#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use crate::diag::{
    AcpiSummary, CpuDiag, PcieSummary, SmbiosMemorySummary, acpi_checksum_ok,
    parse_smbios_memory_table,
};
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::slice;
use philia093_memtest_core::MemoryBus;
use uefi::Guid;
use uefi_raw::Status;
use uefi_raw::protocol::pci::io::{PciIoProtocol, PciIoProtocolWidth};
use uefi_raw::table::configuration::ConfigurationTable;

/// Standard `EFI_PCI_IO_PROTOCOL` GUID (`4cf5b200-68b8-4ca5-9eec-b23e3f50029a`).
const PCI_IO_PROTOCOL_GUID: Guid = uefi::guid!("4cf5b200-68b8-4ca5-9eec-b23e3f50029a");

/// Captures the approximate current stack pointer for memory-map exclusion.
#[must_use]
pub fn current_stack_ptr() -> u64 {
    let sp: usize;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Reading RSP into a general-purpose register has no side effects.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Reading SP into a general-purpose register has no side effects.
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let local = 0u8;
        sp = (&raw const local) as usize;
    }
    sp as u64
}

/// Volatile [`MemoryBus`] strictly bound to a UEFI-allocated `EfiConventionalMemory` region.
pub struct VolatileMemoryBus {
    base: *mut u64,
    base_phys: u64,
    len_words: usize,
}

impl VolatileMemoryBus {
    /// Constructs a bus over `[base_phys, base_phys + len_words * 8)`.
    ///
    /// # Safety
    /// The caller MUST own exclusive access to the entire physical range
    /// `[base_phys, base_phys + len_words * 8)` (for example via UEFI
    /// `AllocatePages(AllocateAddress, LoaderData)`), it must be 8-byte
    /// aligned, identity-mapped in UEFI boot services, and free of overlap with
    /// firmware, stack, heap, page tables, or MMIO.
    #[must_use]
    pub unsafe fn new(base_phys: u64, len_words: usize) -> Self {
        Self {
            base: base_phys as usize as *mut u64,
            base_phys,
            len_words,
        }
    }
}

impl MemoryBus for VolatileMemoryBus {
    fn base_addr(&self) -> u64 {
        self.base_phys
    }

    fn len_words(&self) -> usize {
        self.len_words
    }

    fn read_u64(&mut self, index: usize) -> u64 {
        assert!(index < self.len_words);
        // SAFETY: `index < self.len_words` and `self.base` points to an
        // exclusively allocated, identity-mapped, 8-byte aligned RAM span.
        unsafe { self.base.add(index).read_volatile() }
    }

    fn write_u64(&mut self, index: usize, value: u64) {
        assert!(index < self.len_words);
        // SAFETY: `index < self.len_words` and `self.base` points to an
        // exclusively allocated, identity-mapped, 8-byte aligned RAM span.
        unsafe { self.base.add(index).write_volatile(value) }
    }

    fn hammer_read(&mut self, index: usize) -> u64 {
        assert!(index < self.len_words);
        // SAFETY: Volatile read within the exclusively allocated RAM span.
        let val = unsafe { self.base.add(index).read_volatile() };
        #[cfg(target_arch = "x86_64")]
        // SAFETY: Serializing fence ensures repeated reads hit memory ordering cleanly.
        unsafe {
            core::arch::asm!("mfence", options(nostack, preserves_flags));
        }
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Data memory barrier orders repeated aggressor reads.
        unsafe {
            core::arch::asm!("dmb sy", options(nostack, preserves_flags));
        }
        val
    }
}

/// Probes read-only CPU identity, cache hierarchy, and MCA/MCE capability.
#[must_use]
pub fn probe_cpu() -> CpuDiag {
    #[cfg(target_arch = "x86_64")]
    {
        probe_cpu_x86_64()
    }
    #[cfg(target_arch = "aarch64")]
    {
        probe_cpu_aarch64()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        CpuDiag {
            arch: "unknown",
            vendor: String::from("unknown"),
            brand: String::from("unknown"),
            mca_status: "unsupported",
            ..CpuDiag::default()
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn probe_cpu_x86_64() -> CpuDiag {
    use core::arch::x86_64::{__cpuid, __cpuid_count};

    let mut diag = CpuDiag {
        arch: "x86_64",
        ..CpuDiag::default()
    };

    let leaf0 = __cpuid(0);
    let max_leaf = leaf0.eax;
    let mut vendor_bytes = [0u8; 12];
    vendor_bytes[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
    vendor_bytes[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
    vendor_bytes[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());
    diag.vendor = String::from_utf8_lossy(&vendor_bytes).into_owned();

    if max_leaf >= 1 {
        let leaf1 = __cpuid(1);
        diag.mce_supported = (leaf1.edx & (1 << 7)) != 0;
        diag.mca_supported = (leaf1.edx & (1 << 14)) != 0;
        diag.hypervisor = (leaf1.ecx & (1 << 31)) != 0;
        let line_units = (leaf1.ebx >> 8) & 0xFF;
        if line_units != 0 {
            diag.cache_line_bytes = line_units * 8;
        }
    }

    // Extended brand string leaves 0x8000_0002..=0x8000_0004.
    let ext0 = __cpuid(0x8000_0000);
    let max_ext = ext0.eax;
    if max_ext >= 0x8000_0004 {
        let mut brand_bytes = [0u8; 48];
        for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            let res = __cpuid(leaf);
            let off = i * 16;
            brand_bytes[off..off + 4].copy_from_slice(&res.eax.to_le_bytes());
            brand_bytes[off + 4..off + 8].copy_from_slice(&res.ebx.to_le_bytes());
            brand_bytes[off + 8..off + 12].copy_from_slice(&res.ecx.to_le_bytes());
            brand_bytes[off + 12..off + 16].copy_from_slice(&res.edx.to_le_bytes());
        }
        let s = String::from_utf8_lossy(&brand_bytes);
        diag.brand = String::from(s.trim_matches(|c: char| c == '\0' || c.is_whitespace()));
    }
    if diag.brand.is_empty() {
        diag.brand = diag.vendor.clone();
    }

    // Deterministic cache topology: Intel leaf 0x04 or AMD extended leaf 0x8000_001D.
    let cache_leaf = if diag.vendor == "AuthenticAMD" && max_ext >= 0x8000_001D {
        Some(0x8000_001Du32)
    } else if max_leaf >= 4 {
        Some(4u32)
    } else {
        None
    };

    if let Some(leaf) = cache_leaf {
        for subleaf in 0..8u32 {
            let c = __cpuid_count(leaf, subleaf);
            let cache_type = c.eax & 0x1F;
            if cache_type == 0 {
                break;
            }
            let level = (c.eax >> 5) & 0x7;
            let line_size = (c.ebx & 0xFFF) + 1;
            let partitions = ((c.ebx >> 12) & 0x3FF) + 1;
            let ways = ((c.ebx >> 22) & 0x3FF) + 1;
            let sets = c.ecx.saturating_add(1);
            let bytes = (line_size as u64)
                .saturating_mul(partitions as u64)
                .saturating_mul(ways as u64)
                .saturating_mul(sets as u64);
            let kib = (bytes / 1024).min(u64::from(u32::MAX)) as u32;
            if diag.cache_line_bytes == 0 {
                diag.cache_line_bytes = line_size;
            }
            match (level, cache_type) {
                (1, 1) => diag.l1d_kib = kib,
                (1, 2) => diag.l1i_kib = kib,
                (2, _) => diag.l2_kib = kib,
                (3, _) => diag.l3_kib = kib,
                _ => {}
            }
        }
    }

    // Read IA32_MCG_CAP (0x179) only on bare metal when MCA is advertised to avoid #GP under
    // hypervisors that emulate CPUID MCA without exposing MSR 0x179.
    if diag.mca_supported && !diag.hypervisor {
        let lo: u32;
        let hi: u32;
        // SAFETY: CPUID confirmed architectural MCA and non-hypervisor bare metal;
        // reading MSR 0x179 (IA32_MCG_CAP) is read-only.
        unsafe {
            core::arch::asm!(
                "rdmsr",
                in("ecx") 0x179u32,
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        let _ = hi;
        diag.mca_banks = Some((lo & 0xFF) as u8);
        diag.mca_status = "bare_metal_polled";
    } else if diag.hypervisor {
        diag.mca_status = "hypervisor_skipped";
    } else {
        diag.mca_status = "unavailable";
    }

    diag
}

#[cfg(target_arch = "aarch64")]
fn probe_cpu_aarch64() -> CpuDiag {
    use alloc::format;

    let midr: u64;
    let ctr: u64;
    let clidr: u64;
    let mmfr0: u64;
    // SAFETY: Reading EL1/EL0 architectural ID registers is side-effect-free on aarch64 UEFI
    // (which executes at EL1 or EL2).
    unsafe {
        core::arch::asm!(
            "mrs {midr}, midr_el1",
            "mrs {ctr}, ctr_el0",
            "mrs {clidr}, clidr_el1",
            "mrs {mmfr0}, id_aa64mmfr0_el1",
            midr = out(reg) midr,
            ctr = out(reg) ctr,
            clidr = out(reg) clidr,
            mmfr0 = out(reg) mmfr0,
            options(nomem, nostack, preserves_flags),
        );
    }

    let implementer = ((midr >> 24) & 0xFF) as u8;
    let part = ((midr >> 4) & 0xFFF) as u16;
    let vendor = match implementer {
        0x41 => "ARM",
        0x51 => "Qualcomm",
        0x61 => "Apple",
        0x4E => "NVIDIA",
        _ => "ARM64",
    };
    let dmin_line = 4u32 << ((ctr >> 16) & 0xF);
    let pa_range = match mmfr0 & 0xF {
        0 => 32,
        1 => 36,
        2 => 40,
        3 => 42,
        4 => 44,
        5 => 48,
        6 => 52,
        _ => 0,
    };

    let _ = clidr;
    CpuDiag {
        arch: "aarch64",
        vendor: String::from(vendor),
        brand: format!("MIDR={midr:#010x} PART={part:#05x} PA={pa_range}b"),
        cache_line_bytes: dmin_line,
        mca_status: "aarch64_ras_unpolled",
        ..CpuDiag::default()
    }
}

/// Probes SMBIOS 2.x/3.x Type 17 (`Memory Device`) structures read-only from the EFI config table.
#[must_use]
pub fn probe_smbios() -> SmbiosMemorySummary {
    let (sm3_ptr, sm2_ptr) = uefi::system::with_config_table(|tables| {
        let sm3 = tables
            .iter()
            .find(|e| e.guid == ConfigurationTable::SMBIOS3_GUID)
            .map(|e| e.address as *const u8);
        let sm2 = tables
            .iter()
            .find(|e| e.guid == ConfigurationTable::SMBIOS_GUID)
            .map(|e| e.address as *const u8);
        (sm3, sm2)
    });

    if let Some(ptr) = sm3_ptr
        && !ptr.is_null()
    {
        // SAFETY: Firmware publishes a valid SMBIOS3 entry point (at least 24 bytes) at `ptr`.
        let eps = unsafe { slice::from_raw_parts(ptr, 24) };
        if &eps[0..5] == b"_SM3_" && eps[6] >= 24 && acpi_checksum_ok(eps) {
            let major = eps[7];
            let minor = eps[8];
            let max_len = u32::from_le_bytes([eps[12], eps[13], eps[14], eps[15]]) as usize;
            let table_addr = u64::from_le_bytes([
                eps[16], eps[17], eps[18], eps[19], eps[20], eps[21], eps[22], eps[23],
            ]);
            if table_addr != 0 && max_len > 0 && max_len <= 1024 * 1024 {
                // SAFETY: Validated SMBIOS3 entry point checksum and bounded table length.
                let table =
                    unsafe { slice::from_raw_parts(table_addr as usize as *const u8, max_len) };
                return parse_smbios_memory_table(table, major, minor);
            }
        }
    }

    if let Some(ptr) = sm2_ptr
        && !ptr.is_null()
    {
        // SAFETY: Firmware publishes a valid SMBIOS 2.x entry point (at least 31 bytes) at `ptr`.
        let eps = unsafe { slice::from_raw_parts(ptr, 31) };
        if &eps[0..4] == b"_SM_" && acpi_checksum_ok(&eps[0..16]) {
            let major = eps[6];
            let minor = eps[7];
            let table_len = u16::from_le_bytes([eps[22], eps[23]]) as usize;
            let table_addr = u32::from_le_bytes([eps[24], eps[25], eps[26], eps[27]]) as u64;
            if table_addr != 0 && table_len > 0 && table_len <= 1024 * 1024 {
                // SAFETY: Validated SMBIOS 2.x entry point checksum and bounded table length.
                let table =
                    unsafe { slice::from_raw_parts(table_addr as usize as *const u8, table_len) };
                return parse_smbios_memory_table(table, major, minor);
            }
        }
    }

    SmbiosMemorySummary::default()
}

/// Probes ACPI 1.0/2.0 RSDP and XSDT/RSDT table signatures read-only.
#[must_use]
pub fn probe_acpi() -> AcpiSummary {
    let mut summary = AcpiSummary::default();
    let (v2_ptr, v1_ptr) = uefi::system::with_config_table(|tables| {
        let v2 = tables
            .iter()
            .find(|e| e.guid == ConfigurationTable::ACPI2_GUID)
            .map(|e| e.address as *const u8);
        let v1 = tables
            .iter()
            .find(|e| e.guid == ConfigurationTable::ACPI_GUID)
            .map(|e| e.address as *const u8);
        (v2, v1)
    });

    let (ptr, is_v2) = match (v2_ptr, v1_ptr) {
        (Some(p), _) if !p.is_null() => (p, true),
        (_, Some(p)) if !p.is_null() => (p, false),
        _ => return summary,
    };

    // SAFETY: Firmware publishes at least a 20-byte ACPI 1.0 RSDP at `ptr`.
    let rsdp_v1 = unsafe { slice::from_raw_parts(ptr, 20) };
    if &rsdp_v1[0..8] != b"RSD PTR " || !acpi_checksum_ok(rsdp_v1) {
        return summary;
    }

    summary.rsdp_found = true;
    summary.revision = rsdp_v1[15];

    if is_v2 && summary.revision >= 2 {
        // SAFETY: Validated ACPI 2.0+ revision indicates a 36-byte RSDP.
        let rsdp_v2 = unsafe { slice::from_raw_parts(ptr, 36) };
        if acpi_checksum_ok(rsdp_v2) {
            let xsdt_addr = u64::from_le_bytes([
                rsdp_v2[24],
                rsdp_v2[25],
                rsdp_v2[26],
                rsdp_v2[27],
                rsdp_v2[28],
                rsdp_v2[29],
                rsdp_v2[30],
                rsdp_v2[31],
            ]);
            if xsdt_addr != 0 {
                // SAFETY: Reading the 36-byte ACPI SDT header at firmware-provided XSDT address.
                let hdr = unsafe { slice::from_raw_parts(xsdt_addr as usize as *const u8, 36) };
                let total_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                if &hdr[0..4] == b"XSDT" && (36..=128 * 1024).contains(&total_len) {
                    let entries_bytes = total_len - 36;
                    let count = (entries_bytes / 8).min(256);
                    // SAFETY: Bounded slice within validated XSDT table length.
                    let table = unsafe {
                        slice::from_raw_parts((xsdt_addr as usize + 36) as *const u8, count * 8)
                    };
                    for chunk in table.as_chunks::<8>().0 {
                        let addr = u64::from_le_bytes(*chunk);
                        if addr != 0 {
                            // SAFETY: Reading the 4-byte ASCII signature from a firmware SDT entry.
                            let sig_slice =
                                unsafe { slice::from_raw_parts(addr as usize as *const u8, 4) };
                            summary.record_sig([
                                sig_slice[0],
                                sig_slice[1],
                                sig_slice[2],
                                sig_slice[3],
                            ]);
                        }
                    }
                    return summary;
                }
            }
        }
    }

    // Fallback to ACPI 1.0 RSDT.
    let rsdt_addr = u32::from_le_bytes([rsdp_v1[16], rsdp_v1[17], rsdp_v1[18], rsdp_v1[19]]) as u64;
    if rsdt_addr != 0 {
        // SAFETY: Reading the 36-byte ACPI SDT header at firmware-provided RSDT address.
        let hdr = unsafe { slice::from_raw_parts(rsdt_addr as usize as *const u8, 36) };
        let total_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if &hdr[0..4] == b"RSDT" && (36..=64 * 1024).contains(&total_len) {
            let count = ((total_len - 36) / 4).min(256);
            // SAFETY: Bounded slice within validated RSDT table length.
            let table =
                unsafe { slice::from_raw_parts((rsdt_addr as usize + 36) as *const u8, count * 4) };
            for chunk in table.as_chunks::<4>().0 {
                let addr = u32::from_le_bytes(*chunk) as u64;
                if addr != 0 {
                    // SAFETY: Reading the 4-byte ASCII signature from a firmware SDT entry.
                    let sig_slice = unsafe { slice::from_raw_parts(addr as usize as *const u8, 4) };
                    summary.record_sig([sig_slice[0], sig_slice[1], sig_slice[2], sig_slice[3]]);
                }
            }
        }
    }

    summary
}

/// Enumerates PCIe devices read-only via `EFI_PCI_IO_PROTOCOL` configuration reads.
#[must_use]
pub fn probe_pcie() -> PcieSummary {
    let mut summary = PcieSummary::default();
    let Ok(handles) =
        uefi::boot::locate_handle_buffer(uefi::boot::SearchType::ByProtocol(&PCI_IO_PROTOCOL_GUID))
    else {
        return summary;
    };

    let bt = uefi::table::system_table_raw().and_then(|st| {
        // SAFETY: System table pointer is live during UEFI Boot Services.
        let st_ref = unsafe { st.as_ref() };
        core::ptr::NonNull::new(st_ref.boot_services)
    });
    let Some(bt_ptr) = bt else {
        return summary;
    };

    let mut visited: Vec<usize> = Vec::new();
    for &handle in handles.iter() {
        let mut iface_slot = core::mem::MaybeUninit::<*mut c_void>::uninit();
        // SAFETY: `handle` was returned by `LocateHandleBuffer` for `PCI_IO_PROTOCOL_GUID`,
        // and we call `HandleProtocol` strictly read-only without changing ownership.
        let status = unsafe {
            (bt_ptr.as_ref().handle_protocol)(
                handle.as_ptr(),
                &PCI_IO_PROTOCOL_GUID,
                iface_slot.as_mut_ptr(),
            )
        };
        if status != Status::SUCCESS {
            continue;
        }
        // SAFETY: `HandleProtocol` returned `Status::SUCCESS`, initializing `iface_slot`.
        let iface = unsafe { iface_slot.assume_init() };
        let Some(pci_nn) = core::ptr::NonNull::new(iface.cast::<PciIoProtocol>()) else {
            continue;
        };
        let pci = pci_nn.as_ptr();
        if !pci.is_aligned() {
            continue;
        }
        if visited.contains(&(pci as usize)) {
            continue;
        }
        visited.push(pci as usize);

        // SAFETY: `pci_nn` is non-null, properly aligned, and points to a live
        // `EFI_PCI_IO_PROTOCOL` instance owned by firmware during Boot Services.
        let pci_read = unsafe { pci_nn.as_ref().pci.read };
        let mut id_word: u32 = 0;
        let mut class_word: u32 = 0;
        // SAFETY: Reading standard PCI configuration header offsets 0x00 and 0x08 via
        // `EFI_PCI_IO_PROTOCOL.Pci.Read` is read-only and mutates no device state.
        let s1 = unsafe {
            pci_read(
                pci,
                PciIoProtocolWidth::UINT32,
                0x00,
                1,
                (&raw mut id_word).cast(),
            )
        };
        // SAFETY: Same read-only PCI configuration header read for class/subclass/prog-if.
        let s2 = unsafe {
            pci_read(
                pci,
                PciIoProtocolWidth::UINT32,
                0x08,
                1,
                (&raw mut class_word).cast(),
            )
        };
        if s1 == Status::SUCCESS && s2 == Status::SUCCESS {
            let vendor = (id_word & 0xFFFF) as u16;
            let device = ((id_word >> 16) & 0xFFFF) as u16;
            let prog_if = ((class_word >> 8) & 0xFF) as u8;
            let subclass = ((class_word >> 16) & 0xFF) as u8;
            let class_code = ((class_word >> 24) & 0xFF) as u8;
            summary.record_device(vendor, device, class_code, subclass, prog_if);
        }
    }

    summary
}

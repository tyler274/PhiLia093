//! Pure-safe SMBIOS, ACPI, PCIe/NVMe, and memory-map summary structures and parsers.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use philia093_memtest_core::MemoryRegionKind;

/// Architectural CPU and cache diagnostic snapshot.
#[derive(Clone, Debug, Default)]
pub struct CpuDiag {
    /// CPU architecture label (`"x86_64"` or `"aarch64"`).
    pub arch: &'static str,
    /// Vendor string (e.g. `GenuineIntel`, `AuthenticAMD`, or `ARM`).
    pub vendor: String,
    /// Brand or system-register summary string.
    pub brand: String,
    /// L1 data cache size in KiB (`0` if unavailable).
    pub l1d_kib: u32,
    /// L1 instruction cache size in KiB (`0` if unavailable).
    pub l1i_kib: u32,
    /// L2 unified cache size in KiB (`0` if unavailable).
    pub l2_kib: u32,
    /// L3 unified cache size in KiB (`0` if unavailable).
    pub l3_kib: u32,
    /// Cache line size in bytes (`0` if unavailable).
    pub cache_line_bytes: u32,
    /// True if hypervisor bit / virtualized environment detected.
    pub hypervisor: bool,
    /// True if architectural Machine Check Architecture (MCA) is advertised.
    pub mca_supported: bool,
    /// True if Machine Check Exception (MCE) is advertised.
    pub mce_supported: bool,
    /// Number of MCA banks reported by `IA32_MCG_CAP` (`None` if skipped/unavailable).
    pub mca_banks: Option<u8>,
    /// Status note describing MCA/ECC polling outcome.
    pub mca_status: &'static str,
}

/// Summary of UEFI memory-map descriptors grouped by class.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemMapSummary {
    /// Total descriptor entries observed.
    pub descriptors: usize,
    /// Bytes classified as `EfiConventionalMemory`.
    pub conventional_bytes: u64,
    /// Bytes classified as `EfiLoaderCode` / `EfiLoaderData`.
    pub loader_bytes: u64,
    /// Bytes classified as `EfiBootServicesCode` / `EfiBootServicesData`.
    pub boot_services_bytes: u64,
    /// Bytes classified as `EfiRuntimeServicesCode` / `EfiRuntimeServicesData`.
    pub runtime_bytes: u64,
    /// Bytes classified as ACPI reclaim or NVS.
    pub acpi_bytes: u64,
    /// Bytes classified as MMIO or MMIO port space.
    pub mmio_bytes: u64,
    /// Bytes classified as reserved / unusable / persistent / other.
    pub reserved_bytes: u64,
}

impl MemMapSummary {
    /// Accumulates one descriptor into the appropriate class counter.
    pub fn record(&mut self, kind: MemoryRegionKind, bytes: u64) {
        self.descriptors = self.descriptors.saturating_add(1);
        match kind {
            MemoryRegionKind::Conventional => {
                self.conventional_bytes = self.conventional_bytes.saturating_add(bytes);
            }
            MemoryRegionKind::Loader => {
                self.loader_bytes = self.loader_bytes.saturating_add(bytes);
            }
            MemoryRegionKind::BootServices => {
                self.boot_services_bytes = self.boot_services_bytes.saturating_add(bytes);
            }
            MemoryRegionKind::RuntimeServices => {
                self.runtime_bytes = self.runtime_bytes.saturating_add(bytes);
            }
            MemoryRegionKind::Acpi => {
                self.acpi_bytes = self.acpi_bytes.saturating_add(bytes);
            }
            MemoryRegionKind::Mmio => {
                self.mmio_bytes = self.mmio_bytes.saturating_add(bytes);
            }
            MemoryRegionKind::Reserved => {
                self.reserved_bytes = self.reserved_bytes.saturating_add(bytes);
            }
        }
    }
}

/// Summary of SMBIOS Type 17 (`Memory Device`) structures.
#[derive(Clone, Debug, Default)]
pub struct SmbiosMemorySummary {
    /// Whether an SMBIOS entry point was located.
    pub present: bool,
    /// SMBIOS major version.
    pub major: u8,
    /// SMBIOS minor version.
    pub minor: u8,
    /// Total Type 17 DIMM slots reported.
    pub total_slots: usize,
    /// Populated Type 17 DIMM slots (`size > 0`).
    pub populated_slots: usize,
    /// Total installed RAM reported by SMBIOS in MiB.
    pub total_mib: u64,
    /// Highest configured memory speed reported in MT/s (`0` if unspecified).
    pub max_speed_mts: u32,
}

/// Summary of ACPI RSDP and XSDT/RSDT tables.
#[derive(Clone, Copy, Debug, Default)]
pub struct AcpiSummary {
    /// True if a valid ACPI RSDP was found.
    pub rsdp_found: bool,
    /// ACPI revision (`0` for 1.0, `2` for 2.0+).
    pub revision: u8,
    /// Total SDT table pointers scanned.
    pub table_count: usize,
    /// `MCFG` PCIe ECAM configuration table present.
    pub mcfg: bool,
    /// AMD `IVRS` IOMMU table present.
    pub ivrs: bool,
    /// Intel `DMAR` IOMMU table present.
    pub dmar: bool,
    /// `APIC` / `MADT` interrupt table present.
    pub madt: bool,
    /// `SRAT` NUMA affinity table present.
    pub srat: bool,
    /// `EINJ` error injection table present.
    pub einj: bool,
    /// `BERT` boot error record table present.
    pub bert: bool,
    /// `HEST` hardware error source table present.
    pub hest: bool,
    /// `FACP` / `FADT` fixed ACPI description table present.
    pub facp: bool,
}

impl AcpiSummary {
    /// Records a 4-byte ACPI table signature.
    pub fn record_sig(&mut self, sig: [u8; 4]) {
        self.table_count = self.table_count.saturating_add(1);
        match &sig {
            b"MCFG" => self.mcfg = true,
            b"IVRS" => self.ivrs = true,
            b"DMAR" => self.dmar = true,
            b"APIC" => self.madt = true,
            b"SRAT" => self.srat = true,
            b"EINJ" => self.einj = true,
            b"BERT" => self.bert = true,
            b"HEST" => self.hest = true,
            b"FACP" => self.facp = true,
            _ => {}
        }
    }

    /// Formats a compact comma-separated list of notable present tables.
    #[must_use]
    pub fn format_flags(&self) -> String {
        let mut names: Vec<&str> = Vec::new();
        if self.facp {
            names.push("FACP");
        }
        if self.madt {
            names.push("MADT");
        }
        if self.mcfg {
            names.push("MCFG");
        }
        if self.ivrs {
            names.push("IVRS");
        }
        if self.dmar {
            names.push("DMAR");
        }
        if self.srat {
            names.push("SRAT");
        }
        if self.hest {
            names.push("HEST");
        }
        if self.bert {
            names.push("BERT");
        }
        if self.einj {
            names.push("EINJ");
        }
        if names.is_empty() {
            String::from("none")
        } else {
            names.join(",")
        }
    }
}

/// Summary of read-only PCIe enumeration via `EFI_PCI_IO_PROTOCOL`.
#[derive(Clone, Debug, Default)]
pub struct PcieSummary {
    /// Total PCIe/PCI handles enumerated read-only.
    pub device_count: usize,
    /// Number of NVMe mass-storage controllers (`0x01/0x08/0x02`).
    pub nvme_count: usize,
    /// Number of display controllers (`0x03/*`).
    pub gpu_count: usize,
    /// Number of network controllers (`0x02/*`).
    pub nic_count: usize,
    /// Compact `VVVV:DDDD` list for up to 4 NVMe controllers.
    pub nvme_ids: Vec<String>,
}

impl PcieSummary {
    /// Accumulates one device's read-only PCI configuration header words.
    pub fn record_device(
        &mut self,
        vendor: u16,
        device: u16,
        class_code: u8,
        subclass: u8,
        prog_if: u8,
    ) {
        if vendor == 0xFFFF || vendor == 0x0000 {
            return;
        }
        self.device_count = self.device_count.saturating_add(1);
        match (class_code, subclass, prog_if) {
            (0x01, 0x08, 0x02) => {
                self.nvme_count = self.nvme_count.saturating_add(1);
                if self.nvme_ids.len() < 4 {
                    self.nvme_ids.push(format!("{vendor:04x}:{device:04x}"));
                }
            }
            (0x03, _, _) => self.gpu_count = self.gpu_count.saturating_add(1),
            (0x02, _, _) => self.nic_count = self.nic_count.saturating_add(1),
            _ => {}
        }
    }
}

/// Combined read-only boot-time hardware diagnostics bundle.
#[derive(Clone, Debug, Default)]
pub struct HardwareDiag {
    /// CPU and cache diagnostic snapshot.
    pub cpu: CpuDiag,
    /// UEFI memory-map descriptor summary.
    pub memmap: MemMapSummary,
    /// SMBIOS Type 17 DIMM summary.
    pub smbios: SmbiosMemorySummary,
    /// ACPI RSDP/SDT summary.
    pub acpi: AcpiSummary,
    /// Read-only PCIe/NVMe enumeration summary.
    pub pcie: PcieSummary,
}

/// Safely parses SMBIOS Type 17 (`Memory Device`) records from a raw SMBIOS table buffer.
#[must_use]
pub fn parse_smbios_memory_table(table: &[u8], major: u8, minor: u8) -> SmbiosMemorySummary {
    let mut summary = SmbiosMemorySummary {
        present: true,
        major,
        minor,
        ..SmbiosMemorySummary::default()
    };

    let mut off = 0usize;
    let mut guard = 0usize;
    while off + 4 <= table.len() && guard < 4096 {
        guard += 1;
        let rec_type = table[off];
        let rec_len = table[off + 1] as usize;
        if rec_len < 4 || off.saturating_add(rec_len) > table.len() {
            break;
        }
        // End-of-table marker (Type 127).
        if rec_type == 127 {
            break;
        }

        if rec_type == 17 && rec_len >= 0x15 {
            summary.total_slots = summary.total_slots.saturating_add(1);
            let raw_size = u16::from_le_bytes([table[off + 0x0C], table[off + 0x0D]]);
            let mut mib: u64 = 0;
            if raw_size == 0x7FFF && rec_len >= 0x20 {
                // Extended size in MiB (bit 31 reserved).
                let ext = u32::from_le_bytes([
                    table[off + 0x1C],
                    table[off + 0x1D],
                    table[off + 0x1E],
                    table[off + 0x1F],
                ]) & 0x7FFF_FFFF;
                mib = u64::from(ext);
            } else if raw_size != 0 && raw_size != 0xFFFF {
                if (raw_size & 0x8000) != 0 {
                    // Size in KiB.
                    mib = u64::from(raw_size & 0x7FFF) / 1024;
                } else {
                    mib = u64::from(raw_size);
                }
            }

            if raw_size != 0 && raw_size != 0xFFFF {
                summary.populated_slots = summary.populated_slots.saturating_add(1);
                summary.total_mib = summary.total_mib.saturating_add(mib);
            }

            // Offset 0x20: Configured Memory Speed (SMBIOS 2.7+), fallback to 0x15 Speed.
            let speed = if rec_len >= 0x22 {
                u16::from_le_bytes([table[off + 0x20], table[off + 0x21]])
            } else if rec_len >= 0x17 {
                u16::from_le_bytes([table[off + 0x15], table[off + 0x16]])
            } else {
                0
            };
            if speed != 0 && speed != 0xFFFF && u32::from(speed) > summary.max_speed_mts {
                summary.max_speed_mts = u32::from(speed);
            }
        }

        // Advance past the double-NUL terminated string section following the formatted area.
        let mut cursor = off + rec_len;
        let mut found_end = false;
        while cursor + 1 < table.len() {
            if table[cursor] == 0 && table[cursor + 1] == 0 {
                cursor += 2;
                found_end = true;
                break;
            }
            cursor += 1;
        }
        if !found_end {
            break;
        }
        off = cursor;
    }

    summary
}

/// Validates an 8-bit ACPI additive checksum over `bytes`.
#[must_use]
pub fn acpi_checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

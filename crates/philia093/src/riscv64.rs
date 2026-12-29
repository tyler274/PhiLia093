//! Pure-safe, zero-dependency RISC-V 64 (`riscv64gc`) UEFI/OpenSBI handoff
//! contract, firmware table discovery, memory-map normalization, and `time` CSR
//! timer conversion helpers for `PhiLia093`.
//!
//! Fixed-size 64-byte little-endian handoff envelope (`PL093RV6`) verified
//! with IEEE CRC-32 ([`crate::crc32_ieee`]). Reuses no `unsafe` code and works
//! on `x86_64`, `aarch64`, and `riscv64gc-unknown-none-elf`.

use crate::crc32_ieee;

/// PE/COFF `IMAGE_FILE_MACHINE_RISCV64` machine type (`0x5064`).
pub const RISCV64_PE_MACHINE: u16 = 0x5064;

/// Canonical UAPI Boot Loader Specification architecture identifier for RISC-V 64.
pub const RISCV64_BLS_ARCH: &str = "riscv64";

/// Standard UEFI 4 KiB page size in bytes.
pub const RISCV64_PAGE_SIZE: u64 = 4096;

/// Published EDK2 `RISCV_EFI_BOOT_PROTOCOL_GUID` string.
pub const RISCV_EFI_BOOT_PROTOCOL_GUID_STR: &str = "ccd15fec-6f73-4eec-8395-3e69e4b940bf";

/// UEFI mixed-endian byte representation of [`RISCV_EFI_BOOT_PROTOCOL_GUID_STR`].
pub const RISCV_EFI_BOOT_PROTOCOL_GUID_BYTES: [u8; 16] = [
    0xec, 0x5f, 0xd1, 0xcc, 0x73, 0x6f, 0xec, 0x4e, 0x83, 0x95, 0x3e, 0x69, 0xe4, 0xb9, 0x40, 0xbf,
];

/// Magic identifier tagging a serialized [`Riscv64BootHandoff`] header (`"PL093RV6"`).
pub const RISCV64_HANDOFF_MAGIC: [u8; 8] = *b"PL093RV6";

/// Current schema version of [`Riscv64BootHandoff`].
pub const RISCV64_HANDOFF_SCHEMA_VERSION: u16 = 1;

/// Exact byte length of the serialized v1 [`Riscv64BootHandoff`] wire table.
pub const RISCV64_HANDOFF_BINARY_LEN: usize = 64;

/// Wire flag: firmware provided a validated Flattened Devicetree (`dtb_phys != 0`).
pub const RISCV64_FLAG_FDT_VALID: u32 = 0x01;
/// Wire flag: firmware provided a validated ACPI RSDP (`acpi_rsdp_phys != 0`).
pub const RISCV64_FLAG_ACPI_VALID: u32 = 0x02;
/// Wire flag: UEFI Secure Boot enforcement was active at handoff.
pub const RISCV64_FLAG_SECURE_BOOT: u32 = 0x04;
/// Wire flag: boot artifacts were measured into TPM2 PCRs before handoff.
pub const RISCV64_FLAG_TPM2_MEASURED: u32 = 0x08;
/// Mask of all defined v1 wire flag bits (bits `4..=31` must be zero).
pub const RISCV64_FLAGS_KNOWN_MASK: u32 = 0x0f;

/// Default QEMU `virt` machine `timebase-frequency` in Hz (`10 MHz`).
pub const RISCV64_DEFAULT_QEMU_TIMEBASE_HZ: u64 = 10_000_000;

/// Hard upper bound on normalized memory regions processed in one call.
pub const RISCV64_MAX_MEM_REGIONS: usize = 64;

/// Validation and decode errors for RISC-V 64 handoff and memory-map helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Riscv64HandoffError {
    /// Input slice length did not equal [`RISCV64_HANDOFF_BINARY_LEN`].
    BadLength,
    /// Leading magic did not match [`RISCV64_HANDOFF_MAGIC`].
    BadMagic,
    /// Schema version was not [`RISCV64_HANDOFF_SCHEMA_VERSION`].
    UnsupportedSchema,
    /// Reserved header or trailing bytes were non-zero in schema v1.
    NonZeroReserved,
    /// Unknown flag bits were set outside [`RISCV64_FLAGS_KNOWN_MASK`].
    InvalidFlags,
    /// Firmware table pointer was non-zero but not 8-byte aligned.
    UnalignedTablePointer,
    /// Flag bit contradicted the corresponding table pointer value.
    InconsistentTableFlags,
    /// IEEE CRC-32 trailer mismatch.
    BadChecksum,
    /// Memory region length was zero.
    EmptyRegion,
    /// Memory region base or length was not aligned to [`RISCV64_PAGE_SIZE`].
    UnalignedRegion,
    /// Memory region `base + len` overflowed `u64`.
    RegionOverflow,
    /// Two normalized memory regions overlapped.
    OverlappingRegions,
    /// Input region slice exceeded [`RISCV64_MAX_MEM_REGIONS`] or output capacity.
    CapacityExceeded,
}

/// Firmware hardware-description tables available to a RISC-V 64 kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Riscv64DiscoveryMode {
    /// Neither FDT nor ACPI RSDP was supplied.
    None,
    /// Flattened Devicetree (`dtb_phys`) only.
    Fdt,
    /// ACPI RSDP (`acpi_rsdp_phys`) only.
    Acpi,
    /// Both FDT and ACPI RSDP are valid and 8-byte aligned.
    FdtAndAcpi,
}

/// Classifies firmware discovery tables supplied on RISC-V 64 UEFI/OpenSBI boot.
///
/// Rejects non-zero pointers that are not 8-byte aligned.
pub const fn select_riscv64_firmware_table(
    dtb_phys: u64,
    acpi_rsdp_phys: u64,
) -> Result<Riscv64DiscoveryMode, Riscv64HandoffError> {
    if (dtb_phys != 0 && (dtb_phys & 7) != 0) || (acpi_rsdp_phys != 0 && (acpi_rsdp_phys & 7) != 0)
    {
        return Err(Riscv64HandoffError::UnalignedTablePointer);
    }
    match (dtb_phys != 0, acpi_rsdp_phys != 0) {
        (false, false) => Ok(Riscv64DiscoveryMode::None),
        (true, false) => Ok(Riscv64DiscoveryMode::Fdt),
        (false, true) => Ok(Riscv64DiscoveryMode::Acpi),
        (true, true) => Ok(Riscv64DiscoveryMode::FdtAndAcpi),
    }
}

/// Fixed-size 64-byte RISC-V 64 UEFI/OpenSBI boot handoff descriptor.
///
/// Wire layout (little-endian):
/// - `0..8`: magic ([`RISCV64_HANDOFF_MAGIC`])
/// - `8..10`: schema version (`1`)
/// - `10..12`: reserved (`0`)
/// - `12..16`: flags (`RISCV64_FLAG_*`)
/// - `16..20`: SBI specification version (`major << 24 | minor`)
/// - `20..24`: reserved (`0`)
/// - `24..32`: boot hart ID (`mhartid` / `RISCV_EFI_BOOT_PROTOCOL`)
/// - `32..40`: FDT physical address (`0` if absent, else 8-byte aligned)
/// - `40..48`: ACPI RSDP physical address (`0` if absent, else 8-byte aligned)
/// - `48..56`: normalized memory map physical address (`0` if inline/absent)
/// - `56..60`: normalized memory map entry count
/// - `60..64`: IEEE CRC-32 over bytes `0..60`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Riscv64BootHandoff {
    /// Policy and discovery flags (`RISCV64_FLAG_*`).
    pub flags: u32,
    /// SBI specification version encoded as `(major << 24) | minor`.
    pub sbi_spec_version: u32,
    /// Boot hart ID reported by firmware or OpenSBI.
    pub boot_hart_id: u64,
    /// Physical address of the validated Flattened Devicetree, or `0`.
    pub dtb_phys: u64,
    /// Physical address of the validated ACPI RSDP, or `0`.
    pub acpi_rsdp_phys: u64,
    /// Physical address of the normalized [`Riscv64MemRegion`] buffer, or `0`.
    pub mem_map_phys: u64,
    /// Number of entries in the normalized memory map buffer.
    pub mem_map_count: u32,
}

impl Riscv64BootHandoff {
    /// Validates semantic invariants before encoding or after decoding.
    pub const fn validate(&self) -> Result<(), Riscv64HandoffError> {
        if (self.flags & !RISCV64_FLAGS_KNOWN_MASK) != 0 {
            return Err(Riscv64HandoffError::InvalidFlags);
        }
        if (self.dtb_phys != 0 && (self.dtb_phys & 7) != 0)
            || (self.acpi_rsdp_phys != 0 && (self.acpi_rsdp_phys & 7) != 0)
        {
            return Err(Riscv64HandoffError::UnalignedTablePointer);
        }
        let fdt_flag = (self.flags & RISCV64_FLAG_FDT_VALID) != 0;
        let acpi_flag = (self.flags & RISCV64_FLAG_ACPI_VALID) != 0;
        if fdt_flag != (self.dtb_phys != 0) || acpi_flag != (self.acpi_rsdp_phys != 0) {
            return Err(Riscv64HandoffError::InconsistentTableFlags);
        }
        if self.mem_map_count as usize > RISCV64_MAX_MEM_REGIONS {
            return Err(Riscv64HandoffError::CapacityExceeded);
        }
        Ok(())
    }

    /// Serializes this handoff descriptor into its 64-byte CRC-protected wire format.
    pub fn to_bytes(&self) -> Result<[u8; RISCV64_HANDOFF_BINARY_LEN], Riscv64HandoffError> {
        self.validate()?;
        let mut out = [0u8; RISCV64_HANDOFF_BINARY_LEN];
        out[0..8].copy_from_slice(&RISCV64_HANDOFF_MAGIC);
        out[8..10].copy_from_slice(&RISCV64_HANDOFF_SCHEMA_VERSION.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..20].copy_from_slice(&self.sbi_spec_version.to_le_bytes());
        out[24..32].copy_from_slice(&self.boot_hart_id.to_le_bytes());
        out[32..40].copy_from_slice(&self.dtb_phys.to_le_bytes());
        out[40..48].copy_from_slice(&self.acpi_rsdp_phys.to_le_bytes());
        out[48..56].copy_from_slice(&self.mem_map_phys.to_le_bytes());
        out[56..60].copy_from_slice(&self.mem_map_count.to_le_bytes());
        let crc = crc32_ieee(&out[0..60]);
        out[60..64].copy_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Decodes and validates a 64-byte [`Riscv64BootHandoff`] envelope.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Riscv64HandoffError> {
        if bytes.len() != RISCV64_HANDOFF_BINARY_LEN {
            return Err(Riscv64HandoffError::BadLength);
        }
        if bytes[0..8] != RISCV64_HANDOFF_MAGIC {
            return Err(Riscv64HandoffError::BadMagic);
        }
        let schema = u16::from_le_bytes([bytes[8], bytes[9]]);
        if schema != RISCV64_HANDOFF_SCHEMA_VERSION {
            return Err(Riscv64HandoffError::UnsupportedSchema);
        }
        if bytes[10] != 0 || bytes[11] != 0 || bytes[20..24] != [0; 4] {
            return Err(Riscv64HandoffError::NonZeroReserved);
        }
        let expected_crc = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]);
        if crc32_ieee(&bytes[0..60]) != expected_crc {
            return Err(Riscv64HandoffError::BadChecksum);
        }
        let handoff = Self {
            flags: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            sbi_spec_version: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            boot_hart_id: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            dtb_phys: u64::from_le_bytes([
                bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38],
                bytes[39],
            ]),
            acpi_rsdp_phys: u64::from_le_bytes([
                bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46],
                bytes[47],
            ]),
            mem_map_phys: u64::from_le_bytes([
                bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54],
                bytes[55],
            ]),
            mem_map_count: u32::from_le_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]),
        };
        handoff.validate()?;
        Ok(handoff)
    }
}

/// Normalized physical memory descriptor kind for RISC-V 64 kernel handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Riscv64MemKind {
    /// Usable RAM (`EfiConventionalMemory` / `EfiLoaderCode` / `EfiLoaderData`).
    Usable = 1,
    /// Firmware-reserved memory (`EfiReservedMemoryType` / `EfiUnusableMemory`).
    Reserved = 2,
    /// ACPI reclaimable tables (`EfiACPIReclaimMemory`).
    AcpiReclaimable = 3,
    /// ACPI non-volatile storage (`EfiACPIMemoryNVS`).
    AcpiNvs = 4,
    /// Boot services memory reclaimable after `ExitBootServices`.
    BootServices = 5,
    /// Runtime services memory that must stay mapped across OS execution.
    RuntimeServices = 6,
    /// Memory-mapped I/O window (`EfiMemoryMappedIO`).
    Mmio = 7,
    /// Persistent memory (`EfiPersistentMemory`).
    Persistent = 8,
}

/// Half-open, 4 KiB page-aligned physical memory region `[base, base + len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Riscv64MemRegion {
    /// Page-aligned physical start address.
    pub base: u64,
    /// Non-zero page-aligned byte length.
    pub len: u64,
    /// Normalized memory classification.
    pub kind: Riscv64MemKind,
}

impl Riscv64MemRegion {
    /// Validates alignment, non-emptiness, and overflow-free exclusive end address.
    pub const fn end_checked(&self) -> Result<u64, Riscv64HandoffError> {
        if self.len == 0 {
            return Err(Riscv64HandoffError::EmptyRegion);
        }
        if (self.base & (RISCV64_PAGE_SIZE - 1)) != 0 || (self.len & (RISCV64_PAGE_SIZE - 1)) != 0 {
            return Err(Riscv64HandoffError::UnalignedRegion);
        }
        match self.base.checked_add(self.len) {
            Some(end) => Ok(end),
            None => Err(Riscv64HandoffError::RegionOverflow),
        }
    }
}

/// Validates, sorts, checks non-overlap, and coalesces adjacent identical-kind
/// RISC-V 64 memory descriptors without heap allocation.
///
/// Returns the number of normalized entries written to `out[..count]`.
pub fn normalize_riscv64_mem_map(
    raw: &[Riscv64MemRegion],
    out: &mut [Riscv64MemRegion],
) -> Result<usize, Riscv64HandoffError> {
    if raw.len() > RISCV64_MAX_MEM_REGIONS || raw.len() > out.len() {
        return Err(Riscv64HandoffError::CapacityExceeded);
    }
    if raw.is_empty() {
        return Ok(0);
    }

    let mut scratch = [Riscv64MemRegion {
        base: 0,
        len: 0,
        kind: Riscv64MemKind::Reserved,
    }; RISCV64_MAX_MEM_REGIONS];

    for (i, region) in raw.iter().copied().enumerate() {
        let _ = region.end_checked()?;
        scratch[i] = region;
    }

    // Bounded insertion sort (at most RISCV64_MAX_MEM_REGIONS = 64 items).
    let n = raw.len();
    let mut i = 1;
    while i < n {
        let cur = scratch[i];
        let mut j = i;
        while j > 0 && scratch[j - 1].base > cur.base {
            scratch[j] = scratch[j - 1];
            j -= 1;
        }
        scratch[j] = cur;
        i += 1;
    }

    let mut count = 0usize;
    let mut idx = 0usize;
    while idx < n {
        let cur = scratch[idx];
        let cur_end = cur.end_checked()?;
        if count == 0 {
            out[0] = cur;
            count = 1;
        } else {
            let prev = out[count - 1];
            let prev_end = prev.end_checked()?;
            if cur.base < prev_end {
                return Err(Riscv64HandoffError::OverlappingRegions);
            }
            if cur.base == prev_end && cur.kind == prev.kind {
                let merged_len = prev
                    .len
                    .checked_add(cur.len)
                    .ok_or(Riscv64HandoffError::RegionOverflow)?;
                out[count - 1].len = merged_len;
            } else {
                let _ = cur_end;
                out[count] = cur;
                count += 1;
            }
        }
        idx += 1;
    }

    Ok(count)
}

/// Converts elapsed RISC-V `time` CSR ticks into nanoseconds using `u128`
/// intermediate arithmetic to avoid overflow and division-by-zero panics.
#[must_use]
pub const fn ticks_to_nanos_checked(ticks: u64, freq_hz: u64) -> Option<u64> {
    if freq_hz == 0 {
        return None;
    }
    let nanos = (ticks as u128).saturating_mul(1_000_000_000u128) / (freq_hz as u128);
    if nanos > u64::MAX as u128 {
        None
    } else {
        Some(nanos as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_handoff() -> Riscv64BootHandoff {
        Riscv64BootHandoff {
            flags: RISCV64_FLAG_FDT_VALID | RISCV64_FLAG_SECURE_BOOT | RISCV64_FLAG_TPM2_MEASURED,
            sbi_spec_version: 2 << 24,
            boot_hart_id: 0,
            dtb_phys: 0x87e0_0000,
            acpi_rsdp_phys: 0,
            mem_map_phys: 0x8800_0000,
            mem_map_count: 2,
        }
    }

    #[test]
    fn handoff_round_trips_and_rejects_corruption() {
        let h = sample_handoff();
        let bytes = h.to_bytes().unwrap();
        assert_eq!(bytes.len(), RISCV64_HANDOFF_BINARY_LEN);
        assert_eq!(Riscv64BootHandoff::from_bytes(&bytes), Ok(h));

        assert_eq!(
            Riscv64BootHandoff::from_bytes(&bytes[..63]),
            Err(Riscv64HandoffError::BadLength)
        );
        let mut bad_magic = bytes;
        bad_magic[0] ^= 1;
        assert_eq!(
            Riscv64BootHandoff::from_bytes(&bad_magic),
            Err(Riscv64HandoffError::BadMagic)
        );
        let mut bad_schema = bytes;
        bad_schema[8] = 2;
        assert_eq!(
            Riscv64BootHandoff::from_bytes(&bad_schema),
            Err(Riscv64HandoffError::UnsupportedSchema)
        );
        let mut bad_res = bytes;
        bad_res[10] = 1;
        assert_eq!(
            Riscv64BootHandoff::from_bytes(&bad_res),
            Err(Riscv64HandoffError::NonZeroReserved)
        );
        let mut bad_crc = bytes;
        bad_crc[60] ^= 0xff;
        assert_eq!(
            Riscv64BootHandoff::from_bytes(&bad_crc),
            Err(Riscv64HandoffError::BadChecksum)
        );
    }

    #[test]
    fn handoff_rejects_inconsistent_flags_and_unaligned_tables() {
        let mut h = sample_handoff();
        h.flags |= 0x80;
        assert_eq!(h.validate(), Err(Riscv64HandoffError::InvalidFlags));

        let mut h = sample_handoff();
        h.dtb_phys |= 4;
        assert_eq!(
            h.validate(),
            Err(Riscv64HandoffError::UnalignedTablePointer)
        );

        let mut h = sample_handoff();
        h.flags &= !RISCV64_FLAG_FDT_VALID;
        assert_eq!(
            h.validate(),
            Err(Riscv64HandoffError::InconsistentTableFlags)
        );

        let mut h = sample_handoff();
        h.mem_map_count = (RISCV64_MAX_MEM_REGIONS as u32) + 1;
        assert_eq!(h.validate(), Err(Riscv64HandoffError::CapacityExceeded));
    }

    #[test]
    fn select_firmware_table_handles_all_cases() {
        assert_eq!(
            select_riscv64_firmware_table(0, 0),
            Ok(Riscv64DiscoveryMode::None)
        );
        assert_eq!(
            select_riscv64_firmware_table(0x87e0_0000, 0),
            Ok(Riscv64DiscoveryMode::Fdt)
        );
        assert_eq!(
            select_riscv64_firmware_table(0, 0x87f0_0000),
            Ok(Riscv64DiscoveryMode::Acpi)
        );
        assert_eq!(
            select_riscv64_firmware_table(0x87e0_0000, 0x87f0_0000),
            Ok(Riscv64DiscoveryMode::FdtAndAcpi)
        );
        assert_eq!(
            select_riscv64_firmware_table(0x87e0_0003, 0),
            Err(Riscv64HandoffError::UnalignedTablePointer)
        );
    }

    #[test]
    fn mem_map_normalizes_sorts_merges_and_rejects_bad_regions() {
        let raw = [
            Riscv64MemRegion {
                base: 0x8020_0000,
                len: 0x0010_0000,
                kind: Riscv64MemKind::Usable,
            },
            Riscv64MemRegion {
                base: 0x8000_0000,
                len: 0x0020_0000,
                kind: Riscv64MemKind::Usable,
            },
            Riscv64MemRegion {
                base: 0x8030_0000,
                len: 0x0001_0000,
                kind: Riscv64MemKind::Reserved,
            },
        ];
        let mut out = [Riscv64MemRegion {
            base: 0,
            len: 0,
            kind: Riscv64MemKind::Reserved,
        }; 4];
        let n = normalize_riscv64_mem_map(&raw, &mut out).unwrap();
        assert_eq!(n, 2);
        assert_eq!(out[0].base, 0x8000_0000);
        assert_eq!(out[0].len, 0x0030_0000);
        assert_eq!(out[1].base, 0x8030_0000);
        assert_eq!(out[1].kind, Riscv64MemKind::Reserved);

        let overlap = [
            Riscv64MemRegion {
                base: 0x1000,
                len: 0x2000,
                kind: Riscv64MemKind::Usable,
            },
            Riscv64MemRegion {
                base: 0x2000,
                len: 0x1000,
                kind: Riscv64MemKind::Reserved,
            },
        ];
        assert_eq!(
            normalize_riscv64_mem_map(&overlap, &mut out),
            Err(Riscv64HandoffError::OverlappingRegions)
        );

        let unaligned = [Riscv64MemRegion {
            base: 0x1001,
            len: 0x1000,
            kind: Riscv64MemKind::Usable,
        }];
        assert_eq!(
            normalize_riscv64_mem_map(&unaligned, &mut out),
            Err(Riscv64HandoffError::UnalignedRegion)
        );

        let overflow = [Riscv64MemRegion {
            base: u64::MAX - 0xfff,
            len: 0x2000,
            kind: Riscv64MemKind::Usable,
        }];
        assert_eq!(
            normalize_riscv64_mem_map(&overflow, &mut out),
            Err(Riscv64HandoffError::RegionOverflow)
        );
    }

    #[test]
    fn ticks_to_nanos_handles_zero_and_qemu_timebase() {
        assert_eq!(ticks_to_nanos_checked(100, 0), None);
        assert_eq!(
            ticks_to_nanos_checked(10_000_000, RISCV64_DEFAULT_QEMU_TIMEBASE_HZ),
            Some(1_000_000_000)
        );
        assert_eq!(
            ticks_to_nanos_checked(5, RISCV64_DEFAULT_QEMU_TIMEBASE_HZ),
            Some(500)
        );
        assert_eq!(ticks_to_nanos_checked(u64::MAX, 1), None);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_riscv64_select_firmware_table_sound() {
        let dtb: u64 = kani::any();
        let acpi: u64 = kani::any();
        match select_riscv64_firmware_table(dtb, acpi) {
            Ok(Riscv64DiscoveryMode::None) => {
                assert!(dtb == 0 && acpi == 0);
            }
            Ok(Riscv64DiscoveryMode::Fdt) => {
                assert!(dtb != 0 && (dtb & 7) == 0 && acpi == 0);
            }
            Ok(Riscv64DiscoveryMode::Acpi) => {
                assert!(dtb == 0 && acpi != 0 && (acpi & 7) == 0);
            }
            Ok(Riscv64DiscoveryMode::FdtAndAcpi) => {
                assert!(dtb != 0 && (dtb & 7) == 0 && acpi != 0 && (acpi & 7) == 0);
            }
            Err(Riscv64HandoffError::UnalignedTablePointer) => {
                assert!((dtb != 0 && (dtb & 7) != 0) || (acpi != 0 && (acpi & 7) != 0));
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_riscv64_handoff_validate_sound() {
        let h = Riscv64BootHandoff {
            flags: kani::any(),
            sbi_spec_version: kani::any(),
            boot_hart_id: kani::any(),
            dtb_phys: kani::any(),
            acpi_rsdp_phys: kani::any(),
            mem_map_phys: kani::any(),
            mem_map_count: kani::any(),
        };
        if h.validate().is_ok() {
            assert_eq!(h.flags & !RISCV64_FLAGS_KNOWN_MASK, 0);
            assert!(h.dtb_phys == 0 || (h.dtb_phys & 7) == 0);
            assert!(h.acpi_rsdp_phys == 0 || (h.acpi_rsdp_phys & 7) == 0);
            assert_eq!((h.flags & RISCV64_FLAG_FDT_VALID) != 0, h.dtb_phys != 0);
            assert_eq!(
                (h.flags & RISCV64_FLAG_ACPI_VALID) != 0,
                h.acpi_rsdp_phys != 0
            );
            assert!((h.mem_map_count as usize) <= RISCV64_MAX_MEM_REGIONS);
        }
    }

    #[kani::proof]
    fn kani_riscv64_mem_region_end_checked_exact() {
        let base: u64 = kani::any();
        let len: u64 = kani::any();
        let region = Riscv64MemRegion {
            base,
            len,
            kind: Riscv64MemKind::Usable,
        };
        match region.end_checked() {
            Ok(end) => {
                assert!(len > 0);
                assert_eq!(base & (RISCV64_PAGE_SIZE - 1), 0);
                assert_eq!(len & (RISCV64_PAGE_SIZE - 1), 0);
                assert_eq!(base.checked_add(len), Some(end));
            }
            Err(Riscv64HandoffError::EmptyRegion) => assert!(len == 0),
            Err(Riscv64HandoffError::UnalignedRegion) => {
                assert!(
                    len > 0
                        && ((base & (RISCV64_PAGE_SIZE - 1)) != 0
                            || (len & (RISCV64_PAGE_SIZE - 1)) != 0)
                );
            }
            Err(Riscv64HandoffError::RegionOverflow) => {
                assert!(len > 0);
                assert!(base.checked_add(len).is_none());
            }
            Err(_) => unreachable!(),
        }
    }
}

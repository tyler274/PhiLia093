//! Runtime UEFI `multiboot2` boot action (`DAB-1097`).
//!
//! Enforces fail-closed Secure Boot policy, parses and validates the kernel's
//! Multiboot2 header via `philia093_multiboot2`, loads optional modules,
//! measures kernel/cmdline/modules into TPM PCRs 11/12/9, builds the
//! 8-byte-aligned boot information structure, and fails closed prior to
//! `ExitBootServices` until ELF/address-tag segment loading is implemented.
//! Once segments are loaded and validated, handover transfers control through
//! `eficore::multiboot2::exit_boot_services_and_jump`.

use crate::context::SproutContext;
use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use anyhow::{Context, Result, bail};
use eficore::platform::tpm::PlatformTpm;
use eficore::secure::SecureBoot;
use philia093_config::actions::multiboot2::{
    Multiboot2Configuration, Multiboot2HandoverLatch, is_valid_multiboot2_path,
    is_valid_multiboot2_sha256_hex, multiboot2_secure_boot_allowed,
};
use philia093_multiboot2::{
    Architecture, BootInfoWriter, copy_segment_checked, parse_header, plan_address_tag_load,
    plan_elf64_load,
};
use philia093_parsing::{combine_options, empty_is_none};

/// Maximum Multiboot2 boot information buffer size (`4 KiB`, 8-byte aligned).
const MAX_BOOT_INFO_BYTES: usize = 4096;

/// Single-exit process-wide latch preventing concurrent or repeated Multiboot2 handovers.
static HANDOVER_LATCH: Multiboot2HandoverLatch = Multiboot2HandoverLatch::new();

#[repr(C, align(8))]
struct AlignedBootInfo([u8; MAX_BOOT_INFO_BYTES]);

fn read_payload(context: &Rc<SproutContext>, what: &str, path: &str) -> Result<Vec<u8>> {
    if !is_valid_multiboot2_path(path) {
        bail!("invalid Multiboot2 {} path '{}'", what, path);
    }
    if let Some(uri) = eficore::zfs::ZfsUri::parse(path) {
        let uri = uri.with_context(|| format!("invalid ZFS {} path", what))?;
        return eficore::zfs::read_file(&uri)
            .with_context(|| format!("unable to read {} from ZFS", what));
    }
    eficore::path::read_file_contents(Some(context.root().loaded_image_path()?), path)
        .with_context(|| format!("unable to read {} file '{}'", what, path))
}

/// Executes the `multiboot2` action inside `context`.
pub fn multiboot2(
    context: Rc<SproutContext>,
    configuration: &Multiboot2Configuration,
) -> Result<()> {
    let sb_enforcing = SecureBoot::enforcing().unwrap_or(true);
    let sb_enabled = SecureBoot::enabled().unwrap_or(true);

    let stamped_sha256 = empty_is_none(configuration.sha256.as_ref().map(|s| context.stamp(s)));
    if let Some(ref hex) = stamped_sha256
        && !is_valid_multiboot2_sha256_hex(hex)
    {
        bail!("invalid Multiboot2 sha256 digest format");
    }

    // Multiboot2 payloads are not UEFI Authenticode-signed PE images, so `signature_verified`
    // is false unless an external verifier has attested the payload. Fail closed under enforcing
    // or enabled Secure Boot without a valid pinned SHA-256 digest.
    let signature_verified = false;
    if !multiboot2_secure_boot_allowed(
        sb_enforcing,
        sb_enabled,
        signature_verified,
        stamped_sha256.is_some(),
    ) {
        bail!(
            "refusing unverified Multiboot2 kernel under active Secure Boot \
             (enforcing={}, enabled={})",
            sb_enforcing,
            sb_enabled
        );
    }
    if configuration.require_verified_signature
        && stamped_sha256.is_none()
        && (sb_enforcing || sb_enabled)
    {
        bail!("Multiboot2 requires verified signature or pinned sha256 digest");
    }

    let kernel_path = context.stamp(&configuration.path);
    let kernel_bytes = read_payload(&context, "kernel", &kernel_path)?;
    if let Some(ref hex) = stamped_sha256 {
        let expected = eficore::uki_url::parse_sha256_hex(hex)
            .map_err(|err| anyhow::anyhow!("invalid Multiboot2 sha256 hex: {:?}", err))?;
        eficore::uki_url::verify_uki_sha256(&kernel_bytes, &expected)
            .map_err(|err| anyhow::anyhow!("Multiboot2 kernel sha256 mismatch: {:?}", err))?;
    }

    let header = parse_header(&kernel_bytes)
        .map_err(|err| anyhow::anyhow!("invalid Multiboot2 header: {:?}", err))?;
    if header.architecture != Architecture::I386 {
        bail!(
            "unsupported Multiboot2 architecture {:?}",
            header.architecture
        );
    }
    let Some(entry_u32) = header.entry_addr_efi64.or(header.entry_addr) else {
        bail!("Multiboot2 header is missing an entry address tag");
    };
    if entry_u32 == 0 {
        bail!("Multiboot2 entry address must be non-zero");
    }

    // Build and validate a checked ELF64 or address-tag segment loading plan before
    // measuring, staging boot-info, or exiting Boot Services.
    let segment_plan = if header.address.is_some() {
        plan_address_tag_load(&header, kernel_bytes.len())
            .map_err(|err| anyhow::anyhow!("invalid Multiboot2 address-tag plan: {:?}", err))?
    } else if kernel_bytes.starts_with(b"\x7fELF") {
        plan_elf64_load(&kernel_bytes, Some(entry_u32))
            .map_err(|err| anyhow::anyhow!("invalid Multiboot2 ELF64 segment plan: {:?}", err))?
    } else {
        bail!("Multiboot2 kernel lacks both an address tag and a valid ELF64 header");
    };

    let cmdline = combine_options(context.stamp_iter(configuration.cmdline.iter()));
    PlatformTpm::log_event(
        PlatformTpm::PCR_KERNEL_PARAMETERS,
        cmdline.as_bytes(),
        "philia093: multiboot2 cmdline",
    )
    .context("unable to measure Multiboot2 cmdline into PCR 12")?;
    PlatformTpm::log_event(
        PlatformTpm::PCR_KERNEL,
        &kernel_bytes,
        "philia093: multiboot2 kernel",
    )
    .context("unable to measure Multiboot2 kernel into PCR 11")?;

    let mut loaded_modules: Vec<(Vec<u8>, alloc::string::String)> = Vec::new();
    for module in &configuration.modules {
        let mod_path = context.stamp(&module.path);
        let mod_bytes = read_payload(&context, "module", &mod_path)?;
        let mod_cmd = module
            .cmdline
            .as_ref()
            .map(|c| context.stamp(c))
            .unwrap_or_default();
        PlatformTpm::log_event(
            PlatformTpm::PCR_INITRD,
            &mod_bytes,
            "philia093: multiboot2 module",
        )
        .context("unable to measure Multiboot2 module into PCR 9")?;
        loaded_modules.push((mod_bytes, mod_cmd));
    }

    let mut info_box = Box::new(AlignedBootInfo([0u8; MAX_BOOT_INFO_BYTES]));
    let info_len = {
        let mut writer = BootInfoWriter::new(&mut info_box.0)
            .map_err(|err| anyhow::anyhow!("unable to initialize Multiboot2 info: {:?}", err))?;
        writer
            .push_bootloader_name("PhiLia093")
            .map_err(|err| anyhow::anyhow!("unable to push bootloader name: {:?}", err))?;
        if !cmdline.is_empty() {
            writer
                .push_cmdline(&cmdline)
                .map_err(|err| anyhow::anyhow!("unable to push cmdline: {:?}", err))?;
        }
        for (mod_bytes, mod_cmd) in &loaded_modules {
            let start = mod_bytes.as_ptr() as usize;
            let end = start
                .checked_add(mod_bytes.len())
                .ok_or_else(|| anyhow::anyhow!("Multiboot2 module address overflow"))?;
            let start_u32 = u32::try_from(start)
                .map_err(|_| anyhow::anyhow!("Multiboot2 module exceeds 32-bit address space"))?;
            let end_u32 = u32::try_from(end)
                .map_err(|_| anyhow::anyhow!("Multiboot2 module exceeds 32-bit address space"))?;
            writer
                .push_module(start_u32, end_u32, mod_cmd)
                .map_err(|err| anyhow::anyhow!("unable to push Multiboot2 module: {:?}", err))?;
        }
        writer
            .finish()
            .map_err(|err| anyhow::anyhow!("unable to finalize Multiboot2 info: {:?}", err))?
    };

    let info_pa = info_box.0.as_ptr() as usize as u64;
    if info_len == 0 || (info_pa & 7) != 0 || info_pa > u64::from(u32::MAX) {
        bail!("Multiboot2 boot-info buffer is not 8-byte aligned within 32-bit range");
    }

    // Verify boot-info and all module buffers are 4 KiB page-disjoint from every planned segment.
    segment_plan
        .ensure_region_disjoint(info_pa, info_len as u64)
        .map_err(|err| {
            anyhow::anyhow!("Multiboot2 boot-info overlaps kernel segment: {:?}", err)
        })?;
    for (mod_bytes, _) in &loaded_modules {
        let mod_pa = mod_bytes.as_ptr() as usize as u64;
        segment_plan
            .ensure_region_disjoint(mod_pa, mod_bytes.len() as u64)
            .map_err(|err| {
                anyhow::anyhow!("Multiboot2 module overlaps kernel segment: {:?}", err)
            })?;
    }

    // Stage and BSS-zero every segment cleanly inside checked buffers before handover.
    let mut staged_segments: Vec<Vec<u8>> = Vec::with_capacity(segment_plan.count);
    for seg in segment_plan.active() {
        let mem_len = usize::try_from(seg.mem_size)
            .map_err(|_| anyhow::anyhow!("Multiboot2 segment size overflows usize"))?;
        let mut buf = vec![0u8; mem_len];
        copy_segment_checked(&kernel_bytes, seg, &mut buf)
            .map_err(|err| anyhow::anyhow!("Multiboot2 segment staging failed: {:?}", err))?;
        staged_segments.push(buf);
    }

    let Some(generation) = HANDOVER_LATCH.try_stage() else {
        bail!("Multiboot2 handover already in progress or exited");
    };

    // Every segment, module, boot-info page overlap, and BSS zero-fill has been validated and
    // staged in safe memory. Final physical-address placement into fixed identity-mapped RAM
    // requires an unsafe allocator/copy helper outside `#![forbid(unsafe_code)]`; fail closed
    // before `before_handoff` / `ExitBootServices` so control never enters uninitialized memory.
    let _ = (entry_u32, staged_segments);
    let _ = HANDOVER_LATCH.try_abort(generation);
    let _ = HANDOVER_LATCH.try_reset_after_abort(generation);
    drop(info_box);
    drop(loaded_modules);
    drop(kernel_bytes);
    bail!(
        "Multiboot2 segments validated and staged ({} segments), but fixed physical placement \
         is not yet wired in eficore-abi; refusing handover before ExitBootServices",
        segment_plan.count
    )
}

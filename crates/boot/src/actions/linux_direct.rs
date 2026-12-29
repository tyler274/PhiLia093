//! Runtime UEFI stubless `linux-direct` boot action (`DAB-1098`).
//!
//! Enforces fail-closed Secure Boot policy, validates optional pinned SHA-256
//! digests, parses `x86_64` `bzImage` or `aarch64` `Image` headers via
//! `crate::linux_direct`, validates non-overlapping physical handoff plans,
//! measures kernel/initrd/cmdline/DTB into TPM PCRs 11/9/12, and fails closed
//! before `before_handoff` / `ExitBootServices` until physical segment
//! relocation is implemented.

use crate::context::SproutContext;
use crate::linux_direct::PhysicalSpan;
#[cfg(target_arch = "aarch64")]
use crate::linux_direct::{
    build_arm64_boot_plan, parse_arm64_image, stage_arm64_image_checked,
    validate_spans_page_disjoint,
};
#[cfg(target_arch = "x86_64")]
use crate::linux_direct::{
    build_x86_boot_plan, parse_x86_bzimage, stage_x86_bzimage_checked, validate_spans_page_disjoint,
};
use alloc::format;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use anyhow::{Context, Result, bail};
use eficore::platform::tpm::PlatformTpm;
use eficore::secure::SecureBoot;
use philia093_config::actions::linux_direct::{
    LinuxDirectConfiguration, LinuxDirectHandoverLatch, is_valid_linux_direct_path,
    is_valid_linux_direct_sha256_hex, linux_direct_secure_boot_allowed,
};
use philia093_parsing::{combine_options, empty_is_none};

/// Default preferred physical base for `aarch64` `Image` planning validation (`1 GiB`).
#[cfg(target_arch = "aarch64")]
const DEFAULT_ARM64_LOAD_BASE: u64 = 0x4000_0000;

/// Single-exit process-wide latch preventing concurrent or repeated direct Linux handovers.
static HANDOVER_LATCH: LinuxDirectHandoverLatch = LinuxDirectHandoverLatch::new();

fn read_payload(context: &Rc<SproutContext>, what: &str, path: &str) -> Result<Vec<u8>> {
    if !is_valid_linux_direct_path(path) {
        bail!("invalid Linux direct {} path '{}'", what, path);
    }
    if let Some(uri) = eficore::zfs::ZfsUri::parse(path) {
        let uri = uri.with_context(|| format!("invalid ZFS {} path", what))?;
        return eficore::zfs::read_file(&uri)
            .with_context(|| format!("unable to read {} from ZFS", what));
    }
    eficore::path::read_file_contents(Some(context.root().loaded_image_path()?), path)
        .with_context(|| format!("unable to read {} file '{}'", what, path))
}

/// Executes the `linux-direct` action inside `context`.
pub fn linux_direct(
    context: Rc<SproutContext>,
    configuration: &LinuxDirectConfiguration,
) -> Result<()> {
    let sb_enforcing = SecureBoot::enforcing().unwrap_or(true);
    let sb_enabled = SecureBoot::enabled().unwrap_or(true);

    let stamped_sha256 = empty_is_none(configuration.sha256.as_ref().map(|s| context.stamp(s)));
    if let Some(ref hex) = stamped_sha256
        && !is_valid_linux_direct_sha256_hex(hex)
    {
        bail!("invalid Linux direct sha256 digest format");
    }

    // Raw stubless kernel images are not UEFI Authenticode-signed PE executables, so
    // `signature_verified` stays false until an external detached-signature verifier is wired.
    let signature_verified = false;
    if !linux_direct_secure_boot_allowed(
        sb_enforcing,
        sb_enabled,
        signature_verified,
        stamped_sha256.is_some(),
    ) {
        bail!(
            "refusing unverified Linux direct kernel under active Secure Boot \
             (enforcing={}, enabled={})",
            sb_enforcing,
            sb_enabled
        );
    }
    if configuration.require_verified_signature
        && stamped_sha256.is_none()
        && (sb_enforcing || sb_enabled)
    {
        bail!("Linux direct requires verified signature or pinned sha256 digest");
    }

    let kernel_path = context.stamp(&configuration.kernel);
    let kernel_bytes = read_payload(&context, "kernel", &kernel_path)?;
    if let Some(ref hex) = stamped_sha256 {
        let expected = eficore::uki_url::parse_sha256_hex(hex)
            .map_err(|err| anyhow::anyhow!("invalid Linux direct sha256 hex: {:?}", err))?;
        eficore::uki_url::verify_uki_sha256(&kernel_bytes, &expected)
            .map_err(|err| anyhow::anyhow!("Linux direct kernel sha256 mismatch: {:?}", err))?;
    }

    let cmdline = combine_options(context.stamp_iter(configuration.cmdline.iter()));
    let cmdline_len = cmdline
        .len()
        .checked_add(1)
        .and_then(|v| u64::try_from(v).ok())
        .ok_or_else(|| anyhow::anyhow!("Linux direct cmdline length overflow"))?;

    let initrd_bytes = if let Some(ref raw_initrd) = configuration.initrd {
        let initrd_path = context.stamp(raw_initrd);
        Some(read_payload(&context, "initrd", &initrd_path)?)
    } else {
        None
    };

    let dtb_bytes = if let Some(ref raw_dtb) = configuration.dtb {
        let dtb_path = context.stamp(raw_dtb);
        Some(read_payload(&context, "dtb", &dtb_path)?)
    } else {
        None
    };

    let initrd_span = match initrd_bytes.as_ref() {
        Some(buf) if !buf.is_empty() => Some(
            PhysicalSpan::from_start_len(
                buf.as_ptr() as usize as u64,
                u64::try_from(buf.len())
                    .map_err(|_| anyhow::anyhow!("Linux direct initrd length overflow"))?,
            )
            .map_err(|err| anyhow::anyhow!("invalid Linux direct initrd span: {:?}", err))?,
        ),
        _ => None,
    };
    let cmdline_span = PhysicalSpan::from_start_len(cmdline.as_ptr() as usize as u64, cmdline_len)
        .map_err(|err| anyhow::anyhow!("invalid Linux direct cmdline span: {:?}", err))?;

    #[cfg(target_arch = "x86_64")]
    let (plan, staged_bytes) = {
        let header = parse_x86_bzimage(&kernel_bytes)
            .map_err(|err| anyhow::anyhow!("invalid Linux direct kernel header: {:?}", err))?;
        let load_addr = configuration.load_address.unwrap_or(header.pref_address);
        let plan = build_x86_boot_plan(&header, load_addr, initrd_span, Some(cmdline_span))
            .map_err(|err| anyhow::anyhow!("invalid Linux direct x86_64 boot plan: {:?}", err))?;
        let stage_len = usize::try_from(header.init_size)
            .map_err(|_| anyhow::anyhow!("Linux direct x86_64 init_size overflows usize"))?;
        let mut buf = vec![0u8; stage_len];
        let copied = stage_x86_bzimage_checked(&kernel_bytes, &header, &mut buf)
            .map_err(|err| anyhow::anyhow!("Linux direct x86_64 staging failed: {:?}", err))?;
        buf.truncate(copied);
        (plan, buf)
    };

    #[cfg(target_arch = "riscv64")]
    bail!(
        "stubless linux-direct relocation is not yet enabled on riscv64; \
         use UEFI PE/COFF or OpenSBI handoff"
    );

    #[cfg(target_arch = "aarch64")]
    let (plan, staged_bytes) = {
        let header = parse_arm64_image(&kernel_bytes)
            .map_err(|err| anyhow::anyhow!("invalid Linux direct kernel header: {:?}", err))?;
        let load_base = configuration
            .load_address
            .unwrap_or(DEFAULT_ARM64_LOAD_BASE);
        let plan = build_arm64_boot_plan(&header, load_base, initrd_span, Some(cmdline_span))
            .map_err(|err| anyhow::anyhow!("invalid Linux direct aarch64 boot plan: {:?}", err))?;
        let stage_len = usize::try_from(header.image_size)
            .map_err(|_| anyhow::anyhow!("Linux direct aarch64 image_size overflows usize"))?;
        let mut buf = vec![0u8; stage_len];
        let copied = stage_arm64_image_checked(&kernel_bytes, &header, &mut buf)
            .map_err(|err| anyhow::anyhow!("Linux direct aarch64 staging failed: {:?}", err))?;
        buf.truncate(copied);
        (plan, buf)
    };

    let mut page_spans = vec![plan.kernel, cmdline_span];
    if let Some(span) = initrd_span {
        page_spans.push(span);
    }
    if let Some(ref dtb) = dtb_bytes
        && !dtb.is_empty()
    {
        page_spans.push(
            PhysicalSpan::from_start_len(
                dtb.as_ptr() as usize as u64,
                u64::try_from(dtb.len())
                    .map_err(|_| anyhow::anyhow!("Linux direct DTB length overflow"))?,
            )
            .map_err(|err| anyhow::anyhow!("invalid Linux direct DTB span: {:?}", err))?,
        );
    }
    validate_spans_page_disjoint(&page_spans).map_err(|err| {
        anyhow::anyhow!("Linux direct handoff spans share a 4 KiB page: {:?}", err)
    })?;

    PlatformTpm::log_event(
        PlatformTpm::PCR_KERNEL_PARAMETERS,
        cmdline.as_bytes(),
        "philia093: linux-direct cmdline",
    )
    .context("unable to measure Linux direct cmdline into PCR 12")?;
    PlatformTpm::log_event(
        PlatformTpm::PCR_KERNEL,
        &kernel_bytes,
        "philia093: linux-direct kernel",
    )
    .context("unable to measure Linux direct kernel into PCR 11")?;
    if let Some(ref initrd) = initrd_bytes {
        PlatformTpm::log_event(
            PlatformTpm::PCR_INITRD,
            initrd,
            "philia093: linux-direct initrd",
        )
        .context("unable to measure Linux direct initrd into PCR 9")?;
    }
    if let Some(ref dtb) = dtb_bytes {
        PlatformTpm::log_event(
            PlatformTpm::PCR_KERNEL_PARAMETERS,
            dtb,
            "philia093: linux-direct dtb",
        )
        .context("unable to measure Linux direct DTB into PCR 12")?;
    }

    let Some(generation) = HANDOVER_LATCH.try_stage() else {
        bail!("Linux direct handover already in progress or exited");
    };

    // Kernel payload and BSS tail have been validated, checked for 4 KiB page non-overlap across
    // `[kernel, initrd, cmdline, dtb]`, and staged inside safe memory. Final physical placement
    // and architecture trampoline (`boot_params` e820 / FDT fixup) remain outside
    // `#![forbid(unsafe_code)]`; fail closed prior to `before_handoff` / `ExitBootServices`.
    let staged_len = staged_bytes.len();
    let _ = (plan, staged_bytes);
    let _ = HANDOVER_LATCH.try_abort(generation);
    let _ = HANDOVER_LATCH.try_reset_after_abort(generation);
    drop(dtb_bytes);
    drop(initrd_bytes);
    drop(kernel_bytes);
    bail!(
        "Linux direct kernel validated and staged ({} bytes), but fixed physical placement \
         is not yet wired in eficore-abi; refusing handover before ExitBootServices",
        staged_len
    )
}

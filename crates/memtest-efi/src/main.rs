//! `philia093-memtest.efi`: pure-Rust UEFI memory test and boot-time hardware diagnostics.

#![no_std]
#![no_main]

extern crate alloc;

mod diag;
mod hw_probe;
mod uefi_mem;
mod ui;

use alloc::string::String;
use core::fmt::Write;
use diag::HardwareDiag;
use philia093_memtest_core::TestSuite;
use uefi::entry;
use uefi::proto::console::text::{Key, ScanCode};
use uefi::proto::loaded_image::LoadedImage;
use uefi::runtime::ResetType;
use uefi_raw::Status;

#[global_allocator]
static ALLOCATOR: uefi::allocator::Allocator = uefi::allocator::Allocator;

#[derive(Clone, Copy, Debug)]
struct RunOptions {
    suite: TestSuite,
    auto_exit: bool,
    max_total_bytes: Option<u64>,
    seed: u64,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            suite: TestSuite::Standard,
            auto_exit: false,
            max_total_bytes: Some(16 * 1024 * 1024),
            seed: 0x5048_494C_4941_0931,
        }
    }
}

fn parse_load_options() -> RunOptions {
    let mut opts = RunOptions::default();
    let Ok(image) = uefi::boot::open_protocol_exclusive::<LoadedImage>(uefi::boot::image_handle())
    else {
        return opts;
    };
    let Ok(raw) = image.load_options_as_cstr16() else {
        return opts;
    };
    let mut s = String::new();
    let _ = write!(&mut s, "{raw}");

    for token in s.split_whitespace() {
        if token.eq_ignore_ascii_case("--fast") {
            opts.suite = TestSuite::FastSmoke;
            if opts.max_total_bytes == Some(16 * 1024 * 1024) {
                opts.max_total_bytes = Some(512 * 1024);
            }
        } else if token.eq_ignore_ascii_case("--extended") {
            opts.suite = TestSuite::Extended;
        } else if token.eq_ignore_ascii_case("--auto-exit")
            || token.eq_ignore_ascii_case("--return-on-done")
        {
            opts.auto_exit = true;
        } else if let Some(val) = token.strip_prefix("--max-kib=") {
            if let Ok(kib) = val.parse::<u64>() {
                opts.max_total_bytes = Some(kib.saturating_mul(1024));
            }
        } else if let Some(val) = token.strip_prefix("--max-mib=") {
            if let Ok(mib) = val.parse::<u64>() {
                opts.max_total_bytes = Some(mib.saturating_mul(1024 * 1024));
            }
        } else if let Some(val) = token.strip_prefix("--seed=") {
            let trimmed = val.strip_prefix("0x").unwrap_or(val);
            if let Ok(seed) = u64::from_str_radix(trimmed, 16) {
                opts.seed = seed;
            }
        }
    }
    opts
}

fn conout_line(msg: &str) {
    uefi::system::with_stdout(|out| {
        let _ = writeln!(out, "{msg}");
    });
}

fn run_once(opts: RunOptions, ui: &mut Option<ui::DiagUi>) -> uefi_mem::ExecutionSummary {
    let mut line = String::new();
    let _ = write!(
        &mut line,
        "MEMTEST_START arch={} suite={} max_bytes={}",
        if cfg!(target_arch = "x86_64") {
            "x86_64"
        } else {
            "aarch64"
        },
        opts.suite.as_str(),
        opts.max_total_bytes.unwrap_or(0)
    );
    conout_line(&line);

    let cpu = hw_probe::probe_cpu();
    let smbios = hw_probe::probe_smbios();
    let acpi = hw_probe::probe_acpi();
    let pcie = hw_probe::probe_pcie();
    let (plan, memmap, exclusion_count) = uefi_mem::build_safe_plan(opts.max_total_bytes);

    let diag = HardwareDiag {
        cpu,
        memmap,
        smbios,
        acpi,
        pcie,
    };

    line.clear();
    let _ = write!(
        &mut line,
        "MEMTEST_DIAG cpu=\"{}\" vendor={} l1d={}K l1i={}K l2={}K l3={}K line={}B hv={} mce={} mca={} mca_banks={} mca_status={} smbios={}.{} dimms={}/{} ({}MiB/{}MTs) acpi_tables={} [{}] pcie_devs={} nvme={}",
        diag.cpu.brand,
        diag.cpu.vendor,
        diag.cpu.l1d_kib,
        diag.cpu.l1i_kib,
        diag.cpu.l2_kib,
        diag.cpu.l3_kib,
        diag.cpu.cache_line_bytes,
        diag.cpu.hypervisor,
        diag.cpu.mce_supported,
        diag.cpu.mca_supported,
        diag.cpu.mca_banks.unwrap_or(0),
        diag.cpu.mca_status,
        if diag.smbios.present {
            diag.smbios.major
        } else {
            0
        },
        if diag.smbios.present {
            diag.smbios.minor
        } else {
            0
        },
        diag.smbios.populated_slots,
        diag.smbios.total_slots,
        diag.smbios.total_mib,
        diag.smbios.max_speed_mts,
        diag.acpi.table_count,
        diag.acpi.format_flags(),
        diag.pcie.device_count,
        diag.pcie.nvme_count
    );
    conout_line(&line);

    line.clear();
    let _ = write!(
        &mut line,
        "MEMTEST_PLAN descriptors={} exclusions={} spans={} total_bytes={} excluded_bytes={} conv_bytes={}",
        diag.memmap.descriptors,
        exclusion_count,
        plan.span_count(),
        plan.total_planned_bytes(),
        plan.excluded_bytes(),
        diag.memmap.conventional_bytes
    );
    conout_line(&line);

    if let Some(surface) = ui.as_mut() {
        surface.render_progress(&diag, opts.suite, 0, opts.suite.tests().len(), None);
    }

    let summary = uefi_mem::execute_plan(&plan, opts.suite, opts.seed, |done, total, res| {
        if let Some(surface) = ui.as_mut() {
            surface.render_progress(&diag, opts.suite, done, total, Some(res));
        }
    });

    for res in &summary.per_test {
        line.clear();
        let _ = write!(
            &mut line,
            "MEMTEST_TEST name={} status={} bytes={} errors={}",
            res.test.as_str(),
            if res.passed() { "PASS" } else { "FAIL" },
            res.bytes_tested,
            res.errors
        );
        conout_line(&line);
    }

    line.clear();
    if summary.errors.is_empty() && summary.spans_tested > 0 {
        let _ = write!(
            &mut line,
            "MEMTEST_PASS_OK arch={} suite={} spans={} skipped={} bytes_tested={} errors=0",
            diag.cpu.arch,
            opts.suite.as_str(),
            summary.spans_tested,
            summary.spans_skipped,
            summary.bytes_tested
        );
    } else {
        let _ = write!(
            &mut line,
            "MEMTEST_FAIL arch={} suite={} spans={} skipped={} bytes_tested={} errors={}",
            diag.cpu.arch,
            opts.suite.as_str(),
            summary.spans_tested,
            summary.spans_skipped,
            summary.bytes_tested,
            summary.errors.total_errors()
        );
    }
    conout_line(&line);

    if let Some(surface) = ui.as_mut() {
        surface.render_summary(&diag, opts.suite, &summary);
    }

    summary
}

#[entry]
fn efi_main() -> Status {
    if uefi::helpers::init().is_err() {
        return Status::ABORTED;
    }

    let mut opts = parse_load_options();
    let mut ui = ui::DiagUi::open();

    let mut last = run_once(opts, &mut ui);
    if opts.auto_exit {
        return if last.errors.is_empty() && last.spans_tested > 0 {
            Status::SUCCESS
        } else {
            Status::DEVICE_ERROR
        };
    }

    // Interactive wait loop: Enter/Esc returns cleanly to PhiLia093, S runs Extended stress,
    // R reboots, P powers off.
    loop {
        let maybe_key = uefi::system::with_stdin(|stdin| stdin.read_key().ok().flatten());
        match maybe_key {
            Some(Key::Special(ScanCode::ESCAPE)) => return Status::SUCCESS,
            Some(Key::Printable(c)) => match char::from(c) {
                '\r' | '\n' => return Status::SUCCESS,
                'r' | 'R' => {
                    uefi::runtime::reset(ResetType::COLD, Status::SUCCESS, None);
                }
                'p' | 'P' => {
                    uefi::runtime::reset(ResetType::SHUTDOWN, Status::SUCCESS, None);
                }
                's' | 'S' => {
                    opts.suite = TestSuite::Extended;
                    last = run_once(opts, &mut ui);
                }
                _ => {}
            },
            _ => {
                uefi::boot::stall(core::time::Duration::from_millis(50));
            }
        }
        let _ = &last;
    }
}

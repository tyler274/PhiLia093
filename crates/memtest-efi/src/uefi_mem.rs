//! Safe UEFI memory-map translation, exclusion collection, and guarded span execution.

use crate::diag::MemMapSummary;
use crate::hw_probe::{VolatileMemoryBus, current_stack_ptr};
use alloc::vec::Vec;
use philia093_memtest_core::{
    DEFAULT_LOW_FLOOR, DEFAULT_MARGIN_BYTES, ErrorLog, ExclusionReason, ExclusionSpan, MemoryPlan,
    MemoryRegionDesc, MemoryRegionKind, PAGE_SIZE, PlannerConfig, TestResult, TestSuite,
    plan_test_spans, run_single_test,
};
use uefi::boot::{AllocateType, MemoryType};
use uefi::mem::memory_map::MemoryMap;
use uefi::proto::console::gop::GraphicsOutput;
use uefi::proto::loaded_image::LoadedImage;

/// Maximum disjoint spans tested in one run.
pub const MAX_PLAN_SPANS: usize = 32;

/// Maps UEFI `MemoryType` into `memtest-core`'s abstract `MemoryRegionKind`.
#[must_use]
pub const fn classify_memory_type(ty: MemoryType) -> MemoryRegionKind {
    match ty {
        MemoryType::CONVENTIONAL => MemoryRegionKind::Conventional,
        MemoryType::LOADER_CODE | MemoryType::LOADER_DATA => MemoryRegionKind::Loader,
        MemoryType::BOOT_SERVICES_CODE | MemoryType::BOOT_SERVICES_DATA => {
            MemoryRegionKind::BootServices
        }
        MemoryType::RUNTIME_SERVICES_CODE | MemoryType::RUNTIME_SERVICES_DATA => {
            MemoryRegionKind::RuntimeServices
        }
        MemoryType::ACPI_RECLAIM | MemoryType::ACPI_NON_VOLATILE => MemoryRegionKind::Acpi,
        MemoryType::MMIO | MemoryType::MMIO_PORT_SPACE => MemoryRegionKind::Mmio,
        _ => MemoryRegionKind::Reserved,
    }
}

/// Captures a snapshot of the UEFI memory map, builds summary stats, and computes safe test spans.
pub fn build_safe_plan(
    max_total_bytes: Option<u64>,
) -> (MemoryPlan<MAX_PLAN_SPANS>, MemMapSummary, usize) {
    let mut summary = MemMapSummary::default();
    let mut descs: Vec<MemoryRegionDesc> = Vec::new();
    let mut exclusions: Vec<ExclusionSpan> = Vec::new();

    // Exclude our own loaded image.
    if let Ok(image) =
        uefi::boot::open_protocol_exclusive::<LoadedImage>(uefi::boot::image_handle())
    {
        let (ptr, size) = image.info();
        let start = ptr as usize as u64;
        let end = start.saturating_add(size);
        exclusions.push(ExclusionSpan {
            start,
            end,
            reason: ExclusionReason::SelfImage,
        });
    }

    // Exclude a generous band around the live stack pointer.
    let sp = current_stack_ptr();
    exclusions.push(ExclusionSpan {
        start: sp.saturating_sub(256 * 1024),
        end: sp.saturating_add(64 * 1024),
        reason: ExclusionReason::Stack,
    });

    // Exclude linear GOP framebuffer if exposed by firmware.
    if let Ok(gop_handle) = uefi::boot::get_handle_for_protocol::<GraphicsOutput>()
        && let Ok(mut gop) = uefi::boot::open_protocol_exclusive::<GraphicsOutput>(gop_handle)
    {
        let mut fb = gop.frame_buffer();
        let fb_start = fb.as_mut_ptr() as usize as u64;
        let fb_size = fb.size() as u64;
        if fb_start != 0 && fb_size > 0 {
            exclusions.push(ExclusionSpan {
                start: fb_start,
                end: fb_start.saturating_add(fb_size),
                reason: ExclusionReason::Framebuffer,
            });
        }
    }

    if let Ok(map) = uefi::boot::memory_map(MemoryType::LOADER_DATA) {
        for entry in map.entries() {
            let kind = classify_memory_type(entry.ty);
            let bytes = entry.page_count.saturating_mul(PAGE_SIZE);
            summary.record(kind, bytes);
            descs.push(MemoryRegionDesc {
                kind,
                phys_start: entry.phys_start,
                page_count: entry.page_count,
            });
        }
    }

    let cfg = PlannerConfig {
        alignment: PAGE_SIZE,
        safety_margin: DEFAULT_MARGIN_BYTES,
        low_floor: DEFAULT_LOW_FLOOR,
        high_ceiling: u64::MAX,
        max_total_bytes,
    };

    let exclusion_count = exclusions.len();
    let plan = plan_test_spans::<MAX_PLAN_SPANS>(&descs, &exclusions, cfg);
    (plan, summary, exclusion_count)
}

/// RAII guard that reserves a specific physical span via `AllocatePages(Address)` and releases
/// it immediately on drop so UEFI never reuses tested RAM underneath us.
struct ReservedSpan {
    ptr: core::ptr::NonNull<u8>,
    pages: usize,
    phys_start: u64,
}

impl ReservedSpan {
    fn try_reserve(phys_start: u64, page_count: u64) -> Option<Self> {
        let pages = usize::try_from(page_count).ok()?;
        if pages == 0 {
            return None;
        }
        let ptr = uefi::boot::allocate_pages(
            AllocateType::Address(phys_start),
            MemoryType::LOADER_DATA,
            pages,
        )
        .ok()?;
        Some(Self {
            ptr,
            pages,
            phys_start,
        })
    }
}

impl Drop for ReservedSpan {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.pages` originated directly from a successful
        // `uefi::boot::allocate_pages` call with matching page count.
        let _ = unsafe { uefi::boot::free_pages(self.ptr, self.pages) };
    }
}

/// Result summary for running a test suite across all reservable planned spans.
pub struct ExecutionSummary {
    /// Number of spans successfully reserved and tested.
    pub spans_tested: usize,
    /// Number of spans skipped because firmware claimed them after snapshot.
    pub spans_skipped: usize,
    /// Total bytes actually tested.
    pub bytes_tested: u64,
    /// Bounded diagnostic error log.
    pub errors: ErrorLog,
    /// Per-test aggregate results matching `suite.tests()` ordering.
    pub per_test: Vec<TestResult>,
}

/// Reserves each planned span in `EfiConventionalMemory` and runs `suite` across it.
pub fn execute_plan<P>(
    plan: &MemoryPlan<MAX_PLAN_SPANS>,
    suite: TestSuite,
    seed: u64,
    mut on_test_done: P,
) -> ExecutionSummary
where
    P: FnMut(usize, usize, TestResult),
{
    let tests = suite.tests();
    let mut per_test: Vec<TestResult> = tests
        .iter()
        .map(|&test| TestResult {
            test,
            bytes_tested: 0,
            errors: 0,
        })
        .collect();
    let mut errors = ErrorLog::new();
    let mut spans_tested = 0usize;
    let mut spans_skipped = 0usize;
    let mut bytes_tested = 0u64;

    // Limit individual reservation chunks to 256 KiB in FastSmoke or 1 MiB otherwise for smooth
    // UI progress updates and low peak reservation pressure.
    let chunk_max_bytes: u64 = match suite {
        TestSuite::FastSmoke => 256 * 1024,
        TestSuite::Standard | TestSuite::Extended => 1024 * 1024,
    };

    for span in plan.spans() {
        let mut cursor = span.start;
        while cursor < span.end {
            let remaining = span.end - cursor;
            let chunk_bytes = remaining.min(chunk_max_bytes);
            let chunk_pages = chunk_bytes / PAGE_SIZE;
            if chunk_pages == 0 {
                break;
            }
            let Some(reserved) = ReservedSpan::try_reserve(cursor, chunk_pages) else {
                spans_skipped = spans_skipped.saturating_add(1);
                cursor = cursor.saturating_add(chunk_pages * PAGE_SIZE);
                continue;
            };

            let len_words = ((chunk_pages * PAGE_SIZE) / 8) as usize;
            // SAFETY: `reserved` exclusively owns `chunk_pages * PAGE_SIZE` bytes of
            // identity-mapped `EfiConventionalMemory` allocated via `AllocatePages(Address)`.
            let mut bus = unsafe { VolatileMemoryBus::new(reserved.phys_start, len_words) };

            for (idx, &test) in tests.iter().enumerate() {
                let res = run_single_test(&mut bus, test, suite, seed, &mut errors, &mut |ms| {
                    let micros =
                        usize::try_from(u64::from(ms).saturating_mul(1_000)).unwrap_or(1_000);
                    uefi::boot::stall(core::time::Duration::from_micros(micros as u64));
                });
                per_test[idx].bytes_tested =
                    per_test[idx].bytes_tested.saturating_add(res.bytes_tested);
                per_test[idx].errors = per_test[idx].errors.saturating_add(res.errors);
                on_test_done(idx + 1, tests.len(), per_test[idx]);
            }

            spans_tested = spans_tested.saturating_add(1);
            bytes_tested = bytes_tested.saturating_add(chunk_pages * PAGE_SIZE);
            drop(reserved);
            cursor = cursor.saturating_add(chunk_pages * PAGE_SIZE);
        }
    }

    ExecutionSummary {
        spans_tested,
        spans_skipped,
        bytes_tested,
        errors,
        per_test,
    }
}

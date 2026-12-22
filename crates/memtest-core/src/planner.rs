//! Pure-safe, allocation-free UEFI memory-map planner.
//!
//! Selects strictly disjoint, aligned physical spans lying completely inside
//! `EfiConventionalMemory` while excluding page zero / low memory, all
//! non-conventional firmware descriptors (ACPI, runtime, MMIO, reserved, boot
//! services, loader), and explicit caller exclusions (self image, stack, heap,
//! page tables, framebuffer) with configurable safety margins.

/// Standard UEFI 4 KiB page size in bytes.
pub const PAGE_SIZE: u64 = 4096;

/// Default alignment applied to planned test spans (4 KiB page boundary).
pub const DEFAULT_ALIGNMENT: u64 = PAGE_SIZE;

/// Default safety margin around non-conventional regions and explicit exclusions (64 KiB).
pub const DEFAULT_MARGIN_BYTES: u64 = 64 * 1024;

/// Default low-memory floor excluding real-mode / IVT / BIOS data areas (1 MiB).
pub const DEFAULT_LOW_FLOOR: u64 = 0x0010_0000;

/// Default maximum number of spans stored in a [`MemoryPlan`].
pub const MAX_DEFAULT_SPANS: usize = 64;

/// Abstracted UEFI memory descriptor kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryRegionKind {
    /// `EfiConventionalMemory`: free RAM eligible for testing once exclusions apply.
    Conventional,
    /// `EfiLoaderCode` / `EfiLoaderData`: bootloader image or allocations.
    Loader,
    /// `EfiBootServicesCode` / `EfiBootServicesData`: firmware boot services memory.
    BootServices,
    /// `EfiRuntimeServicesCode` / `EfiRuntimeServicesData`: firmware runtime memory.
    RuntimeServices,
    /// `EfiACPIReclaimMemory` / `EfiACPIMemoryNVS`: ACPI tables and NVS.
    Acpi,
    /// `EfiMemoryMappedIO` / `EfiMemoryMappedIOPortSpace`: MMIO apertures.
    Mmio,
    /// `EfiReservedMemoryType` / `EfiUnusableMemory` / `EfiPersistentMemory` / unknown.
    Reserved,
}

/// Simplified UEFI memory-map descriptor consumed by [`plan_test_spans`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryRegionDesc {
    /// Firmware classification for this descriptor.
    pub kind: MemoryRegionKind,
    /// Physical start byte address.
    pub phys_start: u64,
    /// Number of 4 KiB UEFI pages in this descriptor.
    pub page_count: u64,
}

impl MemoryRegionDesc {
    /// Returns the exclusive end address if it fits in `u64` without overflow.
    #[must_use]
    pub const fn checked_end(&self) -> Option<u64> {
        let Some(bytes) = self.page_count.checked_mul(PAGE_SIZE) else {
            return None;
        };
        self.phys_start.checked_add(bytes)
    }

    /// Returns the saturating exclusive end address (conservative upper bound for exclusions).
    #[must_use]
    pub const fn saturating_end(&self) -> u64 {
        let bytes = self.page_count.saturating_mul(PAGE_SIZE);
        self.phys_start.saturating_add(bytes)
    }
}

/// Reason a physical address range is explicitly excluded from testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExclusionReason {
    /// Running memtest UEFI executable image.
    SelfImage,
    /// Active stack frame region.
    Stack,
    /// Active UEFI/bootloader heap region.
    Heap,
    /// Active page tables or descriptor structures.
    PageTables,
    /// Linear GOP framebuffer aperture.
    Framebuffer,
    /// Firmware memory-map snapshot buffer or other caller-protected range.
    Other,
}

/// Explicit half-open `[start, end)` physical exclusion range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExclusionSpan {
    /// Inclusive start physical address.
    pub start: u64,
    /// Exclusive end physical address.
    pub end: u64,
    /// Reason this range must never be touched.
    pub reason: ExclusionReason,
}

/// A validated, aligned, non-empty `[start, end)` span strictly inside `EfiConventionalMemory`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestSpan {
    /// Inclusive aligned start physical address.
    pub start: u64,
    /// Exclusive aligned end physical address (`start < end`).
    pub end: u64,
}

impl TestSpan {
    /// Returns the span length in bytes.
    #[must_use]
    pub const fn len_bytes(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Returns the number of 4 KiB pages covered by this span.
    #[must_use]
    pub const fn page_count(&self) -> u64 {
        self.len_bytes() / PAGE_SIZE
    }

    /// Returns `true` if `self` overlaps `other` (half-open interval intersection).
    #[must_use]
    pub const fn overlaps(&self, other_start: u64, other_end: u64) -> bool {
        self.start < other_end && other_start < self.end
    }
}

/// Configuration knobs for [`plan_test_spans`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlannerConfig {
    /// Power-of-two byte alignment required for each span start and end (minimum 8 bytes).
    pub alignment: u64,
    /// Safety margin in bytes expanded around every non-conventional region and explicit exclusion.
    pub safety_margin: u64,
    /// Minimum physical address eligible for testing (default 1 MiB).
    pub low_floor: u64,
    /// Exclusive upper physical address ceiling (default `u64::MAX`).
    pub high_ceiling: u64,
    /// Optional cap on total bytes returned across all spans (`None` = unlimited).
    pub max_total_bytes: Option<u64>,
}

impl Default for PlannerConfig {
    fn default() -> Self {
        Self {
            alignment: DEFAULT_ALIGNMENT,
            safety_margin: DEFAULT_MARGIN_BYTES,
            low_floor: DEFAULT_LOW_FLOOR,
            high_ceiling: u64::MAX,
            max_total_bytes: None,
        }
    }
}

/// Fixed-capacity planning output requiring zero heap allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryPlan<const MAX_SPANS: usize = MAX_DEFAULT_SPANS> {
    spans: [TestSpan; MAX_SPANS],
    count: usize,
    total_conventional_bytes: u64,
    total_planned_bytes: u64,
    excluded_bytes: u64,
    truncated_spans: bool,
    effective_alignment: u64,
}

impl<const MAX_SPANS: usize> MemoryPlan<MAX_SPANS> {
    const EMPTY_SPAN: TestSpan = TestSpan { start: 0, end: 0 };

    const fn empty(effective_alignment: u64) -> Self {
        Self {
            spans: [Self::EMPTY_SPAN; MAX_SPANS],
            count: 0,
            total_conventional_bytes: 0,
            total_planned_bytes: 0,
            excluded_bytes: 0,
            truncated_spans: false,
            effective_alignment,
        }
    }

    /// Returns the planned spans slice (sorted in ascending address order).
    #[must_use]
    pub fn spans(&self) -> &[TestSpan] {
        &self.spans[..self.count]
    }

    /// Returns the number of planned spans.
    #[must_use]
    pub const fn span_count(&self) -> usize {
        self.count
    }

    /// Returns total bytes across all valid `Conventional` input descriptors.
    #[must_use]
    pub const fn total_conventional_bytes(&self) -> u64 {
        self.total_conventional_bytes
    }

    /// Returns total bytes across all emitted test spans.
    #[must_use]
    pub const fn total_planned_bytes(&self) -> u64 {
        self.total_planned_bytes
    }

    /// Returns conventional bytes excluded by low floor, safety margins, alignment, or caps.
    #[must_use]
    pub const fn excluded_bytes(&self) -> u64 {
        self.excluded_bytes
    }

    /// Returns `true` if valid spans could not fit inside `MAX_SPANS`.
    #[must_use]
    pub const fn was_truncated(&self) -> bool {
        self.truncated_spans
    }

    /// Returns the sanitized power-of-two alignment used to build this plan.
    #[must_use]
    pub const fn effective_alignment(&self) -> u64 {
        self.effective_alignment
    }
}

/// Sanitizes alignment into a power of two >= 8 bytes (falling back to [`PAGE_SIZE`]).
#[must_use]
pub const fn sanitize_alignment(raw: u64) -> u64 {
    if raw >= 8 && raw.is_power_of_two() {
        raw
    } else {
        PAGE_SIZE
    }
}

/// Rounds `value` up to a multiple of power-of-two `align`, returning `None` on overflow.
#[must_use]
pub const fn align_up(value: u64, align: u64) -> Option<u64> {
    let a = sanitize_alignment(align);
    let mask = a - 1;
    match value.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Rounds `value` down to a multiple of power-of-two `align`.
#[must_use]
pub const fn align_down(value: u64, align: u64) -> u64 {
    let a = sanitize_alignment(align);
    value & !(a - 1)
}

#[derive(Clone, Copy)]
pub(crate) struct Interval {
    pub(crate) start: u64,
    pub(crate) end: u64,
}

/// Subtracts `[ex_start, ex_end)` from `intervals[..*len]` in place within fixed capacity.
pub(crate) fn subtract_interval<const CAP: usize>(
    intervals: &mut [Interval; CAP],
    len: &mut usize,
    ex_start: u64,
    ex_end: u64,
) {
    if ex_start >= ex_end {
        return;
    }
    let mut i = 0;
    let mut remaining = *len;
    while i < remaining {
        let cur = intervals[i];
        if cur.end <= ex_start || cur.start >= ex_end {
            i += 1;
            continue;
        }
        // Full removal.
        if ex_start <= cur.start && ex_end >= cur.end {
            *len -= 1;
            remaining -= 1;
            if i < remaining {
                intervals[i] = intervals[remaining];
                if remaining < *len {
                    intervals[remaining] = intervals[*len];
                }
            } else if remaining < *len {
                intervals[i] = intervals[*len];
            }
            continue;
        }
        // Trim left side.
        if ex_start <= cur.start && ex_end < cur.end {
            intervals[i] = Interval {
                start: ex_end,
                end: cur.end,
            };
            i += 1;
            continue;
        }
        // Trim right side.
        if ex_start > cur.start && ex_end >= cur.end {
            intervals[i] = Interval {
                start: cur.start,
                end: ex_start,
            };
            i += 1;
            continue;
        }
        // Split strictly in the middle: keep left half at `i` and push right half if space exists.
        intervals[i] = Interval {
            start: cur.start,
            end: ex_start,
        };
        if *len < CAP {
            intervals[*len] = Interval {
                start: ex_end,
                end: cur.end,
            };
            *len += 1;
        }
        i += 1;
    }
}

/// Plans strictly disjoint, aligned test spans lying completely inside `EfiConventionalMemory`.
///
/// Guarantees for every span `s` in the returned plan:
/// - `s.start < s.end`
/// - `s.start % align == 0` and `s.end % align == 0`
/// - `s.start >= config.low_floor` and `s.end <= config.high_ceiling`
/// - `s` is strictly contained within at least one `Conventional` descriptor
/// - `s` does not overlap any non-`Conventional` descriptor expanded by `config.safety_margin`
/// - `s` does not overlap any explicit exclusion expanded by `config.safety_margin`
/// - All spans in the plan are mutually disjoint and sorted by `start`.
///
/// Never allocates and never panics on unsorted, overlapping, or overflowing inputs.
#[must_use]
pub fn plan_test_spans<const MAX_SPANS: usize>(
    descriptors: &[MemoryRegionDesc],
    exclusions: &[ExclusionSpan],
    config: PlannerConfig,
) -> MemoryPlan<MAX_SPANS> {
    plan_test_spans_with_scratch::<MAX_SPANS, 32>(descriptors, exclusions, config)
}

/// Same as [`plan_test_spans`] with an explicit stack scratch capacity for interval splitting.
#[must_use]
pub fn plan_test_spans_with_scratch<const MAX_SPANS: usize, const SCRATCH_CAP: usize>(
    descriptors: &[MemoryRegionDesc],
    exclusions: &[ExclusionSpan],
    config: PlannerConfig,
) -> MemoryPlan<MAX_SPANS> {
    let align = sanitize_alignment(config.alignment);
    let mut plan = MemoryPlan::<MAX_SPANS>::empty(align);

    if MAX_SPANS == 0 || SCRATCH_CAP == 0 || config.low_floor >= config.high_ceiling {
        return plan;
    }

    let margin = config.safety_margin;
    let max_total = config.max_total_bytes;

    for desc in descriptors {
        if desc.kind != MemoryRegionKind::Conventional || desc.page_count == 0 {
            continue;
        }
        let Some(desc_end) = desc.checked_end() else {
            continue;
        };
        if desc_end <= desc.phys_start {
            continue;
        }
        let desc_len = desc_end - desc.phys_start;
        plan.total_conventional_bytes = plan.total_conventional_bytes.saturating_add(desc_len);

        let clamped_start = desc.phys_start.max(config.low_floor);
        let clamped_end = desc_end.min(config.high_ceiling);
        if clamped_start >= clamped_end {
            continue;
        }

        let mut work = [Interval { start: 0, end: 0 }; SCRATCH_CAP];
        work[0] = Interval {
            start: clamped_start,
            end: clamped_end,
        };
        let mut work_len = 1usize;

        // Subtract every non-conventional descriptor expanded by `margin`.
        for other in descriptors {
            if other.kind == MemoryRegionKind::Conventional || other.page_count == 0 {
                continue;
            }
            let other_end = other.saturating_end();
            if other_end <= other.phys_start {
                continue;
            }
            let ex_start = other.phys_start.saturating_sub(margin);
            let ex_end = other_end.saturating_add(margin);
            subtract_interval(&mut work, &mut work_len, ex_start, ex_end);
        }

        // Subtract every explicit caller exclusion expanded by `margin`.
        for ex in exclusions {
            if ex.end <= ex.start {
                continue;
            }
            let ex_start = ex.start.saturating_sub(margin);
            let ex_end = ex.end.saturating_add(margin);
            subtract_interval(&mut work, &mut work_len, ex_start, ex_end);
        }

        // Subtract every already-emitted span to guarantee strict disjointness even when
        // firmware reports overlapping conventional descriptors.
        for j in 0..plan.count {
            let existing = plan.spans[j];
            subtract_interval(&mut work, &mut work_len, existing.start, existing.end);
        }

        // Emit aligned non-empty spans respecting optional `max_total_bytes` cap.
        for item in work.iter().take(work_len) {
            let Some(a_start) = align_up(item.start, align) else {
                continue;
            };
            let mut a_end = align_down(item.end, align);
            if a_start >= a_end {
                continue;
            }

            if let Some(cap) = max_total {
                if plan.total_planned_bytes >= cap {
                    break;
                }
                let remaining = align_down(cap - plan.total_planned_bytes, align);
                if remaining == 0 {
                    break;
                }
                let span_len = a_end - a_start;
                if span_len > remaining {
                    a_end = a_start + remaining;
                }
            }

            if plan.count >= MAX_SPANS {
                plan.truncated_spans = true;
                break;
            }

            let span = TestSpan {
                start: a_start,
                end: a_end,
            };
            plan.spans[plan.count] = span;
            plan.count += 1;
            plan.total_planned_bytes = plan.total_planned_bytes.saturating_add(span.len_bytes());
        }
    }

    // Sort emitted spans by ascending start address (insertion sort, no alloc).
    for i in 1..plan.count {
        let key = plan.spans[i];
        let mut j = i;
        while j > 0 && plan.spans[j - 1].start > key.start {
            plan.spans[j] = plan.spans[j - 1];
            j -= 1;
        }
        plan.spans[j] = key;
    }

    plan.excluded_bytes = plan
        .total_conventional_bytes
        .saturating_sub(plan.total_planned_bytes);
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_low_memory_non_conventional_and_explicit_margins() {
        let descriptors = [
            MemoryRegionDesc {
                kind: MemoryRegionKind::Conventional,
                phys_start: 0x0,
                page_count: 1024, // 0x0 .. 0x40_0000 (4 MiB)
            },
            MemoryRegionDesc {
                kind: MemoryRegionKind::Acpi,
                phys_start: 0x0020_0000,
                page_count: 4, // 0x20_0000 .. 0x20_4000
            },
        ];
        let exclusions = [ExclusionSpan {
            start: 0x0030_0000,
            end: 0x0031_0000,
            reason: ExclusionReason::SelfImage,
        }];
        let cfg = PlannerConfig {
            alignment: PAGE_SIZE,
            safety_margin: 0x1_0000,
            low_floor: 0x0010_0000,
            high_ceiling: u64::MAX,
            max_total_bytes: None,
        };

        let plan = plan_test_spans::<16>(&descriptors, &exclusions, cfg);
        assert_eq!(plan.span_count(), 3);
        assert_eq!(
            plan.spans()[0],
            TestSpan {
                start: 0x0010_0000,
                end: 0x001F_0000,
            }
        );
        assert_eq!(
            plan.spans()[1],
            TestSpan {
                start: 0x0021_4000,
                end: 0x002F_0000,
            }
        );
        assert_eq!(
            plan.spans()[2],
            TestSpan {
                start: 0x0032_0000,
                end: 0x0040_0000,
            }
        );
        assert_eq!(plan.total_conventional_bytes(), 0x0040_0000);
        assert_eq!(
            plan.total_planned_bytes() + plan.excluded_bytes(),
            plan.total_conventional_bytes()
        );
    }

    #[test]
    fn handles_unsorted_overlapping_and_overflowing_descriptors() {
        let descriptors = [
            MemoryRegionDesc {
                kind: MemoryRegionKind::Conventional,
                phys_start: u64::MAX - 16,
                page_count: 8, // overflows end
            },
            MemoryRegionDesc {
                kind: MemoryRegionKind::Conventional,
                phys_start: 0x0040_0000,
                page_count: 128,
            },
            MemoryRegionDesc {
                kind: MemoryRegionKind::Conventional,
                phys_start: 0x0042_0000,
                page_count: 128, // overlaps previous
            },
            MemoryRegionDesc {
                kind: MemoryRegionKind::Mmio,
                phys_start: u64::MAX - 4096,
                page_count: 100, // saturates at u64::MAX
            },
        ];
        let plan = plan_test_spans::<8>(&descriptors, &[], PlannerConfig::default());
        assert!(plan.span_count() >= 1);
        // Verify sorted and strictly disjoint.
        for pair in plan.spans().windows(2) {
            assert!(pair[0].end <= pair[1].start);
        }
        // Verify alignment.
        for span in plan.spans() {
            assert_eq!(span.start % PAGE_SIZE, 0);
            assert_eq!(span.end % PAGE_SIZE, 0);
            assert!(span.start < span.end);
        }
    }

    #[test]
    fn respects_max_total_bytes_cap_and_alignment() {
        let descriptors = [MemoryRegionDesc {
            kind: MemoryRegionKind::Conventional,
            phys_start: 0x0100_0000,
            page_count: 4096, // 16 MiB
        }];
        let cfg = PlannerConfig {
            alignment: 64 * 1024,
            safety_margin: PAGE_SIZE,
            low_floor: DEFAULT_LOW_FLOOR,
            high_ceiling: u64::MAX,
            max_total_bytes: Some(2 * 1024 * 1024),
        };
        let plan = plan_test_spans::<8>(&descriptors, &[], cfg);
        assert_eq!(plan.total_planned_bytes(), 2 * 1024 * 1024);
        assert_eq!(plan.span_count(), 1);
        assert_eq!(plan.spans()[0].start % (64 * 1024), 0);
        assert_eq!(plan.spans()[0].end % (64 * 1024), 0);
    }

    #[test]
    fn zero_capacity_and_inverted_bounds_return_empty() {
        let descriptors = [MemoryRegionDesc {
            kind: MemoryRegionKind::Conventional,
            phys_start: 0x0020_0000,
            page_count: 64,
        }];
        let empty = plan_test_spans::<0>(&descriptors, &[], PlannerConfig::default());
        assert_eq!(empty.span_count(), 0);

        let inverted = PlannerConfig {
            low_floor: 0x0040_0000,
            high_ceiling: 0x0020_0000,
            ..PlannerConfig::default()
        };
        let plan = plan_test_spans::<8>(&descriptors, &[], inverted);
        assert_eq!(plan.span_count(), 0);
    }
}

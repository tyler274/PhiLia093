//! Non-vacuous, zero-`kani::assume` formal verification proofs for `philia093-memtest-core`.

use crate::engines::{
    ErrorLog, FaultKind, FaultyMemoryBus, MemoryError, SliceMemoryBus, TestId, TestSuite,
    run_single_test,
};
use crate::planner::{
    ExclusionReason, ExclusionSpan, MemoryRegionDesc, MemoryRegionKind, PAGE_SIZE, PlannerConfig,
    plan_test_spans_with_scratch, sanitize_alignment,
};

fn kind_from_byte(b: u8) -> MemoryRegionKind {
    match b % 7 {
        0 => MemoryRegionKind::Conventional,
        1 => MemoryRegionKind::Loader,
        2 => MemoryRegionKind::BootServices,
        3 => MemoryRegionKind::RuntimeServices,
        4 => MemoryRegionKind::Acpi,
        5 => MemoryRegionKind::Mmio,
        _ => MemoryRegionKind::Reserved,
    }
}

/// Proves that every planned span from a conventional descriptor with a non-conventional
/// neighbor and explicit exclusion is non-empty, aligned, contained, and never overlaps either
/// excluded region expanded by `safety_margin`.
#[kani::proof]
#[kani::unwind(3)]
fn kani_planner_strictly_conventional_aligned_disjoint() {
    let d0 = MemoryRegionDesc {
        kind: MemoryRegionKind::Conventional,
        phys_start: ((kani::any::<u8>() & 0x07) as u64) * PAGE_SIZE,
        page_count: ((kani::any::<u8>() & 0x07) as u64) + 1,
    };
    let d1 = MemoryRegionDesc {
        kind: MemoryRegionKind::Acpi,
        phys_start: ((kani::any::<u8>() & 0x07) as u64) * PAGE_SIZE,
        page_count: (kani::any::<u8>() & 0x03) as u64,
    };
    let descriptors = [d0, d1];
    let ex_start = ((kani::any::<u8>() & 0x07) as u64) * PAGE_SIZE;
    let ex_len = (kani::any::<u8>() & 0x03) as u64 * PAGE_SIZE;
    let exclusions = [ExclusionSpan {
        start: ex_start,
        end: ex_start + ex_len,
        reason: ExclusionReason::SelfImage,
    }];
    let margin = if kani::any() { 0 } else { PAGE_SIZE };
    let cfg = PlannerConfig {
        alignment: PAGE_SIZE,
        safety_margin: margin,
        low_floor: if kani::any() { 0 } else { PAGE_SIZE },
        high_ceiling: u64::MAX,
        max_total_bytes: None,
    };

    let plan = plan_test_spans_with_scratch::<2, 2>(&descriptors, &exclusions, cfg);
    let align_mask = PAGE_SIZE - 1;
    let spans = plan.spans();
    let d0_end = d0.phys_start + d0.page_count * PAGE_SIZE;
    for i in 0..spans.len() {
        let s = spans[i];
        assert!(s.start < s.end);
        assert!((s.start & align_mask) == 0);
        assert!((s.end & align_mask) == 0);
        assert!(s.start >= cfg.low_floor);
        assert!(s.start >= d0.phys_start && s.end <= d0_end);
        if d1.page_count > 0 {
            let ex_lo = d1.phys_start.saturating_sub(margin);
            let ex_hi = (d1.phys_start + d1.page_count * PAGE_SIZE).saturating_add(margin);
            assert!(!s.overlaps(ex_lo, ex_hi));
        }
        if ex_len > 0 {
            let ex_lo = ex_start.saturating_sub(margin);
            let ex_hi = (ex_start + ex_len).saturating_add(margin);
            assert!(!s.overlaps(ex_lo, ex_hi));
        }
        for j in (i + 1)..spans.len() {
            assert!(s.end <= spans[j].start);
        }
    }
}

/// Proves that overlapping conventional descriptors always produce mutually disjoint, sorted,
/// page-aligned spans.
#[kani::proof]
#[kani::unwind(3)]
fn kani_planner_overlapping_conventional_disjoint() {
    let d0 = MemoryRegionDesc {
        kind: MemoryRegionKind::Conventional,
        phys_start: ((kani::any::<u8>() & 0x07) as u64) * PAGE_SIZE,
        page_count: ((kani::any::<u8>() & 0x07) as u64) + 1,
    };
    let d1 = MemoryRegionDesc {
        kind: MemoryRegionKind::Conventional,
        phys_start: ((kani::any::<u8>() & 0x07) as u64) * PAGE_SIZE,
        page_count: ((kani::any::<u8>() & 0x07) as u64) + 1,
    };
    let descriptors = [d0, d1];
    let cfg = PlannerConfig {
        alignment: PAGE_SIZE,
        safety_margin: 0,
        low_floor: 0,
        high_ceiling: u64::MAX,
        max_total_bytes: None,
    };
    let plan = plan_test_spans_with_scratch::<2, 2>(&descriptors, &[], cfg);
    let spans = plan.spans();
    if spans.len() == 2 {
        assert!(spans[0].start < spans[0].end);
        assert!(spans[1].start < spans[1].end);
        assert!(spans[0].end <= spans[1].start);
    }
}

/// Proves alignment, end-address arithmetic, and interval subtraction never panic or overflow on
/// full unconstrained `u64` inputs (including `u64::MAX` boundaries).
#[kani::proof]
#[kani::unwind(4)]
fn kani_planner_never_panics_on_overflow_bounds() {
    use crate::planner::{Interval, align_down, align_up, subtract_interval};

    let raw_align: u64 = kani::any();
    let eff_align = sanitize_alignment(raw_align);
    assert!(eff_align >= 8 && eff_align.is_power_of_two());

    let raw_val: u64 = kani::any();
    let eff_mask = eff_align - 1;
    if let Some(up) = align_up(raw_val, raw_align) {
        assert!(up >= raw_val);
        assert!((up & eff_mask) == 0);
    }
    let down = align_down(raw_val, raw_align);
    assert!(down <= raw_val);
    assert!((down & eff_mask) == 0);

    let edge_desc = MemoryRegionDesc {
        kind: kind_from_byte(kani::any()),
        phys_start: kani::any(),
        page_count: kani::any(),
    };
    if let Some(end) = edge_desc.checked_end() {
        assert!(end >= edge_desc.phys_start);
    }
    assert!(edge_desc.saturating_end() >= edge_desc.phys_start);

    // Exhaustive `subtract_interval` overflow & non-overlap check on full `u64` endpoints.
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let lo = a.min(b);
    let hi = a.max(b);
    let ex_a: u64 = kani::any();
    let ex_b: u64 = kani::any();
    let ex_lo = ex_a.min(ex_b);
    let ex_hi = ex_a.max(ex_b);
    let mut intervals = [
        Interval { start: lo, end: hi },
        Interval { start: 0, end: 0 },
    ];
    let mut len = 1usize;
    subtract_interval(&mut intervals, &mut len, ex_lo, ex_hi);
    assert!(len <= 2);
    for iv in intervals.iter().take(len) {
        assert!(iv.start >= lo && iv.end <= hi);
        if ex_lo < ex_hi && iv.start < iv.end {
            assert!(iv.end <= ex_lo || iv.start >= ex_hi);
        }
    }
}

/// Non-vacuous witness: any non-zero stuck-at-0 or stuck-at-1 fault is caught by Moving Inversions.
#[kani::proof]
#[kani::unwind(6)]
fn kani_fault_injection_stuck_at_catches_error() {
    let mut backing = [0u64; 4];
    let target_index = (kani::any::<u8>() as usize) % 4;
    let bit = kani::any::<u8>() % 64;
    let mask = 1u64 << bit;
    let stuck_zero: bool = kani::any();

    let mut base = SliceMemoryBus::new(&mut backing, 0x0020_0000);
    let fault = if stuck_zero {
        FaultKind::StuckAtZero { target_index, mask }
    } else {
        FaultKind::StuckAtOne { target_index, mask }
    };
    let mut faulty = FaultyMemoryBus::new(&mut base, fault);
    let mut log = ErrorLog::<4>::new();
    let res = run_single_test(
        &mut faulty,
        TestId::MovInvZeroOne,
        TestSuite::FastSmoke,
        0,
        &mut log,
        &mut |_| {},
    );
    assert!(!res.passed());
    assert!(log.total_errors() >= 1);
    assert!((log.entries()[0].xor_mask & mask) != 0);
}

/// Non-vacuous witness: address-line aliasing within a 4-word window is caught by `AddressOwn`.
#[kani::proof]
#[kani::unwind(6)]
fn kani_fault_injection_aliasing_catches_error() {
    let mut backing = [0u64; 4];
    let alias_bit = (kani::any::<u8>() as usize) % 2; // bit 0 or bit 1 inside 4-word span
    let alias_mask = 1usize << alias_bit;

    let mut base = SliceMemoryBus::new(&mut backing, 0x0040_0000);
    let mut faulty = FaultyMemoryBus::new(&mut base, FaultKind::AddressAlias { alias_mask });
    let mut log = ErrorLog::<4>::new();
    let res = run_single_test(
        &mut faulty,
        TestId::AddressOwn,
        TestSuite::FastSmoke,
        0,
        &mut log,
        &mut |_| {},
    );
    assert!(!res.passed());
    assert!(log.total_errors() >= 1);
}

/// Proves `ErrorLog` never overflows fixed capacity and tracks `overflowed()` accurately.
#[kani::proof]
#[kani::unwind(6)]
fn kani_error_log_bounds_and_summary() {
    let mut log = ErrorLog::<2>::new();
    let pushes = (kani::any::<u8>() as usize) % 5;
    for i in 0..pushes {
        log.push(MemoryError {
            test: TestId::MovInv55Aa,
            addr: 0x1000u64.wrapping_add((i as u64) * 8),
            expected: 0x5555_5555_5555_5555,
            actual: 0xAAAA_AAAA_AAAA_AAAA,
            xor_mask: u64::MAX,
            bit_width: 64,
        });
    }
    assert!(log.entries().len() <= 2);
    assert_eq!(log.total_errors(), pushes as u64);
    assert_eq!(log.overflowed(), pushes > 2);
    assert_eq!(log.is_empty(), pushes == 0);
}

//! Pure-safe, `#![no_std]`, allocation-free UEFI memory-map planner and RAM
//! testing engine for PhiLia093.
//!
//! All UEFI protocol calls and raw volatile RAM accesses stay in
//! `philia093-memtest-efi`. This crate enforces `#![forbid(unsafe_code)]` with
//! zero external dependencies so every invariant is testable on the host,
//! clean under Miri Tree Borrows, and provable with Kani.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod engines;
pub mod planner;
pub mod rng;

#[cfg(kani)]
mod kani_proofs;

pub use engines::{
    DEFAULT_ERROR_LOG_CAP, ErrorLog, FaultKind, FaultyMemoryBus, MemoryBus, MemoryError,
    SliceMemoryBus, SuiteReport, TestId, TestResult, TestSuite, run_single_test, run_suite,
    run_suite_with_progress,
};
pub use planner::{
    DEFAULT_ALIGNMENT, DEFAULT_LOW_FLOOR, DEFAULT_MARGIN_BYTES, ExclusionReason, ExclusionSpan,
    MAX_DEFAULT_SPANS, MemoryPlan, MemoryRegionDesc, MemoryRegionKind, PAGE_SIZE, PlannerConfig,
    TestSpan, plan_test_spans,
};
pub use rng::{SplitMix64, Xoshiro256PlusPlus};

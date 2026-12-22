# philia093-memtest-core

Pure-safe `#![no_std]`, zero-dependency, allocation-free UEFI memory-map planner
and memory test engine library for
[PhiLia093](https://github.com/tyler274/PhiLia093).

## Features

- **Memory-map planner**: Computes strictly disjoint, aligned spans that lie
  completely inside `EfiConventionalMemory` while excluding low memory,
  firmware runtime/ACPI/MMIO/reserved descriptors, self image, stack, heap,
  page tables, and framebuffer regions with configurable safety margins.
- **Test algorithms**: Own-address, walking address lines, moving inversions
  (0/1, `0x55`/`0xAA`, 8-bit, 32-bit, 64-bit), walking 0s and 1s, modulo-20,
  block move, deterministic PRNG sequence (`SplitMix64` + `Xoshiro256++`), bit
  fade with dwell hook, and opt-in double-sided Rowhammer aggressor stress.
- **Zero-allocation diagnostics**: Fixed-capacity `SpanPlan` and `ErrorLog`
  structures suitable for running directly inside UEFI boot services without
  stressing the heap under test.
- **Fault injection**: Built-in `FaultyMemoryBus` wrapper for unit testing and
  formal witnesses covering stuck-at-0, stuck-at-1, single-bit flips, and
  address-line aliasing.

## Usage

```rust
use philia093_memtest_core::{
    ExclusionReason, ExclusionSpan, MemoryRegionDesc, MemoryRegionKind,
    PlannerConfig, SliceMemoryBus, TestSuite, plan_test_spans, run_suite,
};

let descriptors = [MemoryRegionDesc {
    kind: MemoryRegionKind::Conventional,
    phys_start: 0x0020_0000,
    page_count: 256,
}];
let exclusions = [ExclusionSpan {
    start: 0x0021_0000,
    end: 0x0022_0000,
    reason: ExclusionReason::SelfImage,
}];
let plan = plan_test_spans::<16>(&descriptors, &exclusions, PlannerConfig::default());
assert!(plan.span_count() >= 1);

let mut words = [0u64; 64];
let mut bus = SliceMemoryBus::new(&mut words, 0x0020_0000);
let report = run_suite(&mut bus, TestSuite::FastSmoke, 0xA5A5_5A5A_1234_5678, |_ms| {});
assert_eq!(report.total_errors(), 0);
```

## Safety and Verification

- `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero
  external dependencies.
- Host unit tests covering planner safety margins, overflow handling, all test
  engines, and fault-injection detection.
- Miri Tree Borrows compatible (`-Zmiri-tree-borrows -Zmiri-strict-provenance`).
- Non-vacuous, zero-`kani::assume` Kani formal proofs for planner safety,
  alignment/disjointness, overflow freedom, error-log bounds, and fault
  detection witnesses.

## Documentation and Repository

- Repository: [tyler274/PhiLia093](https://github.com/tyler274/PhiLia093)
- Architecture and verification guide:
  [Elysian Realm Book](https://github.com/tyler274/elysian-realm/tree/main/docs/book)

## License

Licensed under the Apache License, Version 2.0.

//! Pure-safe, allocation-free RAM testing engines and fault-injection bus.

use crate::rng::Xoshiro256PlusPlus;

/// Default capacity of the fixed-size [`ErrorLog`] ring/array.
pub const DEFAULT_ERROR_LOG_CAP: usize = 32;

/// Identifiers for every memory test algorithm implemented in `memtest-core`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestId {
    /// Writes each word's own physical address and verifies uniqueness.
    AddressOwn,
    /// Walks single address-line bits (`1 << k`) to catch shorted/floating address lines.
    AddressWalking,
    /// Moving inversions with all-zeros and all-ones patterns (`0x00..00` / `0xFF..FF`).
    MovInvZeroOne,
    /// Moving inversions with alternating bit patterns (`0x55..55` / `0xAA..AA`).
    MovInv55Aa,
    /// Moving inversions across 8-bit lanes (byte-wise rotating patterns).
    MovInv8Bit,
    /// Moving inversions across 32-bit half-word patterns.
    MovInv32Bit,
    /// Moving inversions across 64-bit word patterns.
    MovInv64Bit,
    /// Walking-ones single-bit isolation across all 64 bit positions.
    WalkingOnes,
    /// Walking-zeros single-bit isolation across all 64 bit positions.
    WalkingZeros,
    /// Modulo-20 cache-defeating stride pattern test.
    Modulo20,
    /// Structured 64-bit block shift/copy integrity test.
    BlockMove,
    /// Deterministic `Xoshiro256++` random sequence write, verify, and complement verify.
    RandomSequence,
    /// Bit-fade retention test (all-0s / all-1s with dwell hook).
    BitFade,
    /// Opt-in double-sided Rowhammer aggressor read stress around victim words.
    RowhammerStress,
}

impl TestId {
    /// Short canonical identifier suitable for structured serial logs (`MEMTEST_TEST`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AddressOwn => "address_own",
            Self::AddressWalking => "address_walking",
            Self::MovInvZeroOne => "movinv_01",
            Self::MovInv55Aa => "movinv_55aa",
            Self::MovInv8Bit => "movinv_8bit",
            Self::MovInv32Bit => "movinv_32bit",
            Self::MovInv64Bit => "movinv_64bit",
            Self::WalkingOnes => "walking_ones",
            Self::WalkingZeros => "walking_zeros",
            Self::Modulo20 => "modulo_20",
            Self::BlockMove => "block_move",
            Self::RandomSequence => "random_seq",
            Self::BitFade => "bit_fade",
            Self::RowhammerStress => "rowhammer_stress",
        }
    }

    /// Human-readable display label for GOP UI and summaries.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AddressOwn => "Address Test (Own Address)",
            Self::AddressWalking => "Address Test (Walking Lines)",
            Self::MovInvZeroOne => "Moving Inversions (0/1)",
            Self::MovInv55Aa => "Moving Inversions (55/AA)",
            Self::MovInv8Bit => "Moving Inversions (8-bit)",
            Self::MovInv32Bit => "Moving Inversions (32-bit)",
            Self::MovInv64Bit => "Moving Inversions (64-bit)",
            Self::WalkingOnes => "Walking Ones",
            Self::WalkingZeros => "Walking Zeros",
            Self::Modulo20 => "Modulo-20",
            Self::BlockMove => "Block Move",
            Self::RandomSequence => "Random Sequence (Xoshiro256++)",
            Self::BitFade => "Bit Fade",
            Self::RowhammerStress => "Rowhammer Stress (Opt-In)",
        }
    }
}

/// Predefined test suites selecting which algorithms run in a pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestSuite {
    /// Fast automated smoke suite (suitable for CI and headless OVMF verification).
    FastSmoke,
    /// Full standard diagnostic suite excluding long Rowhammer stress.
    Standard,
    /// Extended suite including opt-in double-sided Rowhammer aggressor stress.
    Extended,
}

impl TestSuite {
    /// Short canonical identifier for structured serial logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FastSmoke => "fast_smoke",
            Self::Standard => "standard",
            Self::Extended => "extended",
        }
    }

    /// Ordered slice of tests belonging to this suite.
    #[must_use]
    pub const fn tests(self) -> &'static [TestId] {
        match self {
            Self::FastSmoke => &[
                TestId::AddressOwn,
                TestId::AddressWalking,
                TestId::MovInvZeroOne,
                TestId::MovInv55Aa,
                TestId::MovInv8Bit,
                TestId::MovInv32Bit,
                TestId::MovInv64Bit,
                TestId::WalkingOnes,
                TestId::WalkingZeros,
                TestId::Modulo20,
                TestId::BlockMove,
                TestId::RandomSequence,
                TestId::BitFade,
            ],
            Self::Standard => &[
                TestId::AddressOwn,
                TestId::AddressWalking,
                TestId::MovInvZeroOne,
                TestId::MovInv55Aa,
                TestId::MovInv8Bit,
                TestId::MovInv32Bit,
                TestId::MovInv64Bit,
                TestId::WalkingOnes,
                TestId::WalkingZeros,
                TestId::Modulo20,
                TestId::BlockMove,
                TestId::RandomSequence,
                TestId::BitFade,
            ],
            Self::Extended => &[
                TestId::AddressOwn,
                TestId::AddressWalking,
                TestId::MovInvZeroOne,
                TestId::MovInv55Aa,
                TestId::MovInv8Bit,
                TestId::MovInv32Bit,
                TestId::MovInv64Bit,
                TestId::WalkingOnes,
                TestId::WalkingZeros,
                TestId::Modulo20,
                TestId::BlockMove,
                TestId::RandomSequence,
                TestId::BitFade,
                TestId::RowhammerStress,
            ],
        }
    }

    /// Dwell duration in milliseconds requested during [`TestId::BitFade`].
    #[must_use]
    pub const fn bit_fade_dwell_ms(self) -> u32 {
        match self {
            Self::FastSmoke => 1,
            Self::Standard => 250,
            Self::Extended => 1_000,
        }
    }

    /// Aggressor read iterations executed per victim row during [`TestId::RowhammerStress`].
    #[must_use]
    pub const fn rowhammer_reads(self) -> usize {
        match self {
            Self::FastSmoke => 16,
            Self::Standard => 256,
            Self::Extended => 4_096,
        }
    }
}

/// Detailed record of a single detected memory mismatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryError {
    /// Test that detected the mismatch.
    pub test: TestId,
    /// Physical byte address where the mismatch was observed.
    pub addr: u64,
    /// Expected word value.
    pub expected: u64,
    /// Actual word value read back.
    pub actual: u64,
    /// Bitwise difference (`expected ^ actual`).
    pub xor_mask: u64,
    /// Access width in bits (`8`, `32`, or `64`).
    pub bit_width: u8,
}

/// Fixed-capacity diagnostic error log (zero heap allocation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorLog<const CAP: usize = DEFAULT_ERROR_LOG_CAP> {
    entries: [MemoryError; CAP],
    recorded: usize,
    total_errors: u64,
}

impl<const CAP: usize> Default for ErrorLog<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> ErrorLog<CAP> {
    const EMPTY: MemoryError = MemoryError {
        test: TestId::AddressOwn,
        addr: 0,
        expected: 0,
        actual: 0,
        xor_mask: 0,
        bit_width: 64,
    };

    /// Creates an empty error log.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [Self::EMPTY; CAP],
            recorded: 0,
            total_errors: 0,
        }
    }

    /// Records a mismatch, saturating the total error count and retaining up to `CAP` entries.
    pub fn push(&mut self, error: MemoryError) {
        self.total_errors = self.total_errors.saturating_add(1);
        if self.recorded < CAP {
            self.entries[self.recorded] = error;
            self.recorded += 1;
        }
    }

    /// Returns the slice of retained error entries.
    #[must_use]
    pub fn entries(&self) -> &[MemoryError] {
        &self.entries[..self.recorded]
    }

    /// Returns the total error count observed (including any beyond `CAP`).
    #[must_use]
    pub const fn total_errors(&self) -> u64 {
        self.total_errors
    }

    /// Returns `true` if any errors were dropped because the fixed buffer filled up.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.total_errors > self.recorded as u64
    }

    /// Returns `true` if no errors were recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_errors == 0
    }
}

/// Summary result of running a single [`TestId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestResult {
    /// Executed test identifier.
    pub test: TestId,
    /// Bytes tested during this algorithm run.
    pub bytes_tested: u64,
    /// Total mismatches observed during this algorithm run.
    pub errors: u64,
}

impl TestResult {
    /// Returns `true` if zero mismatches were observed.
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.errors == 0
    }
}

/// Aggregate report returned after running a [`TestSuite`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteReport<const CAP: usize = DEFAULT_ERROR_LOG_CAP> {
    /// Suite executed.
    pub suite: TestSuite,
    /// Number of test algorithms executed.
    pub tests_run: usize,
    /// Total bytes covered by the underlying bus.
    pub span_bytes: u64,
    /// Bounded diagnostic error log.
    pub errors: ErrorLog<CAP>,
}

impl<const CAP: usize> SuiteReport<CAP> {
    /// Returns total mismatch count across the suite.
    #[must_use]
    pub const fn total_errors(&self) -> u64 {
        self.errors.total_errors()
    }

    /// Returns `true` when every test in the suite passed with zero errors.
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Abstract memory bus enabling identical test engines to run on host slices,
/// fault-injection wrappers, Miri, Kani, and volatile UEFI conventional RAM.
pub trait MemoryBus {
    /// Physical byte address corresponding to word index `0`.
    fn base_addr(&self) -> u64;

    /// Number of addressable 64-bit words exposed by this bus.
    fn len_words(&self) -> usize;

    /// Returns `true` when the bus exposes zero words.
    fn is_empty(&self) -> bool {
        self.len_words() == 0
    }

    /// Reads the 64-bit word at `index`.
    fn read_u64(&mut self, index: usize) -> u64;

    /// Writes `value` to the 64-bit word at `index`.
    fn write_u64(&mut self, index: usize, value: u64);

    /// Performs an uncached/volatile read intended to hammer an aggressor word.
    fn hammer_read(&mut self, index: usize) -> u64 {
        self.read_u64(index)
    }
}

/// Safe slice-backed [`MemoryBus`] for host tests, Miri, and Kani proofs.
pub struct SliceMemoryBus<'a> {
    words: &'a mut [u64],
    base_addr: u64,
}

impl<'a> SliceMemoryBus<'a> {
    /// Wraps `words` starting at simulated physical address `base_addr`.
    #[must_use]
    pub fn new(words: &'a mut [u64], base_addr: u64) -> Self {
        Self { words, base_addr }
    }

    /// Returns an immutable view of the backing words.
    #[must_use]
    pub fn as_slice(&self) -> &[u64] {
        self.words
    }
}

impl MemoryBus for SliceMemoryBus<'_> {
    fn base_addr(&self) -> u64 {
        self.base_addr
    }

    fn len_words(&self) -> usize {
        self.words.len()
    }

    fn read_u64(&mut self, index: usize) -> u64 {
        self.words[index]
    }

    fn write_u64(&mut self, index: usize, value: u64) {
        self.words[index] = value;
    }
}

/// Deterministic hardware fault model injected by [`FaultyMemoryBus`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// Bits in `mask` are permanently forced to `0` at `target_index`.
    StuckAtZero {
        /// Word index affected.
        target_index: usize,
        /// Bit mask forced to zero.
        mask: u64,
    },
    /// Bits in `mask` are permanently forced to `1` at `target_index`.
    StuckAtOne {
        /// Word index affected.
        target_index: usize,
        /// Bit mask forced to one.
        mask: u64,
    },
    /// Single bit flipped on readback at `target_index`.
    BitFlip {
        /// Word index affected.
        target_index: usize,
        /// Bit mask XORed on readback.
        mask: u64,
    },
    /// Address-line alias mapping `index` onto `index & !alias_mask`.
    AddressAlias {
        /// Address index bit(s) forced low (shorted/floating address line).
        alias_mask: usize,
    },
}

/// Wrapper around any [`MemoryBus`] that deterministically injects a [`FaultKind`].
pub struct FaultyMemoryBus<'a, B: MemoryBus> {
    inner: &'a mut B,
    fault: FaultKind,
}

impl<'a, B: MemoryBus> FaultyMemoryBus<'a, B> {
    /// Wraps `inner` and applies `fault` on accesses.
    #[must_use]
    pub fn new(inner: &'a mut B, fault: FaultKind) -> Self {
        Self { inner, fault }
    }

    fn map_index(&self, index: usize) -> usize {
        match self.fault {
            FaultKind::AddressAlias { alias_mask } => {
                let len = self.inner.len_words();
                if len == 0 {
                    return 0;
                }
                (index & !alias_mask) % len
            }
            _ => index,
        }
    }
}

impl<B: MemoryBus> MemoryBus for FaultyMemoryBus<'_, B> {
    fn base_addr(&self) -> u64 {
        self.inner.base_addr()
    }

    fn len_words(&self) -> usize {
        self.inner.len_words()
    }

    fn read_u64(&mut self, index: usize) -> u64 {
        let mapped = self.map_index(index);
        let value = self.inner.read_u64(mapped);
        match self.fault {
            FaultKind::StuckAtZero { target_index, mask } if index == target_index => value & !mask,
            FaultKind::StuckAtOne { target_index, mask } if index == target_index => value | mask,
            FaultKind::BitFlip { target_index, mask } if index == target_index => value ^ mask,
            _ => value,
        }
    }

    fn write_u64(&mut self, index: usize, value: u64) {
        let mapped = self.map_index(index);
        let written = match self.fault {
            FaultKind::StuckAtZero { target_index, mask } if index == target_index => value & !mask,
            FaultKind::StuckAtOne { target_index, mask } if index == target_index => value | mask,
            _ => value,
        };
        self.inner.write_u64(mapped, written);
    }
}

#[inline]
fn word_addr(base: u64, index: usize) -> u64 {
    base.wrapping_add((index as u64).wrapping_mul(8))
}

#[inline]
fn record_mismatch<const CAP: usize>(
    log: &mut ErrorLog<CAP>,
    test: TestId,
    addr: u64,
    expected: u64,
    actual: u64,
    bit_width: u8,
) {
    if actual != expected {
        log.push(MemoryError {
            test,
            addr,
            expected,
            actual,
            xor_mask: expected ^ actual,
            bit_width,
        });
    }
}

fn run_address_own<B: MemoryBus, const CAP: usize>(bus: &mut B, log: &mut ErrorLog<CAP>) {
    let len = bus.len_words();
    let base = bus.base_addr();
    // Phase 1: write each word's own physical address.
    for i in 0..len {
        let addr = word_addr(base, i);
        bus.write_u64(i, addr);
    }
    // Phase 2: verify forward.
    for i in 0..len {
        let expected = word_addr(base, i);
        let actual = bus.read_u64(i);
        record_mismatch(log, TestId::AddressOwn, expected, expected, actual, 64);
    }
    // Phase 3: write bitwise-inverted address and verify reverse.
    for i in 0..len {
        let addr = word_addr(base, i);
        bus.write_u64(i, !addr);
    }
    for i in (0..len).rev() {
        let addr = word_addr(base, i);
        let expected = !addr;
        let actual = bus.read_u64(i);
        record_mismatch(log, TestId::AddressOwn, addr, expected, actual, 64);
    }
}

fn run_address_walking<B: MemoryBus, const CAP: usize>(bus: &mut B, log: &mut ErrorLog<CAP>) {
    let len = bus.len_words();
    if len == 0 {
        return;
    }
    let base = bus.base_addr();
    let base_pat = 0xA5A5_5A5A_C3C3_3C3Cu64;
    // Clear whole span with background pattern.
    for i in 0..len {
        bus.write_u64(i, base_pat);
    }
    // Walk each power-of-two index bit and ensure writing it does not alias index 0 or others.
    let mut bit = 1usize;
    while bit < len {
        let marker = !base_pat ^ ((bit as u64).wrapping_mul(0x0101_0101_0101_0101));
        bus.write_u64(bit, marker);
        // Check index 0 is untouched.
        let z = bus.read_u64(0);
        record_mismatch(log, TestId::AddressWalking, base, base_pat, z, 64);
        // Check the written line retained its marker.
        let got = bus.read_u64(bit);
        record_mismatch(
            log,
            TestId::AddressWalking,
            word_addr(base, bit),
            marker,
            got,
            64,
        );
        // Check every other power-of-two offset stayed at background pattern.
        let mut other = 1usize;
        while other < len {
            if other != bit {
                let ov = bus.read_u64(other);
                record_mismatch(
                    log,
                    TestId::AddressWalking,
                    word_addr(base, other),
                    base_pat,
                    ov,
                    64,
                );
            }
            match other.checked_shl(1) {
                Some(next) if next > other => other = next,
                _ => break,
            }
        }
        bus.write_u64(bit, base_pat);
        match bit.checked_shl(1) {
            Some(next) if next > bit => bit = next,
            _ => break,
        }
    }
}

fn run_movinv_pattern<B: MemoryBus, const CAP: usize>(
    bus: &mut B,
    log: &mut ErrorLog<CAP>,
    test: TestId,
    pattern: u64,
    bit_width: u8,
) {
    let len = bus.len_words();
    let base = bus.base_addr();
    let inv = !pattern;

    // 1. Write initial pattern across the span.
    for i in 0..len {
        bus.write_u64(i, pattern);
    }
    // 2. Forward: verify initial pattern, then write inverse.
    for i in 0..len {
        let actual = bus.read_u64(i);
        record_mismatch(log, test, word_addr(base, i), pattern, actual, bit_width);
        bus.write_u64(i, inv);
    }
    // 3. Reverse: verify inverse, then write original back.
    for i in (0..len).rev() {
        let actual = bus.read_u64(i);
        record_mismatch(log, test, word_addr(base, i), inv, actual, bit_width);
        bus.write_u64(i, pattern);
    }
    // 4. Forward final verification.
    for i in 0..len {
        let actual = bus.read_u64(i);
        record_mismatch(log, test, word_addr(base, i), pattern, actual, bit_width);
    }
}

fn run_walking_bits<B: MemoryBus, const CAP: usize>(
    bus: &mut B,
    log: &mut ErrorLog<CAP>,
    test: TestId,
    invert: bool,
    max_shifts: u32,
) {
    let len = bus.len_words();
    if len == 0 {
        return;
    }
    let shifts = max_shifts.clamp(1, 64);
    for shift in 0..shifts {
        let raw = 1u64 << shift;
        let pat = if invert { !raw } else { raw };
        run_movinv_pattern(bus, log, test, pat, 64);
    }
}

fn run_modulo_20<B: MemoryBus, const CAP: usize>(
    bus: &mut B,
    log: &mut ErrorLog<CAP>,
    pattern: u64,
) {
    let len = bus.len_words();
    let base = bus.base_addr();
    let inv = !pattern;
    const STRIDE: usize = 20;

    let mut offset = 0usize;
    while offset < STRIDE && offset < len {
        // Write target pattern on every STRIDE-th word.
        let mut i = offset;
        while i < len {
            bus.write_u64(i, pattern);
            i += STRIDE;
        }
        // Fill all other words with complement to stress row/sense amplifiers.
        for j in 0..len {
            if j % STRIDE != offset {
                bus.write_u64(j, inv);
            }
        }
        // Verify stride words still hold `pattern`.
        let mut k = offset;
        while k < len {
            let actual = bus.read_u64(k);
            record_mismatch(
                log,
                TestId::Modulo20,
                word_addr(base, k),
                pattern,
                actual,
                64,
            );
            k += STRIDE;
        }
        offset += 1;
    }
}

fn run_block_move<B: MemoryBus, const CAP: usize>(bus: &mut B, log: &mut ErrorLog<CAP>) {
    let len = bus.len_words();
    if len < 4 {
        run_movinv_pattern(bus, log, TestId::BlockMove, 0x0F0F_F0F0_3333_CCCC, 64);
        return;
    }
    let base = bus.base_addr();
    let half = len / 2;

    // Seed lower half with deterministic position-dependent words.
    for i in 0..half {
        let v = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x55AA_55AA_F00F_0FF0;
        bus.write_u64(i, v);
    }
    // Copy lower half -> upper half in chunks.
    for i in 0..half {
        let v = bus.read_u64(i);
        bus.write_u64(half + i, v);
    }
    // Rotate within upper half by 1 word and verify back-copy integrity.
    let saved_last = bus.read_u64(half + half - 1);
    for i in (1..half).rev() {
        let v = bus.read_u64(half + i - 1);
        bus.write_u64(half + i, v);
    }
    bus.write_u64(half, saved_last);
    // Verify rotated upper half matches expected values.
    for i in 0..half {
        let src_idx = if i == 0 { half - 1 } else { i - 1 };
        let expected = (src_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x55AA_55AA_F00F_0FF0;
        let actual = bus.read_u64(half + i);
        record_mismatch(
            log,
            TestId::BlockMove,
            word_addr(base, half + i),
            expected,
            actual,
            64,
        );
    }
}

fn run_random_sequence<B: MemoryBus, const CAP: usize>(
    bus: &mut B,
    log: &mut ErrorLog<CAP>,
    seed: u64,
) {
    let len = bus.len_words();
    let base = bus.base_addr();

    let mut rng_w = Xoshiro256PlusPlus::from_seed(seed);
    for i in 0..len {
        let val = rng_w.next_u64();
        bus.write_u64(i, val);
    }
    let mut rng_r = Xoshiro256PlusPlus::from_seed(seed);
    for i in 0..len {
        let expected = rng_r.next_u64();
        let actual = bus.read_u64(i);
        record_mismatch(
            log,
            TestId::RandomSequence,
            word_addr(base, i),
            expected,
            actual,
            64,
        );
        bus.write_u64(i, !expected);
    }
    // Re-seed forward and verify inverted sequence in forward order (zero alloc).
    let mut rng_check = Xoshiro256PlusPlus::from_seed(seed);
    for i in 0..len {
        let expected = !rng_check.next_u64();
        let actual = bus.read_u64(i);
        record_mismatch(
            log,
            TestId::RandomSequence,
            word_addr(base, i),
            expected,
            actual,
            64,
        );
    }
}

fn run_bit_fade<B: MemoryBus, const CAP: usize, D: FnMut(u32)>(
    bus: &mut B,
    log: &mut ErrorLog<CAP>,
    dwell_ms: u32,
    dwell: &mut D,
) {
    let len = bus.len_words();
    let base = bus.base_addr();
    for pat in [0u64, u64::MAX] {
        for i in 0..len {
            bus.write_u64(i, pat);
        }
        dwell(dwell_ms);
        for i in 0..len {
            let actual = bus.read_u64(i);
            record_mismatch(log, TestId::BitFade, word_addr(base, i), pat, actual, 64);
        }
    }
}

fn run_rowhammer_stress<B: MemoryBus, const CAP: usize>(
    bus: &mut B,
    log: &mut ErrorLog<CAP>,
    hammer_reads: usize,
) {
    let len = bus.len_words();
    if len < 3 {
        run_movinv_pattern(bus, log, TestId::RowhammerStress, 0xAAAA_AAAA_5555_5555, 64);
        return;
    }
    let base = bus.base_addr();
    // Stride separating aggressor and victim rows (8 words = 64-byte cache line spacing).
    let stride = if len >= 24 { 8 } else { 1 };
    let victim_pat = 0xFFFF_FFFF_FFFF_FFFFu64;
    let aggressor_pat = 0x0000_0000_0000_0000u64;

    let agg_lo = 0usize;
    let victim = stride;
    let agg_hi = stride * 2;
    if agg_hi >= len {
        return;
    }

    bus.write_u64(agg_lo, aggressor_pat);
    bus.write_u64(victim, victim_pat);
    bus.write_u64(agg_hi, aggressor_pat);

    let mut sink = 0u64;
    for _ in 0..hammer_reads {
        sink ^= bus.hammer_read(agg_lo);
        sink ^= bus.hammer_read(agg_hi);
    }
    // Keep reads observable without panicking or allocating.
    let _ = sink;

    let actual = bus.read_u64(victim);
    record_mismatch(
        log,
        TestId::RowhammerStress,
        word_addr(base, victim),
        victim_pat,
        actual,
        64,
    );
}

/// Runs a single [`TestId`] across the entire `bus`, appending any mismatches to `log`.
pub fn run_single_test<B: MemoryBus, const CAP: usize, D: FnMut(u32)>(
    bus: &mut B,
    test: TestId,
    suite: TestSuite,
    seed: u64,
    log: &mut ErrorLog<CAP>,
    dwell: &mut D,
) -> TestResult {
    let before = log.total_errors();
    let span_bytes = (bus.len_words() as u64).saturating_mul(8);
    match test {
        TestId::AddressOwn => run_address_own(bus, log),
        TestId::AddressWalking => run_address_walking(bus, log),
        TestId::MovInvZeroOne => run_movinv_pattern(bus, log, test, 0x0000_0000_0000_0000, 64),
        TestId::MovInv55Aa => run_movinv_pattern(bus, log, test, 0x5555_5555_5555_5555, 64),
        TestId::MovInv8Bit => {
            for b in [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80] {
                let pat = u64::from_ne_bytes([b; 8]);
                run_movinv_pattern(bus, log, test, pat, 8);
            }
        }
        TestId::MovInv32Bit => {
            for w in [0x0000_FFFFu32, 0x3333_CCCCu32, 0x0F0F_F0F0u32] {
                let pat = (u64::from(w) << 32) | u64::from(w);
                run_movinv_pattern(bus, log, test, pat, 32);
            }
        }
        TestId::MovInv64Bit => {
            for pat in [0x0123_4567_89AB_CDEFu64, 0xFEDC_BA98_7654_3210u64] {
                run_movinv_pattern(bus, log, test, pat, 64);
            }
        }
        TestId::WalkingOnes => {
            let shifts = match suite {
                TestSuite::FastSmoke => 8,
                TestSuite::Standard | TestSuite::Extended => 64,
            };
            run_walking_bits(bus, log, test, false, shifts);
        }
        TestId::WalkingZeros => {
            let shifts = match suite {
                TestSuite::FastSmoke => 8,
                TestSuite::Standard | TestSuite::Extended => 64,
            };
            run_walking_bits(bus, log, test, true, shifts);
        }
        TestId::Modulo20 => run_modulo_20(bus, log, 0x5A5A_A5A5_5A5A_A5A5),
        TestId::BlockMove => run_block_move(bus, log),
        TestId::RandomSequence => run_random_sequence(bus, log, seed),
        TestId::BitFade => run_bit_fade(bus, log, suite.bit_fade_dwell_ms(), dwell),
        TestId::RowhammerStress => run_rowhammer_stress(bus, log, suite.rowhammer_reads()),
    }
    TestResult {
        test,
        bytes_tested: span_bytes,
        errors: log.total_errors().saturating_sub(before),
    }
}

/// Runs every test in `suite` on `bus` and notifies `on_progress` after each test.
pub fn run_suite_with_progress<B, D, P, const CAP: usize>(
    bus: &mut B,
    suite: TestSuite,
    seed: u64,
    mut dwell: D,
    mut on_progress: P,
) -> SuiteReport<CAP>
where
    B: MemoryBus,
    D: FnMut(u32),
    P: FnMut(usize, usize, TestResult),
{
    let tests = suite.tests();
    let total = tests.len();
    let mut errors = ErrorLog::<CAP>::new();
    for (idx, &test) in tests.iter().enumerate() {
        let result = run_single_test(bus, test, suite, seed, &mut errors, &mut dwell);
        on_progress(idx + 1, total, result);
    }
    SuiteReport {
        suite,
        tests_run: total,
        span_bytes: (bus.len_words() as u64).saturating_mul(8),
        errors,
    }
}

/// Runs every test in `suite` on `bus` with default error log capacity and no progress callback.
pub fn run_suite<B, D>(bus: &mut B, suite: TestSuite, seed: u64, dwell: D) -> SuiteReport
where
    B: MemoryBus,
    D: FnMut(u32),
{
    run_suite_with_progress(bus, suite, seed, dwell, |_, _, _| {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_memory_passes_all_suites() {
        let mut buf = [0u64; 128];
        let mut bus = SliceMemoryBus::new(&mut buf, 0x0020_0000);
        for suite in [
            TestSuite::FastSmoke,
            TestSuite::Standard,
            TestSuite::Extended,
        ] {
            let mut dwelled = 0u32;
            let report = run_suite(&mut bus, suite, 0xDEAD_BEEF_CAFE_BABE, |ms| {
                dwelled = dwelled.saturating_add(ms);
            });
            assert_eq!(report.total_errors(), 0, "suite {:?}", suite);
            assert!(report.passed());
            assert!(dwelled > 0);
        }
    }

    #[test]
    fn detects_stuck_at_zero_and_stuck_at_one_faults() {
        let mut buf = [0u64; 64];
        let mut base = SliceMemoryBus::new(&mut buf, 0x0040_0000);
        {
            let mut faulty = FaultyMemoryBus::new(
                &mut base,
                FaultKind::StuckAtZero {
                    target_index: 7,
                    mask: 1 << 13,
                },
            );
            let mut log = ErrorLog::<16>::new();
            let res = run_single_test(
                &mut faulty,
                TestId::MovInvZeroOne,
                TestSuite::FastSmoke,
                1,
                &mut log,
                &mut |_| {},
            );
            assert!(!res.passed());
            assert!(
                log.entries()
                    .iter()
                    .any(|e| { e.addr == 0x0040_0000 + 7 * 8 && (e.xor_mask & (1 << 13)) != 0 })
            );
        }
        {
            let mut faulty = FaultyMemoryBus::new(
                &mut base,
                FaultKind::StuckAtOne {
                    target_index: 19,
                    mask: 1 << 42,
                },
            );
            let mut log = ErrorLog::<16>::new();
            let res = run_single_test(
                &mut faulty,
                TestId::MovInv55Aa,
                TestSuite::FastSmoke,
                1,
                &mut log,
                &mut |_| {},
            );
            assert!(!res.passed());
            assert!(
                log.entries()
                    .iter()
                    .any(|e| { e.addr == 0x0040_0000 + 19 * 8 && (e.xor_mask & (1 << 42)) != 0 })
            );
        }
    }

    #[test]
    fn detects_address_line_aliasing_and_bit_flip() {
        let mut buf = [0u64; 64];
        let mut base = SliceMemoryBus::new(&mut buf, 0x0080_0000);
        {
            let mut faulty =
                FaultyMemoryBus::new(&mut base, FaultKind::AddressAlias { alias_mask: 0x08 });
            let mut log = ErrorLog::<16>::new();
            let res = run_single_test(
                &mut faulty,
                TestId::AddressOwn,
                TestSuite::FastSmoke,
                1,
                &mut log,
                &mut |_| {},
            );
            assert!(!res.passed());
            assert!(!log.is_empty());
        }
        {
            let mut faulty =
                FaultyMemoryBus::new(&mut base, FaultKind::AddressAlias { alias_mask: 0x10 });
            let mut log = ErrorLog::<16>::new();
            let res = run_single_test(
                &mut faulty,
                TestId::AddressWalking,
                TestSuite::FastSmoke,
                1,
                &mut log,
                &mut |_| {},
            );
            assert!(!res.passed());
        }
        {
            let mut faulty = FaultyMemoryBus::new(
                &mut base,
                FaultKind::BitFlip {
                    target_index: 8,
                    mask: 1 << 3,
                },
            );
            let mut log = ErrorLog::<16>::new();
            let res = run_single_test(
                &mut faulty,
                TestId::RowhammerStress,
                TestSuite::Extended,
                1,
                &mut log,
                &mut |_| {},
            );
            assert!(!res.passed());
        }
    }

    #[test]
    fn error_log_saturates_cleanly_when_full() {
        let mut log = ErrorLog::<2>::new();
        for i in 0..5u64 {
            log.push(MemoryError {
                test: TestId::MovInvZeroOne,
                addr: 0x1000 + i * 8,
                expected: 0,
                actual: 1,
                xor_mask: 1,
                bit_width: 64,
            });
        }
        assert_eq!(log.entries().len(), 2);
        assert_eq!(log.total_errors(), 5);
        assert!(log.overflowed());
    }
}

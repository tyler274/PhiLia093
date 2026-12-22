//! Deterministic `#![no_std]` PRNG primitives for randomized memory tests.

/// `SplitMix64` stateless-mixing PRNG used for seeding and fast sequences.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Creates a new `SplitMix64` generator from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advances the generator and returns the next 64-bit pseudorandom word.
    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// `Xoshiro256++` fast, full-period 256-bit state PRNG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xoshiro256PlusPlus {
    s: [u64; 4],
}

impl Xoshiro256PlusPlus {
    /// Seeds a `Xoshiro256++` instance using `SplitMix64`.
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        let mut sm = SplitMix64::new(seed);
        let s0 = sm.next_u64();
        let s1 = sm.next_u64();
        let s2 = sm.next_u64();
        let s3 = sm.next_u64();
        // Ensure state is never all-zero even for pathological inputs.
        if (s0 | s1 | s2 | s3) == 0 {
            Self {
                s: [1, 0x9E37_79B9_7F4A_7C15, 0xBF58_476D_1CE4_E5B9, 1],
            }
        } else {
            Self {
                s: [s0, s1, s2, s3],
            }
        }
    }

    /// Advances the generator and returns the next 64-bit pseudorandom word.
    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[0]
            .wrapping_add(self.s[3])
            .rotate_left(23)
            .wrapping_add(self.s[0]);

        let t = self.s[1] << 17;

        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];

        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);

        result
    }
}

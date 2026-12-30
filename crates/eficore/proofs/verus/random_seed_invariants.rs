// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Unbounded Verus SMT proofs for PhiLia093 random_seed entropy-gate and
// zeroization invariants (matching crates/eficore/src/random_seed.rs):
//   - Undersized (< 32 B) and oversized (> 32 B) rejection for all lengths
//   - All-zero and uniform-byte rejection for all 32-byte samples
//   - Repeated 8-byte stuck-word rejection for all non-uniform 32-byte samples
//   - Prior-stage size cap (> 512 B) and prior-prefix replay rejection
//   - Wire-table length upper bound (`4 + fresh + prev <= MAX_RANDOM_SEED_TABLE_LEN`)
//   - Zeroization postcondition and idempotence for arbitrary buffer lengths
//   - Non-vacuous valid witness and necessity counterexamples
//
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod entropy_gate_model {
    use vstd::prelude::*;

    pub spec const EFI_RANDOM_SEED_SIZE: nat = 32;
    pub spec const STUCK_WORD_BYTES: nat = 8;
    pub spec const MIN_DISTINCT_BYTES: nat = 4;
    pub spec const MAX_PREV_RANDOM_SEED_SIZE: nat = 512;
    pub spec const MAX_RANDOM_SEED_TABLE_LEN: nat = 4 + EFI_RANDOM_SEED_SIZE + MAX_PREV_RANDOM_SEED_SIZE;

    pub enum SeedVerdict {
        Ok,
        Undersized,
        Oversized,
        AllZero,
        UniformByte,
        RepeatedWord,
        LowDiversity,
        PriorTooLarge,
        MatchesPriorPrefix,
    }

    pub open spec fn is_all_zero(s: Seq<u8>) -> bool {
        forall|i: int| 0 <= i && i < s.len() ==> s[i] == 0u8
    }

    pub open spec fn is_uniform(s: Seq<u8>) -> bool {
        s.len() > 0 && forall|i: int| 0 <= i && i < s.len() ==> #[trigger] s[i] == s[0]
    }

    /// True when every aligned 8-byte chunk matches the leading 8-byte chunk.
    pub open spec fn is_repeated_8byte_word(s: Seq<u8>) -> bool {
        s.len() >= STUCK_WORD_BYTES as int
            && (s.len() as nat) % STUCK_WORD_BYTES == 0
            && forall|i: int|
                STUCK_WORD_BYTES as int <= i && i < s.len()
                    ==> #[trigger] s[i] == s[i % (STUCK_WORD_BYTES as int)]
    }

    /// Unbounded witness predicate: `s` contains at least 4 pairwise-distinct byte values.
    pub open spec fn has_min_distinct_bytes(s: Seq<u8>) -> bool {
        exists|i0: int, i1: int, i2: int, i3: int|
            0 <= i0 && i0 < s.len()
            && 0 <= i1 && i1 < s.len()
            && 0 <= i2 && i2 < s.len()
            && 0 <= i3 && i3 < s.len()
            && s[i0] != s[i1] && s[i0] != s[i2] && s[i0] != s[i3]
            && s[i1] != s[i2] && s[i1] != s[i3]
            && s[i2] != s[i3]
    }

    pub open spec fn validate_fresh_spec(sample: Seq<u8>) -> SeedVerdict {
        if (sample.len() as nat) < EFI_RANDOM_SEED_SIZE {
            SeedVerdict::Undersized
        } else if (sample.len() as nat) > EFI_RANDOM_SEED_SIZE {
            SeedVerdict::Oversized
        } else if is_uniform(sample) {
            if sample[0] == 0u8 {
                SeedVerdict::AllZero
            } else {
                SeedVerdict::UniformByte
            }
        } else if is_repeated_8byte_word(sample) {
            SeedVerdict::RepeatedWord
        } else if !has_min_distinct_bytes(sample) {
            SeedVerdict::LowDiversity
        } else {
            SeedVerdict::Ok
        }
    }

    pub open spec fn matches_prior_prefix(fresh: Seq<u8>, prev: Seq<u8>) -> bool {
        prev.len() >= fresh.len()
            && forall|i: int| 0 <= i && i < fresh.len() ==> #[trigger] prev[i] == fresh[i]
    }

    pub open spec fn validate_and_encode_spec(
        fresh: Seq<u8>,
        prev: Option<Seq<u8>>,
    ) -> SeedVerdict {
        let fv = validate_fresh_spec(fresh);
        match fv {
            SeedVerdict::Ok => match prev {
                None => SeedVerdict::Ok,
                Some(p) => {
                    if (p.len() as nat) > MAX_PREV_RANDOM_SEED_SIZE {
                        SeedVerdict::PriorTooLarge
                    } else if matches_prior_prefix(fresh, p) {
                        SeedVerdict::MatchesPriorPrefix
                    } else {
                        SeedVerdict::Ok
                    }
                }
            },
            _ => fv,
        }
    }

    pub open spec fn zeroize_seq(s: Seq<u8>) -> Seq<u8> {
        Seq::new(s.len(), |_i: int| 0u8)
    }

    /// Any sample shorter than 32 bytes is rejected as `Undersized`.
    pub proof fn lemma_undersized_rejected(sample: Seq<u8>)
        requires
            (sample.len() as nat) < EFI_RANDOM_SEED_SIZE,
        ensures
            validate_fresh_spec(sample) == SeedVerdict::Undersized,
    {
    }

    /// Any sample longer than 32 bytes is rejected as `Oversized`.
    pub proof fn lemma_oversized_rejected(sample: Seq<u8>)
        requires
            (sample.len() as nat) > EFI_RANDOM_SEED_SIZE,
        ensures
            validate_fresh_spec(sample) == SeedVerdict::Oversized,
    {
    }

    /// Any all-zero 32-byte sample is rejected as `AllZero`.
    pub proof fn lemma_all_zero_rejected(sample: Seq<u8>)
        requires
            (sample.len() as nat) == EFI_RANDOM_SEED_SIZE,
            is_all_zero(sample),
        ensures
            validate_fresh_spec(sample) == SeedVerdict::AllZero,
    {
        assert(sample[0] == 0u8);
        assert(is_uniform(sample));
    }

    /// Any uniform non-zero 32-byte sample is rejected as `UniformByte`.
    pub proof fn lemma_uniform_nonzero_rejected(sample: Seq<u8>)
        requires
            (sample.len() as nat) == EFI_RANDOM_SEED_SIZE,
            is_uniform(sample),
            sample[0] != 0u8,
        ensures
            validate_fresh_spec(sample) == SeedVerdict::UniformByte,
    {
    }

    /// Any non-uniform 32-byte sample repeating its first 8-byte word is rejected as `RepeatedWord`.
    pub proof fn lemma_repeated_word_rejected(sample: Seq<u8>)
        requires
            (sample.len() as nat) == EFI_RANDOM_SEED_SIZE,
            !is_uniform(sample),
            is_repeated_8byte_word(sample),
        ensures
            validate_fresh_spec(sample) == SeedVerdict::RepeatedWord,
    {
    }

    /// Prior-stage seeds exceeding 512 bytes are rejected as `PriorTooLarge`.
    pub proof fn lemma_prior_too_large_rejected(fresh: Seq<u8>, prev: Seq<u8>)
        requires
            validate_fresh_spec(fresh) == SeedVerdict::Ok,
            (prev.len() as nat) > MAX_PREV_RANDOM_SEED_SIZE,
        ensures
            validate_and_encode_spec(fresh, Some(prev)) == SeedVerdict::PriorTooLarge,
    {
    }

    /// Any fresh seed matching the leading bytes of the prior-stage seed is rejected.
    pub proof fn lemma_prior_prefix_replay_rejected(fresh: Seq<u8>, prev: Seq<u8>)
        requires
            validate_fresh_spec(fresh) == SeedVerdict::Ok,
            (prev.len() as nat) <= MAX_PREV_RANDOM_SEED_SIZE,
            matches_prior_prefix(fresh, prev),
        ensures
            validate_and_encode_spec(fresh, Some(prev)) == SeedVerdict::MatchesPriorPrefix,
    {
    }

    /// Accepted handoffs always fit strictly inside `MAX_RANDOM_SEED_TABLE_LEN`.
    pub proof fn lemma_accepted_table_len_bounded(fresh: Seq<u8>, prev: Option<Seq<u8>>)
        requires
            validate_and_encode_spec(fresh, prev) == SeedVerdict::Ok,
        ensures
            (fresh.len() as nat) == EFI_RANDOM_SEED_SIZE,
            has_min_distinct_bytes(fresh),
            !is_uniform(fresh),
            !is_repeated_8byte_word(fresh),
            ({
                let prev_len: nat = match prev {
                    None => 0,
                    Some(p) => p.len() as nat,
                };
                4 + (fresh.len() as nat) + prev_len <= MAX_RANDOM_SEED_TABLE_LEN
            }),
    {
    }

    /// Zeroization preserves length, sets every byte to zero, and is idempotent for all lengths.
    pub proof fn lemma_zeroize_all_zero_and_idempotent(s: Seq<u8>)
        ensures
            zeroize_seq(s).len() == s.len(),
            is_all_zero(zeroize_seq(s)),
            zeroize_seq(zeroize_seq(s)) == zeroize_seq(s),
    {
        assert(zeroize_seq(zeroize_seq(s)) =~= zeroize_seq(s));
    }

    /// Non-vacuous inhabitation witness (accepted 32-byte seed) and necessity counterexamples.
    pub proof fn lemma_random_seed_witness_and_counterexamples()
        ensures
            ({
                let valid = Seq::new(32, |i: int| i as u8);
                let uniform = Seq::new(32, |_i: int| 0xA5u8);
                let rep = Seq::new(32, |i: int| (i % 8) as u8);
                validate_fresh_spec(valid) == SeedVerdict::Ok
                    && validate_fresh_spec(uniform) == SeedVerdict::UniformByte
                    && validate_fresh_spec(rep) == SeedVerdict::RepeatedWord
                    && validate_and_encode_spec(valid, Some(valid)) == SeedVerdict::MatchesPriorPrefix
            }),
    {
        let valid = Seq::new(32, |i: int| i as u8);
        assert(valid[0] == 0u8 && valid[1] == 1u8 && valid[2] == 2u8 && valid[3] == 3u8);
        assert(has_min_distinct_bytes(valid));
        assert(!is_uniform(valid));
        assert(valid[8] != valid[0]);
        assert(!is_repeated_8byte_word(valid));
        assert(validate_fresh_spec(valid) == SeedVerdict::Ok);

        let uniform = Seq::new(32, |_i: int| 0xA5u8);
        assert(is_uniform(uniform) && uniform[0] != 0u8);

        let rep = Seq::new(32, |i: int| (i % 8) as u8);
        assert(rep[0] != rep[1]);
        assert(!is_uniform(rep));
        assert(is_repeated_8byte_word(rep));

        assert(matches_prior_prefix(valid, valid));
    }
}

fn main() {}

} // verus!

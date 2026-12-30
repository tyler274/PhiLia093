use vstd::prelude::*;

verus! {

spec const MAX_ROLLBACK_ENVIRONMENTS: usize = 64;

spec fn clamped_rollback_limit(requested: usize) -> usize {
    if requested <= MAX_ROLLBACK_ENVIRONMENTS {
        requested
    } else {
        MAX_ROLLBACK_ENVIRONMENTS
    }
}

proof fn lemma_rollback_limit_never_exceeds_max(requested: usize)
    ensures
        clamped_rollback_limit(requested) <= MAX_ROLLBACK_ENVIRONMENTS,
        clamped_rollback_limit(requested) <= requested,
{
}

spec fn decimal_step_ok(acc: u64, digit: u8) -> bool {
    digit >= 48 && digit <= 57 && acc <= (u64::MAX - ((digit - 48) as u64)) / 10
}

spec fn decimal_step(acc: u64, digit: u8) -> u64 {
    (acc * 10 + ((digit - 48) as u64)) as u64
}

proof fn lemma_decimal_step_no_overflow(acc: u64, digit: u8)
    requires
        decimal_step_ok(acc, digit),
    ensures
        acc as int * 10 + (digit as int - 48) <= u64::MAX as int,
        decimal_step(acc, digit) as int == acc as int * 10 + (digit as int - 48),
{
}

spec fn mirror_zeroize_spec(failed_attempt: bool, cleared_before_next: bool) -> bool {
    !failed_attempt || cleared_before_next
}

proof fn lemma_mirror_reuse_never_leaks_stale_bytes(failed_attempt: bool)
    ensures
        mirror_zeroize_spec(failed_attempt, true),
        !mirror_zeroize_spec(true, false),
{
}

proof fn lemma_non_vacuity()
    ensures
        MAX_ROLLBACK_ENVIRONMENTS == 64,
        clamped_rollback_limit(128) == 64,
        clamped_rollback_limit(10) == 10,
        decimal_step_ok(4, 50),
        decimal_step(4, 50) == 42,
        !decimal_step_ok(u64::MAX, 49),
{
}

} // verus!

fn main() {}

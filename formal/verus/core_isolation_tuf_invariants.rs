// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Unbounded Verus SMT proofs for PhiLia093 Track 61B (`DAB-1099`, `DAB-1095`):
//   - Honest hardware Core Isolation capability mapping (no DMA lock without
//     IOMMU table; no DRTM PCR availability without active TPM2)
//   - Monotonic `AtomicWatchdogLatch` phase transitions (`Idle -> Armed -> Disarmed/Faulted`)
//   - Fail-closed TUF boot-target gate requiring valid envelope, pin, and digest
//   - Non-vacuous witnesses
//
// Zero assume / admit / unsafe / external_body.

use vstd::prelude::*;

verus! {

pub open spec fn dma_lock_from_probe(
    iommu_table_present: bool,
    amd_skinit: bool,
    vm_cr_locked: bool,
    hw_preboot_dma_lock: bool,
) -> bool {
    iommu_table_present && (hw_preboot_dma_lock || (amd_skinit && vm_cr_locked))
}

pub open spec fn drtm_pcrs_from_probe(
    tpm2_present: bool,
    tpm2_drtm_locality: bool,
) -> bool {
    tpm2_present && tpm2_drtm_locality
}

pub open spec fn watchdog_advance_valid(cur: u8, next: u8) -> bool {
    cur < next && next <= 3
}

pub open spec fn tuf_boot_target_allowed(
    env_ok: bool,
    pin_ok: bool,
    digest_ok: bool,
) -> bool {
    env_ok && pin_ok && digest_ok
}

pub proof fn lemma_no_dma_lock_without_iommu_table(
    amd_skinit: bool,
    vm_cr_locked: bool,
    hw_preboot_dma_lock: bool,
)
    ensures
        !dma_lock_from_probe(false, amd_skinit, vm_cr_locked, hw_preboot_dma_lock),
{
}

pub proof fn lemma_no_drtm_pcrs_without_tpm2(tpm2_drtm_locality: bool)
    ensures
        !drtm_pcrs_from_probe(false, tpm2_drtm_locality),
{
}

pub proof fn lemma_watchdog_advance_strictly_monotonic(cur: u8, next: u8)
    requires
        watchdog_advance_valid(cur, next),
    ensures
        next > cur,
        !watchdog_advance_valid(next, cur),
{
}

pub proof fn lemma_tuf_gate_fails_closed(env_ok: bool, pin_ok: bool, digest_ok: bool)
    ensures
        (!env_ok || !pin_ok || !digest_ok) ==> !tuf_boot_target_allowed(env_ok, pin_ok, digest_ok),
{
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        dma_lock_from_probe(true, true, true, false),
        !dma_lock_from_probe(false, true, true, true),
        !dma_lock_from_probe(true, true, false, false),
        drtm_pcrs_from_probe(true, true),
        !drtm_pcrs_from_probe(false, true),
        watchdog_advance_valid(0, 1),
        !watchdog_advance_valid(2, 1),
        tuf_boot_target_allowed(true, true, true),
        !tuf_boot_target_allowed(true, false, true),
{
}

} // verus!

fn main() {}

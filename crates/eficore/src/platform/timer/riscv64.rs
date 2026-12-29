use crate::platform::timer::TickFrequency;

/// Reads the RISC-V 64 `time` CSR counter and returns the value.
pub fn ticks() -> u64 {
    eficore_abi::timer::rdtime()
}

/// Returns the platform timer frequency (`0` until firmware or DTB supplies `timebase-frequency`).
pub fn frequency() -> TickFrequency {
    TickFrequency::Hardware(0)
}

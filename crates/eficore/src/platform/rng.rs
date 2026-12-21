//! Safe `EFI_RNG_PROTOCOL` random seed handoff via `LINUX_EFI_RANDOM_SEED_TABLE_GUID`.

use log::{info, warn};
use philia093::rng::{
    EFI_RANDOM_SEED_SIZE, LINUX_EFI_RANDOM_SEED_TABLE_GUID_BYTES, MAX_PREV_RANDOM_SEED_SIZE,
    MAX_RANDOM_SEED_TABLE_LEN, encode_linux_efi_random_seed, parse_prev_random_seed_len,
    zeroize_slice,
};
use uefi::proto::rng::{Rng, RngAlgorithmType};
use uefi_raw::{Guid, Status};

/// UEFI configuration table GUID for the Linux EFI random seed table.
pub const LINUX_EFI_RANDOM_SEED_TABLE_GUID: Guid =
    Guid::from_bytes(LINUX_EFI_RANDOM_SEED_TABLE_GUID_BYTES);

/// Owned `ACPI_RECLAIM` random seed configuration table entry (restored and freed on `Drop`).
pub struct InstalledRandomSeed {
    _page: eficore_abi::philia::HandoffPage,
    seed_bytes: usize,
    prior_bytes: usize,
}

impl InstalledRandomSeed {
    /// Queries `EFI_RNG_PROTOCOL` (preferring `RAW`, falling back to firmware default algorithm),
    /// appends any bounded prior-stage seed already present under
    /// [`LINUX_EFI_RANDOM_SEED_TABLE_GUID`], and installs the table in `ACPI_RECLAIM` memory.
    ///
    /// Returns `None` without failing boot when `EFI_RNG_PROTOCOL` is absent or unavailable.
    /// Never logs seed bytes.
    #[must_use]
    pub fn install_from_firmware() -> Option<Self> {
        let Ok(handle) = uefi::boot::get_handle_for_protocol::<Rng>() else {
            info!("rng_seed: EFI_RNG_PROTOCOL unavailable; skipping random seed handoff");
            return None;
        };
        let mut rng = match uefi::boot::open_protocol_exclusive::<Rng>(handle) {
            Ok(proto) => proto,
            Err(err) => {
                warn!("rng_seed: unable to open EFI_RNG_PROTOCOL: {err}");
                return None;
            }
        };

        let mut fresh = [0u8; EFI_RANDOM_SEED_SIZE];
        let raw_result = rng.get_rng(Some(RngAlgorithmType::ALGORITHM_RAW), &mut fresh);
        let rng_result = match raw_result {
            Ok(()) => Ok(()),
            Err(err) if err.status() == Status::UNSUPPORTED => rng.get_rng(None, &mut fresh),
            Err(err) => Err(err),
        };
        if let Err(err) = rng_result {
            zeroize_slice(&mut fresh);
            warn!("rng_seed: EFI_RNG_PROTOCOL::get_rng failed: {err}");
            return None;
        }
        drop(rng);

        let mut prev_buf = [0u8; MAX_PREV_RANDOM_SEED_SIZE];
        let prior_bytes = read_prior_seed(&mut prev_buf);
        let prev_opt = (prior_bytes > 0).then_some(&prev_buf[..prior_bytes]);

        let mut table_buf = [0u8; MAX_RANDOM_SEED_TABLE_LEN];
        let Some(table_len) = encode_linux_efi_random_seed(&fresh, prev_opt, &mut table_buf) else {
            zeroize_slice(&mut fresh);
            zeroize_slice(&mut prev_buf);
            warn!("rng_seed: unable to encode linux_efi_random_seed table");
            return None;
        };

        let install_res = eficore_abi::philia::HandoffPage::install(
            &LINUX_EFI_RANDOM_SEED_TABLE_GUID,
            &table_buf[..table_len],
        );

        // Clear all stack copies immediately regardless of install outcome.
        zeroize_slice(&mut fresh);
        zeroize_slice(&mut prev_buf);
        zeroize_slice(&mut table_buf);

        match install_res {
            Ok(page) => {
                let seed_bytes = EFI_RANDOM_SEED_SIZE + prior_bytes;
                info!(
                    "rng_seed: installed linux_efi_random_seed table (bytes={seed_bytes}, prior={prior_bytes})"
                );
                Some(Self {
                    _page: page,
                    seed_bytes,
                    prior_bytes,
                })
            }
            Err(err) => {
                warn!("rng_seed: unable to install random seed configuration table: {err}");
                None
            }
        }
    }

    /// Total entropy byte count installed (fresh + prior stage).
    #[must_use]
    pub const fn seed_bytes(&self) -> usize {
        self.seed_bytes
    }

    /// Prior-stage entropy byte count preserved in the table.
    #[must_use]
    pub const fn prior_bytes(&self) -> usize {
        self.prior_bytes
    }
}

fn read_prior_seed(dst: &mut [u8; MAX_PREV_RANDOM_SEED_SIZE]) -> usize {
    let ptr = uefi::system::with_config_table(|tables| {
        tables
            .iter()
            .find(|e| e.guid == LINUX_EFI_RANDOM_SEED_TABLE_GUID)
            .map(|e| e.address)
    });
    let Some(ptr) = ptr else {
        return 0;
    };
    if ptr.is_null() {
        return 0;
    }
    let addr = ptr as usize;
    let mut header = [0u8; 4];
    eficore_abi::philia::copy_phys_bytes(addr, &mut header);
    let Some(len) = parse_prev_random_seed_len(&header) else {
        return 0;
    };
    let Some(bits_addr) = addr.checked_add(4) else {
        return 0;
    };
    eficore_abi::philia::copy_phys_bytes(bits_addr, &mut dst[..len]);
    len
}

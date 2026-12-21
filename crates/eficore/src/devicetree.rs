//! Pure-safe FDT header validation wrapping [`eficore_abi::devicetree::InstalledDeviceTree`].

use anyhow::{Result, bail};
use eficore_abi::devicetree::InstalledDeviceTree;
use philia093::fdt::{parse_and_validate_fdt_header, validate_surface_pro_11_dtb};

/// A devicetree that is installed for the image that is about to start.
///
/// When dropped (after the image returned or failed to start), the firmware's previous
/// devicetree table is restored and the backing pages are freed.
pub struct DeviceTree {
    _installed: InstalledDeviceTree,
}

impl DeviceTree {
    /// Checks that `dtb` has a valid, bounds-checked FDT v16/v17 header.
    fn validate(dtb: &[u8]) -> Result<()> {
        if let Err(err) = parse_and_validate_fdt_header(dtb) {
            bail!(
                "the devicetree ({} bytes) is not valid: {:?}",
                dtb.len(),
                err
            );
        }
        Ok(())
    }

    /// Validates and installs `dtb` as the devicetree of the machine until dropped.
    pub fn install(dtb: &[u8]) -> Result<Self> {
        Self::validate(dtb)?;
        Ok(Self {
            _installed: InstalledDeviceTree::install(dtb)?,
        })
    }

    /// Validates a Microsoft Surface Pro 11 (`X1E80100`, `denali-oled`) DTB (header plus required
    /// root `compatible` strings) and installs it via `EFI_DT_FIXUP_PROTOCOL` / `DTB_TABLE_GUID`.
    pub fn install_surface_pro_11(dtb: &[u8]) -> Result<Self> {
        if let Err(err) = validate_surface_pro_11_dtb(dtb) {
            bail!("Surface Pro 11 X1E80100 devicetree rejected: {:?}", err);
        }
        Ok(Self {
            _installed: InstalledDeviceTree::install(dtb)?,
        })
    }
}

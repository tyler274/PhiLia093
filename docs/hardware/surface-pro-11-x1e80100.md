# Microsoft Surface Pro 11 (`X1E80100`, `denali-oled`) — `aarch64-unknown-uefi` DTB Handoff Notes

Reference notes for booting **PhiLia093** (`aarch64-unknown-uefi`) on Microsoft Surface Pro 11th Edition (Qualcomm Snapdragon X Elite 12-core `X1E80100`).

## Device Tree Selection & Validation

- **Default DTB basename**: `x1e80100-microsoft-denali-oled.dtb`
- **ESP search order**:
  1. `\EFI\philia093\dtb\qcom\x1e80100-microsoft-denali-oled.dtb`
  2. `\EFI\philia093\dtb\x1e80100-microsoft-denali-oled.dtb`
  3. `\dtb\qcom\x1e80100-microsoft-denali-oled.dtb`
- **Required root `compatible` strings**: `microsoft,denali-oled`, `microsoft,denali`, `qcom,x1e80100`
- **Validation**: `philia093::fdt::validate_surface_pro_11_dtb` verifies the full 40-byte FDT v16/v17 header (magic, `totalsize`, version ordering, alignment, and overflow-free bounds for `mem_rsvmap`, `dt_struct`, and `dt_strings`) and checks the root node `compatible` stringlist without heap allocation.
- **Installation & Fixup**: `eficore::devicetree::DeviceTree::install_surface_pro_11` reuses `eficore_abi::devicetree::InstalledDeviceTree`, which allocates `ACPI_RECLAIM` pages, invokes `EFI_DT_FIXUP_PROTOCOL` (`e617d64c-fe08-46da-f4dc-bbd5870c7300`) when firmware exposes it, installs `DTB_TABLE_GUID` (`b1b621d5-f19c-41a5-830b-d9152c69aae0`), and restores/frees on `Drop`.

## HiDPI OLED GOP Scaling (`samsung,atna30dw01`)

- Native panel: `2880x1920` (3:2 PixelSense Flow OLED, `samsung,atna30dw01`).
- `philia093::fdt::recommended_gop_scale(width, height)` returns `2` (`2x` HiDPI) for `2880x1920` and guarantees output in `1..=3` across all display modes.

## Qualcomm `X1E80100` EL2 Handoff Notes

- **CPU/SoC**: Oryon `aarch64`, 3 clusters x 4 cores, ARMv8.7/EL2, CPPC/PSCI/SCMI.
- **Exception Level (`SurfaceEl2HandoffPolicy`)**:
  - Windows-on-ARM firmware may hand off in **EL1** rather than **EL2** unless an EL2 launcher/unlock chain is active.
  - `PreserveEl2` boots in the firmware-provided exception level; `RequireEl2ForKvm` gates KVM/nested virtualization bring-up.
- **Key Subsystems**:
  - Adreno X1-85 GPU (`drm-msm` + Turnip/Vulkan)
  - Hexagon NPU
  - FastConnect 7800 (`qcom,wcn7850-pmu`, `ath12k` Wi-Fi 7 + BT 5.4)
  - Dual USB4 / USB-C PD + DP Alt Mode (`qcom,x1e80100-pmic-glink`)
  - Audio (`qcom,wcd9385-codec` / `qcom,x1e80100-sndcard`)
  - PCIe Gen4 M.2 2230 NVMe
  - Surface Aggregator Module (`SAM`) EC/battery/keyboard/lid/thermal
  - Touch/pen HID

## Hardware Verification Status

- `[hardware-blocked]` Live `aarch64-unknown-uefi` boot, `EFI_DT_FIXUP_PROTOCOL` invocation, OLED GOP visual output, and EL2 exception-level probing require physical Surface Pro 11 (`X1E80100`, `denali-oled`) hardware (`DAB-638`).

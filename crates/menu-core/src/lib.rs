//! Pure-safe `#![no_std]` state machine, theming, layout, attestation footer,
//! and console-fallback policy for the PhiLia093 Elysia boot menu.
//!
//! All UEFI protocol calls stay in the bootloader binary crate; this crate
//! enforces `#![forbid(unsafe_code)]` with zero external dependencies so every
//! invariant is testable on the host and provable with Kani.

#![forbid(unsafe_code)]
#![no_std]
#![warn(missing_docs)]

extern crate alloc;

pub mod attestation;
pub mod badges;
pub mod console_fallback;
pub mod eac_runtime;
pub mod layout;
pub mod rollback;
pub mod state;
pub mod theme;

#[cfg(kani)]
mod kani_proofs;

pub use attestation::{AttestationSummary, IommuPosture, SecureBootPosture};
pub use badges::{BadgeInput, BadgeKind, EntryBadge, classify_badges};
pub use console_fallback::{
    ConsoleAvailability, MenuBackendKind, MenuBackendPlan, RequestedMenuStyle, choose_menu_backend,
};
pub use eac_runtime::{
    EAC_WARN_BLOCKLIST_EPOCH, EAC_WARN_CMDLINE_OVERRIDE, EAC_WARN_DMA_UNLOCKED,
    EAC_WARN_KARL_MISSING, EAC_WARN_PCR_MASK, EAC_WARN_SECURE_BOOT, EAC_WARN_TPM2_ABSENT,
    EacEnforcementError, EacEnforcementOutcome, EacRuntimeObservations, EacRuntimePolicy,
    evaluate_eac_runtime, verify_karl_handoff_slot,
};
pub use layout::{
    HEADER_GAP_CELLS, HOTKEY_BAR_MAX_COLS, LayoutMetrics, LayoutRequest, MAX_FRAMEBUFFER_DIM,
    MAX_MENU_ENTRIES, MenuScaleMode, checked_scroll_window, compute_scale, is_valid_fb_request,
    scroll_window,
};
pub use rollback::{
    AtomicRollbackSelection, MAX_ROLLBACK_MENU_ENTRIES, RollbackMenuAction, RollbackMenuEntry,
    RollbackSubmenuState,
};
pub use state::{
    MAX_CMDLINE_LEN, MAX_SEARCH_LEN, MenuEntryMeta, MenuKey, MenuMode, MenuOutcome, MenuState,
    PowerAction,
};
pub use theme::{
    DEFAULT_MENU_TITLE, MenuPalette, MenuThemeId, PaletteOverrides, Rgb, contrast_ratio_x100,
    parse_hex_rgb, relative_luminance_x10000,
};

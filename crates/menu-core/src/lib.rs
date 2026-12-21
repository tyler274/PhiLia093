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
pub mod layout;
pub mod state;
pub mod theme;

#[cfg(kani)]
mod kani_proofs;

pub use attestation::{AttestationSummary, IommuPosture, SecureBootPosture};
pub use badges::{BadgeInput, BadgeKind, EntryBadge, classify_badges};
pub use console_fallback::{
    ConsoleAvailability, MenuBackendKind, MenuBackendPlan, RequestedMenuStyle, choose_menu_backend,
};
pub use layout::{
    HEADER_GAP_CELLS, LayoutMetrics, LayoutRequest, MenuScaleMode, compute_scale, scroll_window,
};
pub use state::{
    MAX_CMDLINE_LEN, MAX_SEARCH_LEN, MenuEntryMeta, MenuKey, MenuMode, MenuOutcome, MenuState,
    PowerAction,
};
pub use theme::{
    DEFAULT_MENU_TITLE, MenuPalette, MenuThemeId, PaletteOverrides, Rgb, contrast_ratio_x100,
    parse_hex_rgb, relative_luminance_x10000,
};

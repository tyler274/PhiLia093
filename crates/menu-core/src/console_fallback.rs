//! Console availability and GOP fallback policy addressing INSYDE H2O
//! `SimpleTextOutputProtocol` / `ConOut` acquisition failures (upstream `#96`).
//!
//! Some UEFI firmware leaves `EFI_SYSTEM_TABLE.ConOut` unavailable while the
//! Graphics Output Protocol (GOP) framebuffer is active. Instead of silently
//! no-oping the text menu, the policy promotes directly to the graphical GOP
//! menu and records a diagnostic warning.

/// Menu style requested by configuration or CLI flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestedMenuStyle {
    /// Numbered text menu printed through the logger.
    Basic,
    /// Full-screen `SimpleTextOutputProtocol` menu.
    Simple,
    /// GOP framebuffer graphical menu.
    Graphical,
}

/// Concrete backend chosen after checking live firmware console protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuBackendKind {
    /// Numbered text menu over `ConOut`.
    Basic,
    /// Full-screen menu over `ConOut`.
    Simple,
    /// Framebuffer menu over GOP.
    Graphical,
    /// Neither `ConOut` nor GOP is available; boot default honestly without hanging.
    HeadlessDefault,
}

/// Observed firmware console capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleAvailability {
    /// True when `ConOut` (`SimpleTextOutputProtocol`) is usable.
    pub stdout_ok: bool,
    /// True when at least one GOP framebuffer output can be opened.
    pub gop_ok: bool,
}

/// Resolved menu backend plan with optional diagnostic fallback warning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MenuBackendPlan {
    /// Selected backend to execute.
    pub backend: MenuBackendKind,
    /// Non-null when firmware forced a fallback (for serial/on-screen warning).
    pub warning: Option<&'static str>,
    /// True when `ConOut` was unavailable and GOP took over.
    pub conout_fallback: bool,
}

/// Chooses the safest visible menu backend for `requested` and `avail`.
///
/// Guarantees that when `ConOut` is unavailable (`!avail.stdout_ok`) and GOP
/// is present (`avail.gop_ok`), the menu ALWAYS promotes to `Graphical` with
/// an explicit warning rather than silently displaying nothing.
#[must_use]
pub const fn choose_menu_backend(
    requested: RequestedMenuStyle,
    avail: ConsoleAvailability,
) -> MenuBackendPlan {
    match requested {
        RequestedMenuStyle::Graphical => {
            if avail.gop_ok {
                MenuBackendPlan {
                    backend: MenuBackendKind::Graphical,
                    warning: if avail.stdout_ok {
                        None
                    } else {
                        Some("ConOut unavailable; running graphical GOP menu without text console")
                    },
                    conout_fallback: !avail.stdout_ok,
                }
            } else if avail.stdout_ok {
                MenuBackendPlan {
                    backend: MenuBackendKind::Simple,
                    warning: Some("GOP unavailable; falling back from graphical to simple menu"),
                    conout_fallback: false,
                }
            } else {
                MenuBackendPlan {
                    backend: MenuBackendKind::HeadlessDefault,
                    warning: Some("both GOP and ConOut unavailable; selecting default entry"),
                    conout_fallback: true,
                }
            }
        }
        RequestedMenuStyle::Simple => {
            if avail.stdout_ok {
                MenuBackendPlan {
                    backend: MenuBackendKind::Simple,
                    warning: None,
                    conout_fallback: false,
                }
            } else if avail.gop_ok {
                MenuBackendPlan {
                    backend: MenuBackendKind::Graphical,
                    warning: Some(
                        "ConOut unavailable (INSYDE/GOP fallback); promoting simple menu to graphical",
                    ),
                    conout_fallback: true,
                }
            } else {
                MenuBackendPlan {
                    backend: MenuBackendKind::HeadlessDefault,
                    warning: Some("both ConOut and GOP unavailable; selecting default entry"),
                    conout_fallback: true,
                }
            }
        }
        RequestedMenuStyle::Basic => {
            if avail.stdout_ok {
                MenuBackendPlan {
                    backend: MenuBackendKind::Basic,
                    warning: None,
                    conout_fallback: false,
                }
            } else if avail.gop_ok {
                MenuBackendPlan {
                    backend: MenuBackendKind::Graphical,
                    warning: Some(
                        "ConOut unavailable (INSYDE/GOP fallback); promoting basic menu to graphical",
                    ),
                    conout_fallback: true,
                }
            } else {
                MenuBackendPlan {
                    backend: MenuBackendKind::HeadlessDefault,
                    warning: Some("both ConOut and GOP unavailable; selecting default entry"),
                    conout_fallback: true,
                }
            }
        }
    }
}

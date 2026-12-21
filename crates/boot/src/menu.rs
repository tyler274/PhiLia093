use crate::entries::BootableEntry;
use crate::menu::basic::BasicMenu;
use crate::menu::graphical::{GraphicalMenu, GraphicalMenuOutcome};
use crate::menu::simple::SimpleMenu;
use alloc::string::String;
use anyhow::{Context, Result};
use core::time::Duration;
use eficore::bootloader_interface::BootloaderInterface;
use eficore::events::OwnedTimerEvent;
pub use eficore::events::wait_for_events;
use eficore::platform::timer::PlatformTimer;
use log::warn;
use philia093_config::{GraphicalMenuConfiguration, MenuStyle, menu_theme::MenuThemeConfiguration};
use philia093_menu_core::{
    AttestationSummary, ConsoleAvailability, MenuBackendKind, PowerAction, RequestedMenuStyle,
    choose_menu_backend,
};
use uefi::proto::console::gop::GraphicsOutput;
use uefi::proto::console::text::{Input, Key};

/// basic: A menu that prints the entries and selects them by number.
pub mod basic;

/// font: The bitmap font that the graphical menu draws text with.
mod font;

/// graphical: A crystalline Elysia menu drawn on the graphics output with search, badges,
/// multi-profile UKI sub-menus, live cmdline editor (read-only under `elysian-eac`),
/// attestation footer, and keyboard/mouse input.
pub mod graphical;

/// logo: The Love Elf mark that the graphical menu draws beside the PhiLia093 name.
mod logo;

/// simple: A full-screen menu that selects entries with the arrow keys.
pub mod simple;

/// How long a hidden menu waits for a key press before the default entry is booted.
const HIDDEN_MENU_KEY_WAIT: Duration = Duration::from_millis(100);

/// Result of displaying the boot menu.
pub enum MenuDispatch<'a> {
    /// Boot the selected entry, optionally with an overridden kernel command line
    /// (always `None` when `elysian-eac` enforces read-only mode).
    Boot {
        /// Selected bootable entry.
        entry: &'a BootableEntry,
        /// Optional edited command line.
        cmdline_override: Option<String>,
    },
    /// Execute a firmware setup, reboot, or poweroff hotkey request.
    Power(PowerAction),
}

/// A boot menu that can be shown to select an entry to boot.
pub trait BootMenu {
    /// Select an entry from `entries` to boot. If no entry is chosen before `timeout` passes,
    /// the default entry is selected. If `timeout` is zero, the default entry is selected
    /// without showing the menu. If `timeout` is [None], the menu waits for the user.
    fn select<'a>(
        &self,
        timeout: Option<Duration>,
        entries: &'a [BootableEntry],
    ) -> Result<&'a BootableEntry>;
}

/// Read a key from `input`, giving up once `timeout` passes.
/// If `timeout` is [None], this waits for a key indefinitely.
/// Returns the key that was pressed, or [None] if the timeout passed.
pub fn read_key(input: &mut Input, timeout: Option<Duration>) -> Result<Option<Key>> {
    // The event to wait for a key press.
    let key_event = input
        .wait_for_key_event()
        .context("unable to acquire key event")?;

    // Timer event for timeout, owned and closed by `OwnedTimerEvent`.
    let timer = OwnedTimerEvent::new().context("unable to create timer event")?;
    let events = [key_event];

    // Wait for a key until the timer triggers.
    // Store the result so that we can close the timer event without masking a read error.
    let result = (|| {
        // Without a timeout, the timer is never set, so it never triggers.
        if let Some(timeout) = timeout {
            timer
                .set_relative(timeout)
                .context("unable to set timeout timer")?;
        }

        loop {
            // Wait for either the key event or the timer event to trigger.
            if timer
                .wait_any(&events)
                .context("unable to wait for event")?
                .is_none()
            {
                return Ok(None);
            }

            // Some firmware signals the key event without a key being available.
            // In that case, keep waiting on the same timer so the timeout is not extended.
            if let Some(key) = input.read_key().context("unable to read key")? {
                return Ok(Some(key));
            }
        }
    })();

    // Close the timer event that we acquired without masking an error from reading the key.
    let close_event_result = timer.close().context("unable to close timer event");
    if result.is_err()
        && let Err(ref close_event_error) = close_event_result
    {
        warn!("unable to close timer event: {}", close_event_error);
    } else {
        close_event_result?;
    }

    result
}

/// Probes live `ConOut` and GOP availability to guard against INSYDE H2O firmware
/// where `SimpleTextOutputProtocol` is missing while GOP is active (upstream `#96`).
fn probe_console_availability() -> ConsoleAvailability {
    let stdout_ok = eficore::logger::has_output() && eficore::handle::stdout_handle().is_some();
    let gop_ok = uefi::boot::find_handles::<GraphicsOutput>()
        .map(|handles| !handles.is_empty())
        .unwrap_or(false);
    ConsoleAvailability { stdout_ok, gop_ok }
}

/// Shows a boot menu of the specified `style` to select a bootable entry or power action.
///
/// When `ConOut` is unavailable on firmware such as INSYDE H2O (upstream `#96`) and a GOP
/// framebuffer is present, this automatically promotes `simple` and `basic` styles to the
/// graphical GOP menu instead of silently printing nothing.
#[allow(clippy::too_many_arguments)]
pub fn select<'live>(
    timer: &'live PlatformTimer,
    timeout: Option<Duration>,
    menu_disabled: bool,
    style: MenuStyle,
    graphical: &GraphicalMenuConfiguration,
    theme: &MenuThemeConfiguration,
    attestation: AttestationSummary,
    entries: &'live [BootableEntry],
) -> Result<MenuDispatch<'live>> {
    // A hidden menu gives the user a moment to ask for the menu with a key press.
    let timeout = if timeout.is_some_and(|timeout| timeout.is_zero()) && !menu_disabled {
        match uefi::system::with_stdin(|input| read_key(input, Some(HIDDEN_MENU_KEY_WAIT))) {
            Ok(Some(_)) => None,
            Ok(None) => timeout,
            Err(error) => {
                warn!("unable to check for a key press: {:#}", error);
                timeout
            }
        }
    } else {
        timeout
    };

    // Notify the bootloader interface that we are about to display the menu.
    // This is only informational, so it should not prevent booting.
    if let Err(error) = BootloaderInterface::mark_menu(timer) {
        warn!(
            "unable to mark menu display in bootloader interface: {:#}",
            error
        );
    }

    let requested = match style {
        MenuStyle::Basic => RequestedMenuStyle::Basic,
        MenuStyle::Simple => RequestedMenuStyle::Simple,
        MenuStyle::Graphical => RequestedMenuStyle::Graphical,
    };
    let avail = probe_console_availability();
    let plan = choose_menu_backend(requested, avail);
    if let Some(warning) = plan.warning {
        warn!("{}", warning);
    }
    let mut attestation = attestation;
    attestation.conout_fallback = plan.conout_fallback;

    match plan.backend {
        MenuBackendKind::Basic => Ok(MenuDispatch::Boot {
            entry: BasicMenu.select(timeout, entries)?,
            cmdline_override: None,
        }),
        MenuBackendKind::Simple => Ok(MenuDispatch::Boot {
            entry: select_simple(timeout, entries)?,
            cmdline_override: None,
        }),
        MenuBackendKind::Graphical => {
            let menu = GraphicalMenu {
                enable_mouse: graphical.enable_mouse,
                enable_logo: graphical.enable_logo && theme.show_logo,
                enable_animation: graphical.enable_animation && theme.animate_logo,
                theme: theme.clone(),
                attestation,
            };
            match menu.select_dispatch(timeout, entries) {
                Ok(GraphicalMenuOutcome::Boot {
                    entry,
                    cmdline_override,
                }) => Ok(MenuDispatch::Boot {
                    entry,
                    cmdline_override,
                }),
                Ok(GraphicalMenuOutcome::Power(action)) => Ok(MenuDispatch::Power(action)),
                Err(error) => {
                    warn!(
                        "unable to show the graphical boot menu, using the simple menu: {:#}",
                        error
                    );
                    Ok(MenuDispatch::Boot {
                        entry: select_simple(timeout, entries)?,
                        cmdline_override: None,
                    })
                }
            }
        }
        MenuBackendKind::HeadlessDefault => {
            let default = entries
                .iter()
                .find(|entry| entry.is_default())
                .or_else(|| entries.first())
                .context("no default entry available")?;
            Ok(MenuDispatch::Boot {
                entry: default,
                cmdline_override: None,
            })
        }
    }
}

/// Shows the simple boot menu, or the basic boot menu if the console does not support it.
/// See [BootMenu::select] for how `timeout` is handled.
fn select_simple(timeout: Option<Duration>, entries: &[BootableEntry]) -> Result<&BootableEntry> {
    SimpleMenu.select(timeout, entries).or_else(|error| {
        warn!(
            "unable to show the simple boot menu, using the basic menu: {:#}",
            error
        );
        BasicMenu.select(timeout, entries)
    })
}

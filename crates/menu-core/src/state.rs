//! Pure-safe interactive boot menu state machine.
//!
//! Owns navigation, live `/` search filtering, multi-profile UKI sub-menus,
//! live `e` cmdline editing (strictly locked read-only under `elysian-eac`),
//! high-contrast toggling (`h`), and system hotkeys (`f`, `r`, `p`).

use alloc::string::String;
use alloc::vec::Vec;

/// Maximum length accepted by the interactive search bar.
pub const MAX_SEARCH_LEN: usize = 64;

/// Maximum length accepted by the live kernel command-line editor.
pub const MAX_CMDLINE_LEN: usize = 1024;

/// Minimal entry metadata consumed by [`MenuState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuEntryMeta {
    /// Human-readable entry title.
    pub title: String,
    /// Machine entry name or key.
    pub name: String,
    /// Bootloader interface entry id.
    pub id: String,
    /// Shared group key for multi-profile UKIs (entries with the same key group together).
    pub group_key: String,
    /// Optional UKI profile suffix (`None` for primary / standalone entries).
    pub profile_name: Option<String>,
    /// True if this entry is a secondary profile of a UKI group.
    pub is_extra_profile: bool,
    /// True if this entry is the default boot target.
    pub is_default: bool,
    /// Effective kernel command line pre-populated in the editor.
    pub cmdline: String,
}

/// Power/firmware hotkey actions requested from the menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerAction {
    /// Reboot into UEFI Firmware Setup (`OsIndications` bit 0).
    FirmwareSetup,
    /// Cold reboot.
    Reboot,
    /// Power off (`ResetType::SHUTDOWN`).
    PowerOff,
}

/// Hardware-independent key event processed by [`MenuState::handle_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuKey {
    /// Up arrow.
    Up,
    /// Down arrow.
    Down,
    /// Left arrow.
    Left,
    /// Right arrow.
    Right,
    /// Home key.
    Home,
    /// End key.
    End,
    /// Page Up key.
    PageUp,
    /// Page Down key.
    PageDown,
    /// Enter / Return.
    Enter,
    /// Escape.
    Escape,
    /// Backspace.
    Backspace,
    /// Delete.
    Delete,
    /// Tab.
    Tab,
    /// Printable character.
    Char(char),
}

/// Active view mode of the boot menu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuMode {
    /// Main entry list (with collapsed UKI groups).
    List,
    /// Sub-menu listing all profiles for `group_key`.
    Profiles {
        /// Index of the primary entry owning this profile group.
        parent_index: usize,
        /// Selected offset inside the profile index list.
        selected: usize,
    },
    /// Live case-insensitive `/` search filter over titles, names, and ids.
    Search {
        /// Current query text (bounded by [`MAX_SEARCH_LEN`]).
        query: String,
    },
    /// Live `e` kernel command-line editor (or read-only viewer when locked).
    EditCmdline {
        /// Target entry index in the original entries slice.
        entry_index: usize,
        /// Current command-line buffer (bounded by [`MAX_CMDLINE_LEN`]).
        buffer: String,
        /// Cursor byte offset inside `buffer` (always ASCII char boundary).
        cursor: usize,
        /// True when `elysian-eac` or policy forbids edits.
        read_only: bool,
    },
}

/// Terminal or pending outcome returned by [`MenuState::handle_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuOutcome {
    /// Keep showing the menu.
    Pending,
    /// Boot `entry_index` with optional overridden command line.
    Boot {
        /// Original index in the entries slice passed to [`MenuState::new`].
        entry_index: usize,
        /// Edited command line, guaranteed `None` whenever `eac_locked` is true.
        cmdline_override: Option<String>,
    },
    /// Execute a firmware setup, reboot, or poweroff action.
    Power(PowerAction),
}

/// Pure-safe interactive state machine for the PhiLia093 boot menu.
#[derive(Clone, Debug)]
pub struct MenuState {
    entries: Vec<MenuEntryMeta>,
    /// Indices of top-level rows (extra UKI profiles are grouped under their primary entry).
    top_level: Vec<usize>,
    /// Currently selected row index in the active list (`List`, `Search`, or `Profiles`).
    selected: usize,
    /// Active UI mode.
    mode: MenuMode,
    /// Active countdown in milliseconds, cleared on first user input.
    remaining_ms: Option<u64>,
    /// True once an active auto-boot countdown was paused by user interaction.
    auto_boot_paused: bool,
    /// Live WCAG AAA high-contrast toggle.
    high_contrast: bool,
    /// True when `elysian-eac` forces read-only command lines.
    eac_locked: bool,
    /// True when config allows interactive cmdline editing (still overridden by `eac_locked`).
    editor_enabled: bool,
    /// True when `/` search is enabled.
    search_enabled: bool,
    /// True when `f`/`r`/`p` hotkeys are enabled.
    hotkeys_enabled: bool,
}

impl MenuState {
    /// Creates a new menu state over `entries`.
    #[must_use]
    pub fn new(
        entries: Vec<MenuEntryMeta>,
        timeout_ms: Option<u64>,
        high_contrast: bool,
        eac_locked: bool,
        editor_enabled: bool,
        search_enabled: bool,
        hotkeys_enabled: bool,
    ) -> Self {
        let mut top_level = Vec::new();
        for (idx, entry) in entries.iter().enumerate() {
            if !entry.is_extra_profile
                || !entries
                    .iter()
                    .any(|e| !e.is_extra_profile && e.group_key == entry.group_key)
            {
                top_level.push(idx);
            }
        }
        if top_level.is_empty() && !entries.is_empty() {
            top_level.extend(0..entries.len());
        }

        let default_entry_idx = entries.iter().position(|e| e.is_default).unwrap_or(0);
        let selected = top_level
            .iter()
            .position(|&i| i == default_entry_idx)
            .or_else(|| {
                entries.get(default_entry_idx).and_then(|def| {
                    top_level
                        .iter()
                        .position(|&i| entries[i].group_key == def.group_key)
                })
            })
            .unwrap_or(0);

        Self {
            entries,
            top_level,
            selected,
            mode: MenuMode::List,
            remaining_ms: timeout_ms,
            auto_boot_paused: false,
            high_contrast,
            eac_locked,
            editor_enabled,
            search_enabled,
            hotkeys_enabled,
        }
    }

    /// Active view mode.
    #[must_use]
    pub fn mode(&self) -> &MenuMode {
        &self.mode
    }

    /// Currently selected row index within [`Self::visible_entry_indices`].
    #[must_use]
    pub fn selected_row(&self) -> usize {
        self.selected
    }

    /// Remaining auto-boot countdown in milliseconds (`None` once paused).
    #[must_use]
    pub fn remaining_ms(&self) -> Option<u64> {
        self.remaining_ms
    }

    /// True once an active auto-boot countdown was paused by user interaction.
    #[must_use]
    pub const fn is_auto_boot_paused(&self) -> bool {
        self.auto_boot_paused
    }

    /// Pauses an active auto-boot countdown and records paused feedback state.
    pub fn pause_countdown(&mut self) {
        if self.remaining_ms.take().is_some() {
            self.auto_boot_paused = true;
        }
    }

    /// True when WCAG AAA high-contrast mode is active.
    #[must_use]
    pub fn high_contrast(&self) -> bool {
        self.high_contrast
    }

    /// True when command-line editing is strictly locked read-only.
    #[must_use]
    pub fn cmdline_read_only(&self) -> bool {
        self.eac_locked || !self.editor_enabled
    }

    /// True when `elysian-eac` lock is active.
    #[must_use]
    pub fn eac_locked(&self) -> bool {
        self.eac_locked
    }

    /// All backing entries.
    #[must_use]
    pub fn entries(&self) -> &[MenuEntryMeta] {
        &self.entries
    }

    /// Returns the indices of all entries belonging to the same UKI profile group as `parent_idx`.
    #[must_use]
    pub fn profile_indices(&self, parent_idx: usize) -> Vec<usize> {
        let Some(parent) = self.entries.get(parent_idx) else {
            return Vec::new();
        };
        if parent.group_key.is_empty() {
            return alloc::vec![parent_idx];
        }
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.group_key == parent.group_key)
            .map(|(i, _)| i)
            .collect()
    }

    /// Extra profile count collapsed beneath `parent_idx` (0 if standalone).
    #[must_use]
    pub fn extra_profile_count(&self, parent_idx: usize) -> usize {
        self.profile_indices(parent_idx).len().saturating_sub(1)
    }

    /// Indices into [`Self::entries`] currently visible in the active mode.
    #[must_use]
    pub fn visible_entry_indices(&self) -> Vec<usize> {
        match &self.mode {
            MenuMode::List | MenuMode::EditCmdline { .. } => self.top_level.clone(),
            MenuMode::Profiles { parent_index, .. } => self.profile_indices(*parent_index),
            MenuMode::Search { query } => {
                let q = query.to_ascii_lowercase();
                if q.is_empty() {
                    return self.top_level.clone();
                }
                self.entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| {
                        e.title.to_ascii_lowercase().contains(&q)
                            || e.name.to_ascii_lowercase().contains(&q)
                            || e.id.to_ascii_lowercase().contains(&q)
                    })
                    .map(|(i, _)| i)
                    .collect()
            }
        }
    }

    /// Returns the currently highlighted entry index in [`Self::entries`], if any.
    #[must_use]
    pub fn selected_entry_index(&self) -> Option<usize> {
        match &self.mode {
            MenuMode::Profiles {
                parent_index,
                selected,
            } => {
                let profiles = self.profile_indices(*parent_index);
                profiles.get(*selected).copied()
            }
            MenuMode::EditCmdline { entry_index, .. } => Some(*entry_index),
            MenuMode::List | MenuMode::Search { .. } => {
                let vis = self.visible_entry_indices();
                vis.get(self.selected).copied()
            }
        }
    }

    /// Forces selection to a visible row index (used by mouse hover/click).
    pub fn select_visible_row(&mut self, row: usize) {
        let vis_len = self.visible_entry_indices().len();
        if vis_len == 0 {
            return;
        }
        let clamped = row.min(vis_len - 1);
        match &mut self.mode {
            MenuMode::Profiles { selected, .. } => *selected = clamped,
            MenuMode::List | MenuMode::Search { .. } => self.selected = clamped,
            MenuMode::EditCmdline { .. } => {}
        }
        self.pause_countdown();
    }

    /// Advances the auto-boot countdown by `delta_ms`.
    pub fn tick(&mut self, delta_ms: u64) -> MenuOutcome {
        let Some(left) = self.remaining_ms else {
            return MenuOutcome::Pending;
        };
        let next = left.saturating_sub(delta_ms);
        if next == 0 {
            self.remaining_ms = None;
            let idx = self.selected_entry_index().unwrap_or(0);
            if idx < self.entries.len() {
                return MenuOutcome::Boot {
                    entry_index: idx,
                    cmdline_override: None,
                };
            }
            return MenuOutcome::Pending;
        }
        self.remaining_ms = Some(next);
        MenuOutcome::Pending
    }

    /// Processes a single key event and returns the next [`MenuOutcome`].
    pub fn handle_key(&mut self, key: MenuKey, page_size: usize) -> MenuOutcome {
        let page = page_size.max(1);
        self.pause_countdown();

        match self.mode.clone() {
            MenuMode::List => self.handle_list_key(key, page),
            MenuMode::Profiles {
                parent_index,
                selected,
            } => self.handle_profiles_key(key, parent_index, selected, page),
            MenuMode::Search { query } => self.handle_search_key(key, query, page),
            MenuMode::EditCmdline {
                entry_index,
                buffer,
                cursor,
                read_only,
            } => self.handle_editor_key(key, entry_index, buffer, cursor, read_only),
        }
    }

    fn handle_list_key(&mut self, key: MenuKey, page: usize) -> MenuOutcome {
        let vis = self.visible_entry_indices();
        let last = vis.len().saturating_sub(1);
        match key {
            MenuKey::Up => self.selected = self.selected.saturating_sub(1),
            MenuKey::Down => self.selected = (self.selected + 1).min(last),
            MenuKey::Home => self.selected = 0,
            MenuKey::End => self.selected = last,
            MenuKey::PageUp => self.selected = self.selected.saturating_sub(page),
            MenuKey::PageDown => self.selected = (self.selected + page).min(last),
            MenuKey::Enter => {
                if let Some(&idx) = vis.get(self.selected) {
                    return MenuOutcome::Boot {
                        entry_index: idx,
                        cmdline_override: None,
                    };
                }
            }
            MenuKey::Right | MenuKey::Tab => {
                if let Some(&parent_idx) = vis.get(self.selected)
                    && self.extra_profile_count(parent_idx) > 0
                {
                    self.mode = MenuMode::Profiles {
                        parent_index: parent_idx,
                        selected: 0,
                    };
                }
            }
            MenuKey::Char('/') if self.search_enabled => {
                self.selected = 0;
                self.mode = MenuMode::Search {
                    query: String::new(),
                };
            }
            MenuKey::Char('e') | MenuKey::Char('E') => {
                if let Some(&entry_index) = vis.get(self.selected) {
                    let buffer =
                        truncate_ascii(&self.entries[entry_index].cmdline, MAX_CMDLINE_LEN);
                    let cursor = buffer.len();
                    self.mode = MenuMode::EditCmdline {
                        entry_index,
                        buffer,
                        cursor,
                        read_only: self.cmdline_read_only(),
                    };
                }
            }
            MenuKey::Char('h') | MenuKey::Char('H') => {
                self.high_contrast = !self.high_contrast;
            }
            MenuKey::Char('f') | MenuKey::Char('F') if self.hotkeys_enabled => {
                return MenuOutcome::Power(PowerAction::FirmwareSetup);
            }
            MenuKey::Char('r') | MenuKey::Char('R') if self.hotkeys_enabled => {
                return MenuOutcome::Power(PowerAction::Reboot);
            }
            MenuKey::Char('p') | MenuKey::Char('P') if self.hotkeys_enabled => {
                return MenuOutcome::Power(PowerAction::PowerOff);
            }
            _ => {}
        }
        MenuOutcome::Pending
    }

    fn handle_profiles_key(
        &mut self,
        key: MenuKey,
        parent_index: usize,
        mut selected: usize,
        page: usize,
    ) -> MenuOutcome {
        let profiles = self.profile_indices(parent_index);
        let last = profiles.len().saturating_sub(1);
        match key {
            MenuKey::Up => selected = selected.saturating_sub(1),
            MenuKey::Down => selected = (selected + 1).min(last),
            MenuKey::Home => selected = 0,
            MenuKey::End => selected = last,
            MenuKey::PageUp => selected = selected.saturating_sub(page),
            MenuKey::PageDown => selected = (selected + page).min(last),
            MenuKey::Left | MenuKey::Escape => {
                self.mode = MenuMode::List;
                return MenuOutcome::Pending;
            }
            MenuKey::Enter => {
                if let Some(&idx) = profiles.get(selected) {
                    return MenuOutcome::Boot {
                        entry_index: idx,
                        cmdline_override: None,
                    };
                }
            }
            MenuKey::Char('e') | MenuKey::Char('E') => {
                if let Some(&entry_index) = profiles.get(selected) {
                    let buffer =
                        truncate_ascii(&self.entries[entry_index].cmdline, MAX_CMDLINE_LEN);
                    let cursor = buffer.len();
                    self.mode = MenuMode::EditCmdline {
                        entry_index,
                        buffer,
                        cursor,
                        read_only: self.cmdline_read_only(),
                    };
                    return MenuOutcome::Pending;
                }
            }
            MenuKey::Char('h') | MenuKey::Char('H') => {
                self.high_contrast = !self.high_contrast;
            }
            MenuKey::Char('f') | MenuKey::Char('F') if self.hotkeys_enabled => {
                return MenuOutcome::Power(PowerAction::FirmwareSetup);
            }
            MenuKey::Char('r') | MenuKey::Char('R') if self.hotkeys_enabled => {
                return MenuOutcome::Power(PowerAction::Reboot);
            }
            MenuKey::Char('p') | MenuKey::Char('P') if self.hotkeys_enabled => {
                return MenuOutcome::Power(PowerAction::PowerOff);
            }
            _ => {}
        }
        self.mode = MenuMode::Profiles {
            parent_index,
            selected,
        };
        MenuOutcome::Pending
    }

    fn handle_search_key(&mut self, key: MenuKey, mut query: String, page: usize) -> MenuOutcome {
        match key {
            MenuKey::Escape => {
                self.mode = MenuMode::List;
                self.selected = 0;
                return MenuOutcome::Pending;
            }
            MenuKey::Backspace => {
                query.pop();
                self.selected = 0;
            }
            MenuKey::Char(c) if c.is_ascii_graphic() || c == ' ' => {
                if query.len() < MAX_SEARCH_LEN {
                    query.push(c);
                    self.selected = 0;
                }
            }
            MenuKey::Up => self.selected = self.selected.saturating_sub(1),
            MenuKey::Down => {
                self.mode = MenuMode::Search {
                    query: query.clone(),
                };
                let last = self.visible_entry_indices().len().saturating_sub(1);
                self.selected = (self.selected + 1).min(last);
                return MenuOutcome::Pending;
            }
            MenuKey::Home => self.selected = 0,
            MenuKey::End => {
                self.mode = MenuMode::Search {
                    query: query.clone(),
                };
                self.selected = self.visible_entry_indices().len().saturating_sub(1);
                return MenuOutcome::Pending;
            }
            MenuKey::PageUp => self.selected = self.selected.saturating_sub(page),
            MenuKey::PageDown => {
                self.mode = MenuMode::Search {
                    query: query.clone(),
                };
                let last = self.visible_entry_indices().len().saturating_sub(1);
                self.selected = (self.selected + page).min(last);
                return MenuOutcome::Pending;
            }
            MenuKey::Enter => {
                self.mode = MenuMode::Search {
                    query: query.clone(),
                };
                if let Some(idx) = self.visible_entry_indices().get(self.selected).copied() {
                    return MenuOutcome::Boot {
                        entry_index: idx,
                        cmdline_override: None,
                    };
                }
                return MenuOutcome::Pending;
            }
            _ => {}
        }
        self.mode = MenuMode::Search { query };
        MenuOutcome::Pending
    }

    pub(crate) fn handle_editor_key(
        &mut self,
        key: MenuKey,
        entry_index: usize,
        mut buffer: String,
        mut cursor: usize,
        read_only: bool,
    ) -> MenuOutcome {
        let locked = read_only || self.eac_locked || !self.editor_enabled;
        match key {
            MenuKey::Escape => {
                self.mode = MenuMode::List;
                return MenuOutcome::Pending;
            }
            MenuKey::Left => cursor = cursor.saturating_sub(1),
            MenuKey::Right => cursor = (cursor + 1).min(buffer.len()),
            MenuKey::Home => cursor = 0,
            MenuKey::End => cursor = buffer.len(),
            MenuKey::Backspace if !locked && cursor > 0 => {
                cursor -= 1;
                if cursor < buffer.len() {
                    buffer.remove(cursor);
                }
            }
            MenuKey::Delete if !locked && cursor < buffer.len() => {
                buffer.remove(cursor);
            }
            MenuKey::Char(c) if !locked && (c.is_ascii_graphic() || c == ' ') => {
                if buffer.len() < MAX_CMDLINE_LEN {
                    let pos = cursor.min(buffer.len());
                    buffer.insert(pos, c);
                    cursor = pos + 1;
                }
            }
            MenuKey::Enter => {
                let cmdline_override = if locked { None } else { Some(buffer.clone()) };
                return MenuOutcome::Boot {
                    entry_index,
                    cmdline_override,
                };
            }
            _ => {}
        }
        self.mode = MenuMode::EditCmdline {
            entry_index,
            buffer,
            cursor: cursor.min(MAX_CMDLINE_LEN),
            read_only: locked,
        };
        MenuOutcome::Pending
    }
}

fn truncate_ascii(input: &str, max_len: usize) -> String {
    let mut out = String::new();
    for c in input.chars() {
        if !(c.is_ascii_graphic() || c == ' ') {
            continue;
        }
        if out.len() >= max_len {
            break;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AttestationSummary, BadgeInput, BadgeKind, ConsoleAvailability, IommuPosture,
        LayoutMetrics, LayoutRequest, MenuBackendKind, MenuPalette, MenuScaleMode, MenuThemeId,
        RequestedMenuStyle, SecureBootPosture, choose_menu_backend, classify_badges, compute_scale,
        contrast_ratio_x100, parse_hex_rgb, scroll_window,
    };
    use alloc::vec;

    fn sample_entries() -> Vec<MenuEntryMeta> {
        vec![
            MenuEntryMeta {
                title: String::from("Elysia Kernel (ZFS)"),
                name: String::from("elysia-zfs"),
                id: String::from("elysia-zfs.conf"),
                group_key: String::from("elysia-uki"),
                profile_name: None,
                is_extra_profile: false,
                is_default: true,
                cmdline: String::from("root=zfs:rpool/nixos/root quiet"),
            },
            MenuEntryMeta {
                title: String::from("Elysia Kernel (Recovery)"),
                name: String::from("elysia-uki@recovery"),
                id: String::from("elysia-uki@recovery.conf"),
                group_key: String::from("elysia-uki"),
                profile_name: Some(String::from("recovery")),
                is_extra_profile: true,
                is_default: false,
                cmdline: String::from("root=zfs:rpool/nixos/root single"),
            },
            MenuEntryMeta {
                title: String::from("UEFI Shell"),
                name: String::from("shell"),
                id: String::from("shell"),
                group_key: String::from("shell"),
                profile_name: None,
                is_extra_profile: false,
                is_default: false,
                cmdline: String::new(),
            },
        ]
    }

    #[test]
    fn elysia_and_high_contrast_palettes_meet_contrast_targets() {
        let hc = MenuPalette::for_preset(MenuThemeId::HighContrast);
        assert!(
            hc.meets_wcag_aaa(),
            "HighContrast must satisfy WCAG AAA >= 7:1"
        );

        let elysia = MenuPalette::for_preset(MenuThemeId::Elysia);
        assert!(contrast_ratio_x100(elysia.text, elysia.panel) >= 700);
        assert!(contrast_ratio_x100(elysia.text_muted, elysia.panel) >= 700);
        assert!(contrast_ratio_x100(elysia.accent, elysia.bg_top) >= 700);
        assert!(contrast_ratio_x100(elysia.text_selected, elysia.pill_selected) >= 450);
        assert!(contrast_ratio_x100(elysia.lock_fg, elysia.lock_bg) >= 700);
    }

    #[test]
    fn hex_rgb_parser_strict() {
        assert_eq!(
            parse_hex_rgb("#fcf6fa"),
            Some(crate::Rgb::new(0xfc, 0xf6, 0xfa))
        );
        assert_eq!(
            parse_hex_rgb("B42366"),
            Some(crate::Rgb::new(0xb4, 0x23, 0x66))
        );
        assert_eq!(parse_hex_rgb("#fff"), None);
        assert_eq!(parse_hex_rgb("#GGGGGG"), None);
        assert_eq!(parse_hex_rgb(""), None);
    }

    #[test]
    fn eac_lock_strictly_forces_read_only_cmdline_editor() {
        let mut state = MenuState::new(
            sample_entries(),
            Some(5000),
            false,
            true, // eac_locked
            true, // editor_enabled (must be overridden!)
            true,
            true,
        );
        assert!(state.cmdline_read_only());
        assert_eq!(
            state.handle_key(MenuKey::Char('e'), 8),
            MenuOutcome::Pending
        );
        assert!(matches!(
            state.mode(),
            MenuMode::EditCmdline {
                read_only: true,
                ..
            }
        ));
        let before = match state.mode() {
            MenuMode::EditCmdline { buffer, .. } => buffer.clone(),
            _ => unreachable!(),
        };
        assert_eq!(
            state.handle_key(MenuKey::Char('X'), 8),
            MenuOutcome::Pending
        );
        assert_eq!(
            state.handle_key(MenuKey::Backspace, 8),
            MenuOutcome::Pending
        );
        assert_eq!(state.handle_key(MenuKey::Delete, 8), MenuOutcome::Pending);
        match state.mode() {
            MenuMode::EditCmdline {
                buffer, read_only, ..
            } => {
                assert!(*read_only);
                assert_eq!(buffer, &before);
            }
            _ => panic!("expected EditCmdline mode"),
        }
        assert_eq!(
            state.handle_key(MenuKey::Enter, 8),
            MenuOutcome::Boot {
                entry_index: 0,
                cmdline_override: None,
            }
        );
    }

    #[test]
    fn editable_cmdline_allows_insert_delete_and_confirm() {
        let mut state = MenuState::new(sample_entries(), None, false, false, true, true, true);
        state.handle_key(MenuKey::Char('e'), 8);
        state.handle_key(MenuKey::Char(' '), 8);
        state.handle_key(MenuKey::Char('d'), 8);
        state.handle_key(MenuKey::Char('b'), 8);
        state.handle_key(MenuKey::Char('g'), 8);
        state.handle_key(MenuKey::Backspace, 8);
        state.handle_key(MenuKey::Char('g'), 8);
        assert_eq!(
            state.handle_key(MenuKey::Enter, 8),
            MenuOutcome::Boot {
                entry_index: 0,
                cmdline_override: Some(String::from("root=zfs:rpool/nixos/root quiet dbg")),
            }
        );
    }

    #[test]
    fn search_and_profiles_submenu_and_hotkeys() {
        let mut state = MenuState::new(
            sample_entries(),
            Some(10_000),
            false,
            false,
            true,
            true,
            true,
        );
        // Secondary UKI profile collapses under primary.
        assert_eq!(state.visible_entry_indices(), vec![0, 2]);
        assert_eq!(state.extra_profile_count(0), 1);

        // Right opens UKI profile sub-menu.
        state.handle_key(MenuKey::Right, 8);
        assert_eq!(state.visible_entry_indices(), vec![0, 1]);
        state.handle_key(MenuKey::Down, 8);
        assert_eq!(state.selected_entry_index(), Some(1));
        state.handle_key(MenuKey::Left, 8);
        assert_eq!(state.mode(), &MenuMode::List);

        // Search filters across all entries including extra profiles.
        state.handle_key(MenuKey::Char('/'), 8);
        for c in "recovery".chars() {
            state.handle_key(MenuKey::Char(c), 8);
        }
        // 'r' inside search MUST filter, NOT trigger Reboot hotkey.
        assert_eq!(state.visible_entry_indices(), vec![1]);
        state.handle_key(MenuKey::Escape, 8);
        assert_eq!(state.mode(), &MenuMode::List);

        // High-contrast toggle & system hotkeys.
        state.handle_key(MenuKey::Char('h'), 8);
        assert!(state.high_contrast());
        assert_eq!(
            state.handle_key(MenuKey::Char('f'), 8),
            MenuOutcome::Power(PowerAction::FirmwareSetup)
        );
        assert_eq!(
            state.handle_key(MenuKey::Char('r'), 8),
            MenuOutcome::Power(PowerAction::Reboot)
        );
        assert_eq!(
            state.handle_key(MenuKey::Char('p'), 8),
            MenuOutcome::Power(PowerAction::PowerOff)
        );
    }

    #[test]
    fn insyde_conout_fallback_promotes_to_graphical() {
        for style in [
            RequestedMenuStyle::Simple,
            RequestedMenuStyle::Basic,
            RequestedMenuStyle::Graphical,
        ] {
            let plan = choose_menu_backend(
                style,
                ConsoleAvailability {
                    stdout_ok: false,
                    gop_ok: true,
                },
            );
            assert_eq!(plan.backend, MenuBackendKind::Graphical);
            assert!(plan.conout_fallback);
            assert!(plan.warning.is_some());
        }
        let headless = choose_menu_backend(
            RequestedMenuStyle::Simple,
            ConsoleAvailability {
                stdout_ok: false,
                gop_ok: false,
            },
        );
        assert_eq!(headless.backend, MenuBackendKind::HeadlessDefault);
    }

    #[test]
    fn layout_hidpi_badges_and_attestation_line() {
        assert_eq!(compute_scale(640, 480, MenuScaleMode::Auto), 1);
        assert_eq!(compute_scale(1920, 1080, MenuScaleMode::Auto), 2);
        assert_eq!(compute_scale(3840, 2160, MenuScaleMode::Auto), 3);
        assert_eq!(compute_scale(800, 600, MenuScaleMode::Scale3x), 3);
        assert_eq!(scroll_window(5, 0, 3, 10), 3);

        let metrics = LayoutMetrics::compute(LayoutRequest {
            screen: (1280, 720),
            entry_count: 6,
            longest_title_chars: 32,
            title_len: 25,
            logo_dims: (150, 116),
            show_logo: true,
            animate_logo: true,
            scale_mode: MenuScaleMode::Auto,
            extra_footer_rows: 2,
        });
        assert!(metrics.panel.0 + metrics.panel.2 <= 1280);
        assert!(metrics.panel.1 + metrics.panel.3 <= 720);
        assert!(metrics.visible >= 1);

        let badges = classify_badges(BadgeInput {
            name: "elysia-zfs",
            title: "Elysia ZFS",
            is_default: true,
            is_bad: false,
            is_uki: true,
            is_zfs: true,
            is_shell: false,
            eac_locked: true,
            extra_profile_count: 2,
        });
        assert_eq!(badges.len(), 3);
        assert_eq!(badges[0].kind, BadgeKind::Default);
        assert_eq!(badges[1].kind, BadgeKind::EacLocked);
        assert_eq!(badges[2].kind, BadgeKind::Profiles);

        let line = AttestationSummary {
            secure_boot: SecureBootPosture::UserEnforcing,
            tpm2_pcr_banks: 0x0002,
            iommu: IommuPosture::IvrsTable,
            eac_locked: true,
            conout_fallback: true,
        }
        .format_line();
        assert_eq!(line, "SB:ON | TPM2:OK | IOMMU:IVRS | EAC:RO | GOP-FB");
    }

    #[test]
    fn hotkey_bar_fits_without_truncation_on_standard_and_hidpi_screens() {
        const HOTKEY_BAR_LEN: usize = 66;
        for (screen, expected_scale) in [((1280, 800), 1), ((1920, 1080), 2), ((3840, 2160), 3)] {
            let m = LayoutMetrics::compute(LayoutRequest {
                screen,
                entry_count: 3,
                longest_title_chars: 20,
                title_len: 25,
                logo_dims: (160, 160),
                show_logo: true,
                animate_logo: false,
                scale_mode: MenuScaleMode::Auto,
                extra_footer_rows: 2,
            });
            assert_eq!(m.scale, expected_scale);
            let inner_w = m.panel.2.saturating_sub(m.cell * 3);
            assert!(
                inner_w / m.cell >= HOTKEY_BAR_LEN,
                "panel inner width {inner_w} too narrow for hotkey bar at {screen:?}"
            );
            assert!(m.panel.0 + m.panel.2 <= screen.0);
            assert!(m.panel.1 + m.panel.3 <= screen.1);
        }
    }

    #[test]
    fn countdown_pause_feedback_and_builtin_wcag_aa() {
        let entries = vec![MenuEntryMeta {
            title: String::from("Elysia"),
            name: String::from("elysia"),
            id: String::from("elysia"),
            group_key: String::from("elysia"),
            profile_name: None,
            is_extra_profile: false,
            is_default: true,
            cmdline: String::new(),
        }];
        let mut st = MenuState::new(entries.clone(), Some(5_000), false, false, true, true, true);
        assert!(!st.is_auto_boot_paused());
        assert_eq!(st.tick(1_000), MenuOutcome::Pending);
        assert!(!st.is_auto_boot_paused());
        assert_eq!(st.handle_key(MenuKey::Down, 4), MenuOutcome::Pending);
        assert!(st.is_auto_boot_paused());
        assert_eq!(st.remaining_ms(), None);

        let mut no_timer = MenuState::new(entries, None, false, false, true, true, true);
        let _ = no_timer.handle_key(MenuKey::Down, 4);
        assert!(!no_timer.is_auto_boot_paused());

        for preset in [
            MenuThemeId::Elysia,
            MenuThemeId::HighContrast,
            MenuThemeId::Twilight,
        ] {
            let p = MenuPalette::for_preset(preset);
            assert!(p.meets_wcag_aa(), "preset {preset:?} below WCAG AA");
            assert!(p.min_contrast_ratio_x100() >= 450);
        }
        assert!(MenuPalette::for_preset(MenuThemeId::HighContrast).meets_wcag_aaa());
    }
}

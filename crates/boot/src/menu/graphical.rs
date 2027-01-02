use crate::entries::BootableEntry;
use crate::menu::font::{self, ELLIPSIS, GLYPH_SIZE, Glyph};
use crate::menu::logo::{LOGO, LOGO_HEIGHT, LOGO_WIDTH};
use crate::menu::{BootMenu, wait_for_events};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use anyhow::{Context, Result, bail};
use core::time::Duration;
use eficore::framebuffer::Framebuffer;
use philia093_config::menu_theme::{
    MenuThemeColors, MenuThemeConfiguration, MenuThemePreset, MenuThemeScale,
};
use philia093_menu_core::{
    AttestationSummary, BadgeInput, BadgeKind, EntryBadge, LayoutMetrics, LayoutRequest,
    MenuEntryMeta, MenuKey, MenuMode, MenuOutcome, MenuPalette, MenuScaleMode, MenuState,
    MenuThemeId, PaletteOverrides, PowerAction, Rgb, classify_badges, parse_hex_rgb, scroll_window,
};
use uefi::boot::{OpenProtocolParams, ScopedProtocol};
use uefi::proto::ProtocolPointer;
use uefi::proto::console::gop::{BltPixel, GraphicsOutput};
use uefi::proto::console::pointer::{AbsolutePointer, Pointer};
use uefi::proto::console::text::{Input, Key, ScanCode};
use uefi::proto::device_path::DevicePath;
use uefi::{Event, Handle};

/// How often the countdown and the logo animation are updated.
const TICK: Duration = Duration::from_millis(125);

/// The number of ticks in one bounce cycle of the logo.
const BOUNCE_TICKS: usize = 16;

/// How many pixels the cursor moves per millimeter reported by a relative pointer.
const PIXELS_PER_MILLIMETER: i64 = 8;

/// Concise ASCII keybind hint legend shown in the footer row (`<= 66` cols).
const HOTKEY_BAR: &str = "Enter Boot  / Find  e Edit  h Theme  f Setup  r Reboot  p Off";

/// Mouse cursor bitmap (`X` = outline, `.` = fill).
const CURSOR: [&str; 16] = [
    "X          ",
    "XX         ",
    "X.X        ",
    "X..X       ",
    "X...X      ",
    "X....X     ",
    "X.....X    ",
    "X......X   ",
    "X.......X  ",
    "X........X ",
    "X.....XXXXX",
    "X..X..X    ",
    "X.X X..X   ",
    "XX  X..X   ",
    "X    X..X  ",
    "     XXXX  ",
];

/// Outcome returned by [`GraphicalMenu::select_dispatch`].
pub enum GraphicalMenuOutcome<'a> {
    /// Boot the chosen entry, optionally with an edited command line.
    Boot {
        /// Selected bootable entry.
        entry: &'a BootableEntry,
        /// Edited kernel command line (`None` when `elysian-eac` enforces read-only).
        cmdline_override: Option<String>,
    },
    /// Execute a firmware setup, reboot, or poweroff action.
    Power(PowerAction),
}

/// Elysia-themed crystalline graphical boot menu powered by `philia093-menu-core`.
pub struct GraphicalMenu {
    /// Whether pointing devices are enabled.
    pub enable_mouse: bool,
    /// Whether the Love Elf logo is shown beside the title.
    pub enable_logo: bool,
    /// Whether the logo animates while waiting for input.
    pub enable_animation: bool,
    /// Declarative `[menu.theme]` settings.
    pub theme: MenuThemeConfiguration,
    /// Observed Secure Boot / TPM2 / IOMMU / EAC attestation summary.
    pub attestation: AttestationSummary,
}

#[inline]
const fn to_blt(c: Rgb) -> BltPixel {
    BltPixel::new(c.r, c.g, c.b)
}

fn map_preset(preset: MenuThemePreset) -> MenuThemeId {
    match preset {
        MenuThemePreset::Elysia => MenuThemeId::Elysia,
        MenuThemePreset::HighContrast => MenuThemeId::HighContrast,
        MenuThemePreset::Twilight => MenuThemeId::Twilight,
    }
}

fn map_scale(scale: MenuThemeScale) -> MenuScaleMode {
    match scale {
        MenuThemeScale::Auto => MenuScaleMode::Auto,
        MenuThemeScale::Scale1x => MenuScaleMode::Scale1x,
        MenuThemeScale::Scale2x => MenuScaleMode::Scale2x,
        MenuThemeScale::Scale3x => MenuScaleMode::Scale3x,
    }
}

fn map_overrides(colors: &MenuThemeColors) -> PaletteOverrides {
    let parse = |opt: &Option<String>| opt.as_deref().and_then(parse_hex_rgb);
    PaletteOverrides {
        bg_top: parse(&colors.bg_top),
        bg_bottom: parse(&colors.bg_bottom),
        panel: parse(&colors.panel),
        panel_edge: parse(&colors.panel_edge),
        accent: parse(&colors.accent),
        gold: parse(&colors.gold),
        text: parse(&colors.text),
        text_selected: parse(&colors.text_selected),
        text_muted: parse(&colors.text_muted),
    }
}

fn resolve_palette(theme: &MenuThemeConfiguration, high_contrast: bool) -> MenuPalette {
    if high_contrast {
        return MenuPalette::for_preset(MenuThemeId::HighContrast);
    }
    MenuPalette::for_preset(map_preset(theme.preset)).with_overrides(&map_overrides(&theme.colors))
}

fn build_entry_meta(entries: &[BootableEntry]) -> Vec<MenuEntryMeta> {
    entries
        .iter()
        .map(|entry| {
            let ctx = entry.context();
            let cmdline = ctx
                .get("options")
                .filter(|s| !s.is_empty())
                .or_else(|| ctx.get("cmdline").filter(|s| !s.is_empty()))
                .map_or("", String::as_str)
                .into();
            let group_key = String::from(entry.sort_name());
            let profile_name = if entry.is_extra_profile() {
                entry
                    .name()
                    .strip_prefix(&group_key)
                    .and_then(|rest| rest.strip_prefix('@'))
                    .map(String::from)
            } else {
                None
            };
            MenuEntryMeta {
                title: String::from(entry.title()),
                name: String::from(entry.name()),
                id: entry.id(),
                group_key,
                profile_name,
                is_extra_profile: entry.is_extra_profile(),
                is_default: entry.is_default(),
                cmdline,
            }
        })
        .collect()
}

fn entry_badges(entry: &BootableEntry, extra_profiles: usize, eac_locked: bool) -> Vec<EntryBadge> {
    let ctx = entry.context();
    let chainload = ctx.get("chainload").map_or("", String::as_str);
    let is_uki = chainload.to_ascii_lowercase().ends_with(".efi");
    let is_zfs = chainload.starts_with("zfs:")
        || entry.name().to_ascii_lowercase().contains("zfs")
        || entry.title().to_ascii_lowercase().contains("zfs");
    let is_shell = entry.declaration().actions.iter().any(|a| a == "shell");
    classify_badges(BadgeInput {
        name: entry.name(),
        title: entry.title(),
        is_default: entry.is_default(),
        is_bad: entry.is_bad(),
        is_uki,
        is_zfs,
        is_shell,
        eac_locked,
        extra_profile_count: extra_profiles,
    })
}

/// The pointing devices of the firmware.
struct Mouse {
    relative: Option<ScopedProtocol<Pointer>>,
    absolute: Option<ScopedProtocol<AbsolutePointer>>,
}

fn open_pointer<P: ProtocolPointer + ?Sized>() -> Option<ScopedProtocol<P>> {
    eficore::handle::stdin_handle()
        .and_then(|handle| eficore::handle::open_shared::<P>(handle).ok())
        .or_else(|| {
            uefi::boot::get_handle_for_protocol::<P>()
                .and_then(eficore::handle::open_shared::<P>)
                .ok()
        })
}

impl Mouse {
    fn open() -> Option<Self> {
        let relative = open_pointer::<Pointer>();
        let absolute = open_pointer::<AbsolutePointer>();
        (relative.is_some() || absolute.is_some()).then_some(Self { relative, absolute })
    }

    fn events(&self) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        if let Some(pointer) = &self.relative {
            events.push(pointer.wait_for_input_event());
        }
        if let Some(pointer) = &self.absolute {
            events.push(pointer.wait_for_input_event());
        }
        events
            .into_iter()
            .collect::<uefi::Result<_>>()
            .context("unable to acquire pointer event")
    }

    fn poll(
        &mut self,
        cursor: &mut (usize, usize),
        bounds: (usize, usize),
    ) -> Result<Option<bool>> {
        let mut button = None;
        let max = (
            bounds.0.saturating_sub(1) as i64,
            bounds.1.saturating_sub(1) as i64,
        );

        if let Some(pointer) = &mut self.relative {
            let mode = *pointer.mode();
            if let Some(state) = pointer.read_state().context("unable to read pointer")? {
                let step = |movement: i32, resolution: u64| {
                    (movement as i128) * (PIXELS_PER_MILLIMETER as i128)
                        / (resolution.max(1) as i128)
                };
                let x = (cursor.0 as i128)
                    .saturating_add(step(state.relative_movement_x, mode.resolution_x));
                let y = (cursor.1 as i128)
                    .saturating_add(step(state.relative_movement_y, mode.resolution_y));
                *cursor = (
                    x.clamp(0, max.0 as i128) as usize,
                    y.clamp(0, max.1 as i128) as usize,
                );
                button = Some(state.left_button.into());
            }
        }

        if let Some(pointer) = &mut self.absolute {
            let mode = *pointer.mode();
            if let Some(state) = pointer.read_state().context("unable to read pointer")? {
                let scale = |value: u64, min: u64, device_max: u64, bound: i64| {
                    let span = device_max.saturating_sub(min).max(1) as u128;
                    let max_out = bound.max(0) as u128;
                    ((value.saturating_sub(min) as u128) * max_out / span).min(max_out) as usize
                };
                *cursor = (
                    scale(
                        state.current_x,
                        mode.absolute_min_x,
                        mode.absolute_max_x,
                        max.0,
                    ),
                    scale(
                        state.current_y,
                        mode.absolute_min_y,
                        mode.absolute_max_y,
                        max.1,
                    ),
                );
                button = Some(state.active_buttons & 1 != 0);
            }
        }

        Ok(button)
    }
}

/// A display that the menu is drawn to.
struct Screen {
    gop: ScopedProtocol<GraphicsOutput>,
    fb: Framebuffer,
    shown: Framebuffer,
    base: Framebuffer,
    drawn: bool,
    layout: LayoutMetrics,
    offset: usize,
    cached_high_contrast: bool,
}

impl Screen {
    #[allow(clippy::too_many_arguments)]
    fn open_all(
        entries: &[BootableEntry],
        theme: &MenuThemeConfiguration,
        enable_logo: bool,
        enable_animation: bool,
        high_contrast: bool,
    ) -> Result<Vec<Self>> {
        let handles = uefi::boot::find_handles::<GraphicsOutput>()
            .context("unable to find a graphics output")?;
        let has_device_path = |handle: &Handle| {
            uefi::boot::test_protocol::<DevicePath>(OpenProtocolParams {
                handle: *handle,
                agent: uefi::boot::image_handle(),
                controller: None,
            })
            .unwrap_or(false)
        };
        let displays = handles
            .iter()
            .copied()
            .filter(has_device_path)
            .collect::<Vec<_>>();
        let handles = if displays.is_empty() {
            handles
        } else {
            displays
        };

        let longest = entries
            .iter()
            .map(|e| e.title().chars().count())
            .max()
            .unwrap_or(0);
        let extra_footer_rows = usize::from(theme.show_attestation_footer) + 1;
        let palette = resolve_palette(theme, high_contrast);
        let scale_mode = map_scale(theme.scale);
        let title_len = theme.title.chars().count();

        let mut screens = Vec::new();
        for handle in handles {
            let Ok(gop) = eficore::handle::open_shared::<GraphicsOutput>(handle) else {
                continue;
            };
            let (width, height) = gop.current_mode_info().resolution();
            let (Ok(fb), Ok(shown), Ok(mut base)) = (
                Framebuffer::new(width, height),
                Framebuffer::new(width, height),
                Framebuffer::new(width, height),
            ) else {
                continue;
            };
            let Some(layout) = LayoutMetrics::try_compute(LayoutRequest {
                screen: (width, height),
                entry_count: entries.len(),
                longest_title_chars: longest,
                title_len,
                logo_dims: (LOGO_WIDTH, LOGO_HEIGHT),
                show_logo: enable_logo,
                animate_logo: enable_animation,
                scale_mode,
                extra_footer_rows,
            }) else {
                continue;
            };
            render_base(&mut base, &layout, &palette, &theme.title, high_contrast);
            screens.push(Self {
                gop,
                fb,
                shown,
                base,
                drawn: false,
                layout,
                offset: 0,
                cached_high_contrast: high_contrast,
            });
        }

        if screens.is_empty() {
            bail!("unable to open a graphics output");
        }
        Ok(screens)
    }

    fn size(&self) -> (usize, usize) {
        (self.fb.width(), self.fb.height())
    }

    fn locate(&self, position: (usize, usize), from: (usize, usize)) -> (usize, usize) {
        let scale = |value: usize, to: usize, from: usize| {
            let max_out = to.saturating_sub(1) as u128;
            ((value as u128).saturating_mul(to as u128) / (from.max(1) as u128)).min(max_out)
                as usize
        };
        (
            scale(position.0, self.fb.width(), from.0),
            scale(position.1, self.fb.height(), from.1),
        )
    }

    fn ensure_base(&mut self, theme: &MenuThemeConfiguration, high_contrast: bool) {
        if self.cached_high_contrast != high_contrast {
            let palette = resolve_palette(theme, high_contrast);
            render_base(
                &mut self.base,
                &self.layout,
                &palette,
                &theme.title,
                high_contrast,
            );
            self.cached_high_contrast = high_contrast;
            self.drawn = false;
        }
    }
}

/// Fill background with vertical gradient and subtle Elysia crystalline sparkles.
fn draw_background(fb: &mut Framebuffer, palette: &MenuPalette, high_contrast: bool) {
    let (width, height) = (fb.width(), fb.height());
    for row in 0..height {
        let color = to_blt(palette.bg_top.lerp(palette.bg_bottom, row, height.max(1)));
        fb.fill_rect(0, row, width, 1, color);
    }
    if high_contrast {
        return;
    }
    // Subtle crystalline diamond glints scaled for HiDPI (`1x`/`2x`/`3x`) displays.
    let glint = to_blt(palette.bg_sparkle);
    let gold = to_blt(palette.gold_hairline);
    let sakura = to_blt(palette.panel_edge);
    let s = (height / 540).min(width / 640).clamp(1, 3);
    let anchors = [
        (width / 10, height / 7, 5usize * s, glint),
        (width * 9 / 10, height / 6, 4usize * s, gold),
        (width / 7, height * 4 / 5, 3usize * s, gold),
        (width * 6 / 7, height * 5 / 6, 5usize * s, glint),
        (width / 5, height / 3, 3usize * s, sakura),
        (width * 4 / 5, height * 2 / 5, 3usize * s, gold),
        (width * 13 / 16, height / 8, 2usize * s, sakura),
        (width / 12, height / 2, 2usize * s, glint),
    ];
    for (cx, cy, r, col) in anchors {
        for d in 0..=r {
            let span = d.saturating_mul(2).saturating_add(1);
            if cy >= r - d {
                fb.fill_rect(cx.saturating_sub(d), cy - (r - d), span, 1, col);
            }
            fb.fill_rect(cx.saturating_sub(d), cy + (r - d), span, 1, col);
        }
    }
}

fn draw_rounded(
    fb: &mut Framebuffer,
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    radius: usize,
    color: BltPixel,
) {
    if width == 0 || height == 0 {
        return;
    }
    let radius = radius.min(height / 2).min(width / 2);
    for row in 0..height {
        let edge = row.min(height - 1 - row);
        let inset = if edge >= radius {
            0
        } else {
            let rise = (radius - edge) as u128;
            let r = radius as u128;
            let r2 = r * r;
            (0..radius)
                .find(|inset| {
                    let dx = r - (*inset as u128);
                    dx * dx + rise * rise <= r2
                })
                .unwrap_or(radius)
        };
        fb.fill_rect(
            x + inset,
            y + row,
            width.saturating_sub(inset * 2),
            1,
            color,
        );
    }
}

fn draw_pill(
    fb: &mut Framebuffer,
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    color: BltPixel,
) {
    draw_rounded(fb, x, y, width, height, height / 2, color);
}

fn draw_glyph(
    fb: &mut Framebuffer,
    x: usize,
    y: usize,
    scale: usize,
    glyph: &Glyph,
    color: BltPixel,
) {
    for (row, bits) in glyph.iter().enumerate() {
        for column in (0..GLYPH_SIZE).filter(|column| bits >> column & 1 != 0) {
            fb.fill_rect(x + column * scale, y + row * scale, scale, scale, color);
        }
    }
}

fn draw_text(
    fb: &mut Framebuffer,
    x: usize,
    y: usize,
    scale: usize,
    columns: usize,
    text: &str,
    color: BltPixel,
) {
    let cut = text.chars().count() > columns;
    let shown = if cut {
        columns.saturating_sub(1)
    } else {
        columns
    };
    for (index, c) in text.chars().take(shown).enumerate() {
        draw_glyph(
            fb,
            x + index * GLYPH_SIZE * scale,
            y,
            scale,
            font::glyph(c),
            color,
        );
    }
    if cut && columns > 0 {
        draw_glyph(
            fb,
            x + shown * GLYPH_SIZE * scale,
            y,
            scale,
            &ELLIPSIS,
            color,
        );
    }
}

fn draw_centered(
    fb: &mut Framebuffer,
    x: usize,
    width: usize,
    y: usize,
    scale: usize,
    text: &str,
    color: BltPixel,
) {
    let cell = (GLYPH_SIZE * scale).max(1);
    let columns = width / cell;
    let used = text.chars().count().min(columns) * cell;
    draw_text(
        fb,
        x + width.saturating_sub(used) / 2,
        y,
        scale,
        columns,
        text,
        color,
    );
}

/// Bilinearly samples a premultiplied RGBA pixel from `LOGO` at 8.8 fixed-point coordinates.
#[inline]
fn sample_logo_bilinear(u_fp: usize, v_fp: usize) -> [u8; 4] {
    let x0 = (u_fp >> 8).min(LOGO_WIDTH.saturating_sub(1));
    let y0 = (v_fp >> 8).min(LOGO_HEIGHT.saturating_sub(1));
    let x1 = (x0 + 1).min(LOGO_WIDTH.saturating_sub(1));
    let y1 = (y0 + 1).min(LOGO_HEIGHT.saturating_sub(1));
    let fx = (u_fp & 0xff) as u32;
    let fy = (v_fp & 0xff) as u32;
    let inv_fx = 256 - fx;
    let inv_fy = 256 - fy;

    let read = |x: usize, y: usize| -> [u32; 4] {
        let idx = (y * LOGO_WIDTH + x) * 4;
        if let Some(px) = LOGO.get(idx..idx + 4) {
            [px[0] as u32, px[1] as u32, px[2] as u32, px[3] as u32]
        } else {
            [0; 4]
        }
    };

    let p00 = read(x0, y0);
    let p10 = read(x1, y0);
    let p01 = read(x0, y1);
    let p11 = read(x1, y1);

    let w00 = inv_fx * inv_fy;
    let w10 = fx * inv_fy;
    let w01 = inv_fx * fy;
    let w11 = fx * fy;

    let mut out = [0u8; 4];
    for c in 0..4 {
        let val = (p00[c] * w00 + p10[c] * w10 + p01[c] * w01 + p11[c] * w11 + 32768) >> 16;
        out[c] = val.min(255) as u8;
    }
    out
}

fn draw_logo(fb: &mut Framebuffer, layout: &LayoutMetrics, ticks: usize) {
    let Some((x, floor, width, height)) = layout.logo else {
        return;
    };
    if width == 0 || height == 0 || LOGO_WIDTH == 0 || LOGO_HEIGHT == 0 {
        return;
    }

    let phase = ticks % BOUNCE_TICKS;
    let rise = phase.min(BOUNCE_TICKS - phase) * layout.bounce / (BOUNCE_TICKS / 2);
    let y = floor.saturating_sub(rise);
    let max_u_fp = LOGO_WIDTH.saturating_sub(1) << 8;
    let max_v_fp = LOGO_HEIGHT.saturating_sub(1) << 8;
    let denom_x = width.saturating_sub(1).max(1);
    let denom_y = height.saturating_sub(1).max(1);

    for row in 0..height {
        let v_fp = row.saturating_mul(max_v_fp) / denom_y;
        for column in 0..width {
            let u_fp = column.saturating_mul(max_u_fp) / denom_x;
            let [red, green, blue, alpha] = sample_logo_bilinear(u_fp, v_fp);
            if alpha == 0 {
                continue;
            }
            if let Some(pixel) = fb.pixel(x + column, y + row) {
                let through = 255 - alpha as u32;
                let blend = |logo: u8, behind: u8| {
                    (logo as u32 + behind as u32 * through / 255).min(255) as u8
                };
                *pixel = BltPixel::new(
                    blend(red, pixel.red),
                    blend(green, pixel.green),
                    blend(blue, pixel.blue),
                );
            }
        }
    }
}

fn draw_scrollbar(
    fb: &mut Framebuffer,
    layout: &LayoutMetrics,
    palette: &MenuPalette,
    offset: usize,
    total: usize,
) {
    if total == 0 {
        return;
    }
    let height = layout
        .visible
        .saturating_mul(layout.height + layout.gap)
        .saturating_sub(layout.gap);
    let x = layout
        .x
        .saturating_add(layout.width)
        .saturating_add(layout.cell / 2)
        .saturating_sub(layout.scale);
    let width = layout.scale * 2;
    fb.fill_rect(x, layout.y, width, height, to_blt(palette.panel_edge));

    let thumb = ((height as u128).saturating_mul(layout.visible as u128) / (total as u128))
        .max(layout.cell as u128)
        .min(height as u128) as usize;
    let travel = total.saturating_sub(layout.visible).max(1);
    let y = layout.y.saturating_add(
        ((height.saturating_sub(thumb) as u128).saturating_mul(offset.min(travel) as u128)
            / (travel as u128)) as usize,
    );
    draw_rounded(fb, x, y, width, thumb, width / 2, to_blt(palette.accent));
}

fn draw_cursor(
    fb: &mut Framebuffer,
    palette: &MenuPalette,
    scale: usize,
    position: (usize, usize),
) {
    let outline = to_blt(palette.cursor_outline);
    let fill = to_blt(palette.cursor_fill);
    for (row, line) in CURSOR.iter().enumerate() {
        for (column, shape) in line.bytes().enumerate() {
            let color = match shape {
                b'X' => outline,
                b'.' => fill,
                _ => continue,
            };
            fb.fill_rect(
                position.0 + column * scale,
                position.1 + row * scale,
                scale,
                scale,
                color,
            );
        }
    }
}

fn render_base(
    fb: &mut Framebuffer,
    layout: &LayoutMetrics,
    palette: &MenuPalette,
    title: &str,
    high_contrast: bool,
) {
    draw_background(fb, palette, high_contrast);
    if let Some((x, y, scale)) = layout.title {
        draw_text(
            fb,
            x,
            y,
            scale,
            title.chars().count(),
            title,
            to_blt(palette.accent),
        );
        // Symmetrical champagne-gold crystalline rule beneath the header title.
        let rule_w = title.chars().count().saturating_mul(GLYPH_SIZE * scale);
        let rule_y = y
            .saturating_add(GLYPH_SIZE * scale)
            .saturating_add(scale * 3);
        if rule_y < layout.panel.1 {
            fb.fill_rect(x, rule_y, rule_w, scale, to_blt(palette.gold_hairline));
            if !high_contrast {
                let accent_w = rule_w / 3;
                let center_x = x.saturating_add(rule_w.saturating_sub(accent_w) / 2);
                fb.fill_rect(
                    center_x,
                    rule_y,
                    accent_w,
                    scale,
                    to_blt(palette.panel_edge),
                );
            }
        }
    }

    let (panel_x, panel_y, panel_width, panel_height) = layout.panel;
    let edge = if high_contrast {
        layout.scale.saturating_mul(2)
    } else {
        layout.scale
    };
    draw_rounded(
        fb,
        panel_x,
        panel_y,
        panel_width,
        panel_height,
        layout.radius,
        to_blt(palette.panel_edge),
    );
    // Secondary champagne-gold crystalline hairline border inside the outer sakura rim.
    let inner_inset = edge * 2;
    if !high_contrast && panel_width > inner_inset * 2 && panel_height > inner_inset * 2 {
        draw_rounded(
            fb,
            panel_x + edge,
            panel_y + edge,
            panel_width.saturating_sub(edge * 2),
            panel_height.saturating_sub(edge * 2),
            layout.radius.saturating_sub(edge),
            to_blt(palette.gold_hairline),
        );
        draw_rounded(
            fb,
            panel_x + inner_inset,
            panel_y + inner_inset,
            panel_width.saturating_sub(inner_inset * 2),
            panel_height.saturating_sub(inner_inset * 2),
            layout.radius.saturating_sub(inner_inset),
            to_blt(palette.panel),
        );
    } else {
        draw_rounded(
            fb,
            panel_x + edge,
            panel_y + edge,
            panel_width.saturating_sub(edge * 2),
            panel_height.saturating_sub(edge * 2),
            layout.radius.saturating_sub(edge),
            to_blt(palette.panel),
        );
    }

    // Divider line separating the entry list from the status/attestation footer.
    let inner = panel_width.saturating_sub(layout.cell * 3);
    let inner_x = panel_x + layout.cell * 3 / 2;
    fb.fill_rect(
        inner_x,
        layout.footer_y,
        inner,
        layout.scale,
        to_blt(palette.gold_hairline),
    );
}

fn badge_colors(
    kind: BadgeKind,
    palette: &MenuPalette,
    high_contrast: bool,
) -> (BltPixel, BltPixel) {
    if high_contrast {
        return match kind {
            BadgeKind::EacLocked | BadgeKind::BadCounter => {
                (to_blt(palette.lock_bg), to_blt(palette.lock_fg))
            }
            _ => (to_blt(palette.badge_bg), to_blt(palette.badge_fg)),
        };
    }
    match kind {
        BadgeKind::EacLocked | BadgeKind::BadCounter => {
            (to_blt(palette.lock_bg), to_blt(palette.lock_fg))
        }
        BadgeKind::Default | BadgeKind::Profiles => (
            to_blt(palette.gold_hairline),
            to_blt(Rgb::new(0x28, 0x14, 0x26)),
        ),
        _ => (to_blt(palette.badge_bg), to_blt(palette.badge_fg)),
    }
}

#[allow(clippy::too_many_arguments)]
fn render_frame(
    fb: &mut Framebuffer,
    layout: &LayoutMetrics,
    palette: &MenuPalette,
    theme: &MenuThemeConfiguration,
    attestation: &AttestationSummary,
    entries: &[BootableEntry],
    state: &MenuState,
    offset: usize,
    ticks: usize,
    cursor: Option<(usize, usize)>,
) {
    let high_contrast = state.high_contrast();
    draw_logo(fb, layout, ticks);

    let (panel_x, panel_y, panel_width, _) = layout.panel;
    let inner_x = panel_x + layout.cell * 3 / 2;
    let inner_w = panel_width.saturating_sub(layout.cell * 3);

    // Optional mode header strip above entries for Search or UKI profile sub-menu.
    match state.mode() {
        MenuMode::Search { query } => {
            let strip = format!("Search: {}_", query);
            draw_text(
                fb,
                inner_x,
                panel_y + layout.cell / 2,
                layout.scale,
                inner_w / layout.cell.max(1),
                &strip,
                to_blt(palette.accent),
            );
        }
        MenuMode::Profiles { parent_index, .. } => {
            let parent = entries.get(*parent_index);
            let is_rollback = parent.is_some_and(|e| {
                e.sort_name() == crate::generators::zfs_rollback::ZFS_ROLLBACK_GROUP_KEY
            });
            let strip = if is_rollback {
                String::from("< Back  |  ZFS Rollback Snapshots")
            } else {
                let parent_title = parent.map(|e| e.title()).unwrap_or("UKI");
                format!("< Back  |  Profiles: {}", parent_title)
            };
            draw_text(
                fb,
                inner_x,
                panel_y + layout.cell / 2,
                layout.scale,
                inner_w / layout.cell.max(1),
                &strip,
                to_blt(palette.gold),
            );
        }
        _ => {}
    }

    let visible_indices = state.visible_entry_indices();
    let selected_row = state.selected_row();

    if let MenuMode::EditCmdline {
        entry_index,
        buffer,
        cursor: edit_pos,
        read_only,
    } = state.mode()
    {
        let title = entries
            .get(*entry_index)
            .map(|e| e.title())
            .unwrap_or("entry");
        let heading = format!("Kernel Command Line: {}", title);
        let max_cols = inner_w / layout.cell.max(1);
        draw_text(
            fb,
            inner_x,
            layout.y,
            layout.scale,
            max_cols,
            &heading,
            to_blt(palette.text),
        );
        if *read_only {
            let banner_y = layout.y + layout.cell * 2;
            draw_rounded(
                fb,
                inner_x,
                banner_y,
                inner_w,
                layout.cell * 2,
                layout.scale * 3,
                to_blt(palette.lock_bg),
            );
            let msg = if state.eac_locked() {
                "READ-ONLY: elysian-eac enforces immutable cmdline"
            } else {
                "READ-ONLY: cmdline editor disabled by config"
            };
            draw_centered(
                fb,
                inner_x,
                inner_w,
                banner_y + layout.cell / 2,
                layout.scale,
                msg,
                to_blt(palette.lock_fg),
            );
        }
        let box_y = layout.y + layout.cell * 5;
        let display_buf = if *read_only {
            buffer.clone()
        } else {
            let pos = (*edit_pos).min(buffer.len());
            format!("{}|{}", &buffer[..pos], &buffer[pos..])
        };
        draw_rounded(
            fb,
            inner_x,
            box_y,
            inner_w,
            layout.cell * 2,
            layout.scale * 2,
            to_blt(palette.badge_bg),
        );
        draw_text(
            fb,
            inner_x + layout.cell / 2,
            box_y + layout.cell / 2,
            layout.scale,
            max_cols.saturating_sub(1),
            &display_buf,
            to_blt(palette.badge_fg),
        );
    } else if visible_indices.is_empty() {
        draw_centered(
            fb,
            inner_x,
            inner_w,
            layout.y + layout.cell,
            layout.scale,
            "No matching entries",
            to_blt(palette.text_muted),
        );
    } else {
        for (slot, (vis_pos, &entry_idx)) in visible_indices
            .iter()
            .enumerate()
            .skip(offset)
            .take(layout.visible)
            .enumerate()
        {
            let entry = &entries[entry_idx];
            let row_y = layout.row_y(slot);
            let text_row = row_y + (layout.height.saturating_sub(layout.cell)) / 2;
            let is_selected = vis_pos == selected_row;
            let text_color = if is_selected {
                draw_pill(
                    fb,
                    layout.x,
                    row_y,
                    layout.width,
                    layout.height,
                    to_blt(palette.pill_selected),
                );
                to_blt(palette.text_selected)
            } else {
                to_blt(palette.text)
            };

            let mut badges_px = 0usize;
            if theme.show_badges {
                let extra_profiles = if matches!(state.mode(), MenuMode::Profiles { .. }) {
                    0
                } else {
                    state.extra_profile_count(entry_idx)
                };
                let badges = entry_badges(entry, extra_profiles, state.eac_locked());
                let mut right_x = layout.x + layout.width - layout.cell / 2;
                for badge in badges.iter().rev() {
                    let b_w = (badge.label.len() + 2) * layout.cell;
                    if b_w + layout.cell * 6 >= layout.width.saturating_sub(badges_px) {
                        break;
                    }
                    right_x = right_x.saturating_sub(b_w);
                    let (bg, fg) = badge_colors(badge.kind, palette, high_contrast);
                    let b_h = layout.cell + layout.scale * 2;
                    let b_y = row_y + layout.height.saturating_sub(b_h) / 2;
                    draw_rounded(fb, right_x, b_y, b_w, b_h, b_h / 2, bg);
                    draw_text(
                        fb,
                        right_x + layout.cell,
                        b_y + layout.scale,
                        layout.scale,
                        badge.label.len(),
                        &badge.label,
                        fg,
                    );
                    right_x = right_x.saturating_sub(layout.scale * 3);
                    badges_px += b_w + layout.scale * 3;
                }
            }

            let avail_cols =
                layout.width.saturating_sub(layout.cell * 2 + badges_px) / layout.cell.max(1);
            draw_text(
                fb,
                layout.text_x,
                text_row,
                layout.scale,
                avail_cols,
                entry.title(),
                text_color,
            );
        }

        if visible_indices.len() > layout.visible {
            draw_scrollbar(fb, layout, palette, offset, visible_indices.len());
        }
    }

    // Status row below divider.
    let status_row = layout.footer_y + layout.scale + layout.cell / 2;
    let status = match state.mode() {
        MenuMode::EditCmdline {
            read_only: true, ..
        } => String::from("Enter Boot (unchanged)  Esc Cancel"),
        MenuMode::EditCmdline {
            read_only: false, ..
        } => String::from("Enter Boot with edited cmdline  Esc Cancel"),
        _ => match state.remaining_ms() {
            Some(ms) => format!("Auto-boot in {} s (any key pauses)", ms.div_ceil(1000)),
            None if matches!(state.mode(), MenuMode::Profiles { .. }) => {
                let is_rollback = match state.mode() {
                    MenuMode::Profiles { parent_index, .. } => {
                        entries.get(*parent_index).is_some_and(|e| {
                            e.sort_name() == crate::generators::zfs_rollback::ZFS_ROLLBACK_GROUP_KEY
                        })
                    }
                    _ => false,
                };
                if is_rollback {
                    String::from("Left/Esc Back  Enter Boot Snapshot")
                } else {
                    String::from("Left/Esc Back  Enter Boot Profile")
                }
            }
            None if matches!(state.mode(), MenuMode::Search { .. }) => {
                String::from("Type to filter  Enter Boot  Esc Clear")
            }
            None if state.is_auto_boot_paused() => format!(
                "Paused  {}/{}  {}",
                selected_row.saturating_add(1).min(visible_indices.len()),
                visible_indices.len(),
                if high_contrast { "WCAG-AAA" } else { "Elysia" }
            ),
            None => format!(
                "{}/{}  {}",
                selected_row.saturating_add(1).min(visible_indices.len()),
                visible_indices.len(),
                if high_contrast { "WCAG-AAA" } else { "Elysia" }
            ),
        },
    };
    draw_centered(
        fb,
        inner_x,
        inner_w,
        status_row,
        layout.scale,
        &status,
        to_blt(palette.text_muted),
    );

    let line_step = layout.cell + layout.cell / 2;
    let mut next_row = status_row + line_step;

    if theme.show_attestation_footer {
        let att_line = attestation.format_line();
        draw_centered(
            fb,
            inner_x,
            inner_w,
            next_row,
            layout.scale,
            &att_line,
            to_blt(palette.gold),
        );
        next_row += line_step;
    }

    draw_centered(
        fb,
        inner_x,
        inner_w,
        next_row,
        layout.scale,
        HOTKEY_BAR,
        to_blt(palette.text_muted),
    );

    if let Some(position) = cursor {
        draw_cursor(fb, palette, layout.scale, position);
    }
}

fn translate_key(key: Key) -> Option<MenuKey> {
    match key {
        Key::Special(ScanCode::UP) => Some(MenuKey::Up),
        Key::Special(ScanCode::DOWN) => Some(MenuKey::Down),
        Key::Special(ScanCode::LEFT) => Some(MenuKey::Left),
        Key::Special(ScanCode::RIGHT) => Some(MenuKey::Right),
        Key::Special(ScanCode::HOME) => Some(MenuKey::Home),
        Key::Special(ScanCode::END) => Some(MenuKey::End),
        Key::Special(ScanCode::PAGE_UP) => Some(MenuKey::PageUp),
        Key::Special(ScanCode::PAGE_DOWN) => Some(MenuKey::PageDown),
        Key::Special(ScanCode::ESCAPE) => Some(MenuKey::Escape),
        Key::Special(ScanCode::DELETE) => Some(MenuKey::Delete),
        Key::Printable(c) => match char::from(c) {
            '\r' | '\n' => Some(MenuKey::Enter),
            '\x08' | '\x7f' => Some(MenuKey::Backspace),
            '\t' => Some(MenuKey::Tab),
            ch => Some(MenuKey::Char(ch)),
        },
        _ => None,
    }
}

fn run(
    input: &mut Input,
    mut mouse: Option<Mouse>,
    screens: &mut [Screen],
    theme: &MenuThemeConfiguration,
    attestation: &AttestationSummary,
    entries: &[BootableEntry],
    state: &mut MenuState,
) -> Result<MenuOutcome> {
    let bounds = screens[0].size();
    let page = screens[0].layout.visible;

    let mut events = Vec::from([input
        .wait_for_key_event()
        .context("unable to acquire key event")?]);
    if let Some(mouse) = &mouse {
        events.extend(mouse.events()?);
    }

    let mut cursor = mouse.as_ref().map(|_| (bounds.0 / 2, bounds.1 / 2));
    let mut button_down = false;
    let mut ticks = 0usize;

    loop {
        let high_contrast = state.high_contrast();
        let palette = resolve_palette(theme, high_contrast);
        let vis_len = state.visible_entry_indices().len();
        for screen in screens.iter_mut() {
            screen.ensure_base(theme, high_contrast);
            screen.offset = scroll_window(
                state.selected_row(),
                screen.offset,
                screen.layout.visible,
                vis_len,
            );
            let cursor_pos = cursor.map(|position| screen.locate(position, bounds));
            screen.fb.try_copy_from(&screen.base)?;
            render_frame(
                &mut screen.fb,
                &screen.layout,
                &palette,
                theme,
                attestation,
                entries,
                state,
                screen.offset,
                ticks,
                cursor_pos,
            );
            if screen.drawn {
                screen.fb.blit_changes(&screen.shown, &mut screen.gop)?;
            } else {
                screen.fb.blit(&mut screen.gop)?;
                screen.drawn = true;
            }
            core::mem::swap(&mut screen.fb, &mut screen.shown);
        }

        if wait_for_events(&events, Some(TICK))?.is_none() {
            ticks = ticks.wrapping_add(1);
            let outcome = state.tick(TICK.as_millis() as u64);
            if !matches!(outcome, MenuOutcome::Pending) {
                return Ok(outcome);
            }
            continue;
        }

        if let Some(raw_key) = input.read_key().context("unable to read key")?
            && let Some(key) = translate_key(raw_key)
        {
            let outcome = state.handle_key(key, page);
            if !matches!(outcome, MenuOutcome::Pending) {
                return Ok(outcome);
            }
        }

        if let (Some(mouse), Some(cursor)) = (mouse.as_mut(), cursor.as_mut())
            && let Some(down) = mouse.poll(cursor, bounds)?
        {
            let hovered = screens.iter().find_map(|screen| {
                let position = screen.locate(*cursor, bounds);
                screen
                    .layout
                    .slot_at(position)
                    .map(|slot| screen.offset + slot)
            });
            if let Some(row) = hovered {
                state.select_visible_row(row);
                if down && !button_down {
                    let outcome = state.handle_key(MenuKey::Enter, page);
                    if !matches!(outcome, MenuOutcome::Pending) {
                        return Ok(outcome);
                    }
                }
            }
            button_down = down;
        }
    }
}

impl GraphicalMenu {
    /// Displays the graphical menu and returns the chosen boot entry or power action.
    pub fn select_dispatch<'a>(
        &self,
        timeout: Option<Duration>,
        entries: &'a [BootableEntry],
    ) -> Result<GraphicalMenuOutcome<'a>> {
        let default = entries
            .iter()
            .position(|entry| entry.is_default())
            .context("no default entry available")?;

        if timeout.is_some_and(|t| t.is_zero()) {
            return Ok(GraphicalMenuOutcome::Boot {
                entry: &entries[default],
                cmdline_override: None,
            });
        }

        let start_hc =
            self.theme.high_contrast || self.theme.preset == MenuThemePreset::HighContrast;
        let mut screens = Screen::open_all(
            entries,
            &self.theme,
            self.enable_logo,
            self.enable_animation,
            start_hc,
        )?;
        log::info!(
            "graphical boot menu opened: screens={} logo={} animation={} preset={:?} hc={} eac_locked={}",
            screens.len(),
            self.enable_logo,
            self.enable_animation,
            self.theme.preset,
            start_hc,
            self.attestation.eac_locked
        );
        let mut mouse = self.enable_mouse.then(Mouse::open).flatten();
        let meta = build_entry_meta(entries);
        let timeout_ms = timeout.map(|d| d.as_millis().min(u64::MAX as u128) as u64);
        let mut state = MenuState::new(
            meta,
            timeout_ms,
            start_hc,
            self.attestation.eac_locked,
            self.theme.enable_editor,
            self.theme.enable_search,
            self.theme.enable_hotkeys,
        );

        let result = uefi::system::with_stdin(|input| {
            run(
                input,
                mouse.take(),
                &mut screens,
                &self.theme,
                &self.attestation,
                entries,
                &mut state,
            )
        });

        // Guard against null ConOut on INSYDE H2O firmware (upstream #96).
        if eficore::handle::stdout_handle().is_some() {
            let _ = uefi::system::with_stdout(|output| output.clear());
        }

        match result? {
            MenuOutcome::Boot {
                entry_index,
                cmdline_override,
            } => Ok(GraphicalMenuOutcome::Boot {
                entry: &entries[entry_index],
                cmdline_override,
            }),
            MenuOutcome::Power(action) => Ok(GraphicalMenuOutcome::Power(action)),
            MenuOutcome::Pending => Ok(GraphicalMenuOutcome::Boot {
                entry: &entries[default],
                cmdline_override: None,
            }),
        }
    }
}

impl BootMenu for GraphicalMenu {
    fn select<'a>(
        &self,
        timeout: Option<Duration>,
        entries: &'a [BootableEntry],
    ) -> Result<&'a BootableEntry> {
        match self.select_dispatch(timeout, entries)? {
            GraphicalMenuOutcome::Boot { entry, .. } => Ok(entry),
            GraphicalMenuOutcome::Power(_) => entries
                .iter()
                .find(|e| e.is_default())
                .context("no default entry available"),
        }
    }
}

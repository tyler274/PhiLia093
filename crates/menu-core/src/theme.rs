//! Color palettes, Elysia crystalline theme, WCAG AAA high-contrast preset,
//! and allocation-free sRGB contrast ratio arithmetic.

/// Default graphical menu header title.
pub const DEFAULT_MENU_TITLE: &str = "PhiLia093 \u{2014} Elysian Realm";

/// 8-bit sRGB color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb {
    /// Red channel.
    pub r: u8,
    /// Green channel.
    pub g: u8,
    /// Blue channel.
    pub b: u8,
}

impl Rgb {
    /// Constructs a new sRGB color.
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Linearly interpolates between `self` and `other` at `step / steps`.
    ///
    /// Uses `i128` intermediates so extreme `step` / `steps` values (including
    /// `steps > i64::MAX`) never wrap negative or overflow.
    #[must_use]
    pub const fn lerp(self, other: Self, step: usize, steps: usize) -> Self {
        let denom = if steps == 0 { 1 } else { steps } as i128;
        let clamped = if step > steps { steps } else { step } as i128;
        Self {
            r: lerp_channel(self.r, other.r, clamped, denom),
            g: lerp_channel(self.g, other.g, clamped, denom),
            b: lerp_channel(self.b, other.b, clamped, denom),
        }
    }
}

const fn lerp_channel(a: u8, b: u8, clamped: i128, denom: i128) -> u8 {
    let v = a as i128 + (b as i128 - a as i128) * clamped / denom;
    if v < 0 {
        0
    } else if v > 255 {
        255
    } else {
        v as u8
    }
}

/// Built-in visual presets for the graphical boot menu.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MenuThemeId {
    /// Pearlescent-white, sakura-pink, and champagne-gold crystalline theme.
    #[default]
    Elysia,
    /// Strict WCAG AAA high-contrast theme (all text/background pairs >= 7.0:1).
    HighContrast,
    /// Legacy deep plum and sakura theme retained for compatibility.
    Twilight,
}

/// Complete color palette for rendering the graphical boot menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MenuPalette {
    /// Top color of the vertical background gradient.
    pub bg_top: Rgb,
    /// Bottom color of the vertical background gradient.
    pub bg_bottom: Rgb,
    /// Subtle crystalline sparkle/prism accent on the background.
    pub bg_sparkle: Rgb,
    /// Panel fill behind the boot entry list.
    pub panel: Rgb,
    /// Outer edge border of the panel.
    pub panel_edge: Rgb,
    /// Secondary champagne-gold inner hairline border.
    pub gold_hairline: Rgb,
    /// Fill color for the selected entry pill.
    pub pill_selected: Rgb,
    /// Primary accent color (title, scrollbar thumb, focus ring).
    pub accent: Rgb,
    /// Secondary gold accent (badges, lock icon, section dividers).
    pub gold: Rgb,
    /// Text color for unselected entries and primary labels.
    pub text: Rgb,
    /// Text color drawn inside `pill_selected`.
    pub text_selected: Rgb,
    /// Text color for secondary status and footer text.
    pub text_muted: Rgb,
    /// Background color for warning / read-only EAC lock banner.
    pub lock_bg: Rgb,
    /// Foreground text color for warning / read-only EAC lock banner.
    pub lock_fg: Rgb,
    /// Badge fill for default / normal tags.
    pub badge_bg: Rgb,
    /// Badge foreground text.
    pub badge_fg: Rgb,
    /// Mouse cursor fill.
    pub cursor_fill: Rgb,
    /// Mouse cursor outline.
    pub cursor_outline: Rgb,
}

impl MenuPalette {
    /// Returns the built-in palette for `preset`.
    #[must_use]
    pub const fn for_preset(preset: MenuThemeId) -> Self {
        match preset {
            MenuThemeId::Elysia => Self::elysia(),
            MenuThemeId::HighContrast => Self::high_contrast(),
            MenuThemeId::Twilight => Self::twilight(),
        }
    }

    /// Pearlescent-white / sakura-pink / champagne-gold crystalline Elysia theme.
    #[must_use]
    pub const fn elysia() -> Self {
        Self {
            bg_top: Rgb::new(0xfc, 0xf6, 0xfa),
            bg_bottom: Rgb::new(0xf1, 0xdf, 0xec),
            bg_sparkle: Rgb::new(0xff, 0xff, 0xff),
            panel: Rgb::new(0xff, 0xff, 0xff),
            panel_edge: Rgb::new(0xea, 0x98, 0xbd),
            gold_hairline: Rgb::new(0xdf, 0xb4, 0x6f),
            pill_selected: Rgb::new(0xb4, 0x23, 0x66),
            accent: Rgb::new(0x9a, 0x1b, 0x57),
            gold: Rgb::new(0x8a, 0x5c, 0x16),
            text: Rgb::new(0x28, 0x14, 0x26),
            text_selected: Rgb::new(0xff, 0xff, 0xff),
            text_muted: Rgb::new(0x55, 0x35, 0x4f),
            lock_bg: Rgb::new(0x5c, 0x16, 0x35),
            lock_fg: Rgb::new(0xff, 0xf4, 0xd6),
            badge_bg: Rgb::new(0xf6, 0xe4, 0xee),
            badge_fg: Rgb::new(0x6e, 0x17, 0x42),
            cursor_fill: Rgb::new(0xff, 0xff, 0xff),
            cursor_outline: Rgb::new(0x6e, 0x17, 0x42),
        }
    }

    /// WCAG AAA high-contrast preset (every text/background pair >= 7.0:1).
    #[must_use]
    pub const fn high_contrast() -> Self {
        Self {
            bg_top: Rgb::new(0x00, 0x00, 0x00),
            bg_bottom: Rgb::new(0x00, 0x00, 0x00),
            bg_sparkle: Rgb::new(0x00, 0x00, 0x00),
            panel: Rgb::new(0x00, 0x00, 0x00),
            panel_edge: Rgb::new(0xff, 0xff, 0xff),
            gold_hairline: Rgb::new(0xff, 0xff, 0x00),
            pill_selected: Rgb::new(0xff, 0xff, 0x00),
            accent: Rgb::new(0x00, 0xff, 0xff),
            gold: Rgb::new(0xff, 0xff, 0x00),
            text: Rgb::new(0xff, 0xff, 0xff),
            text_selected: Rgb::new(0x00, 0x00, 0x00),
            text_muted: Rgb::new(0xe6, 0xe6, 0xe6),
            lock_bg: Rgb::new(0xff, 0xff, 0x00),
            lock_fg: Rgb::new(0x00, 0x00, 0x00),
            badge_bg: Rgb::new(0xff, 0xff, 0xff),
            badge_fg: Rgb::new(0x00, 0x00, 0x00),
            cursor_fill: Rgb::new(0xff, 0xff, 0x00),
            cursor_outline: Rgb::new(0x00, 0x00, 0x00),
        }
    }

    /// Legacy deep plum and sakura preset matching earlier builds.
    #[must_use]
    pub const fn twilight() -> Self {
        Self {
            bg_top: Rgb::new(0x3a, 0x1c, 0x4e),
            bg_bottom: Rgb::new(0x16, 0x0c, 0x24),
            bg_sparkle: Rgb::new(0x63, 0x3b, 0x7d),
            panel: Rgb::new(0x22, 0x12, 0x34),
            panel_edge: Rgb::new(0x4a, 0x2e, 0x66),
            gold_hairline: Rgb::new(0xcf, 0xa8, 0x6a),
            pill_selected: Rgb::new(0xff, 0x7a, 0xb8),
            accent: Rgb::new(0xff, 0xa6, 0xd0),
            gold: Rgb::new(0xf2, 0xc9, 0x7d),
            text: Rgb::new(0xf3, 0xd9, 0xea),
            text_selected: Rgb::new(0x3a, 0x10, 0x2c),
            text_muted: Rgb::new(0xb9, 0x9a, 0xc9),
            lock_bg: Rgb::new(0x4a, 0x16, 0x30),
            lock_fg: Rgb::new(0xff, 0xe0, 0xa3),
            badge_bg: Rgb::new(0x3d, 0x21, 0x58),
            badge_fg: Rgb::new(0xff, 0xbf, 0xdd),
            cursor_fill: Rgb::new(0xff, 0xff, 0xff),
            cursor_outline: Rgb::new(0x3a, 0x10, 0x2c),
        }
    }

    /// Returns a copy with any specified color overrides applied.
    #[must_use]
    pub const fn with_overrides(mut self, overrides: &PaletteOverrides) -> Self {
        if let Some(c) = overrides.bg_top {
            self.bg_top = c;
        }
        if let Some(c) = overrides.bg_bottom {
            self.bg_bottom = c;
        }
        if let Some(c) = overrides.panel {
            self.panel = c;
        }
        if let Some(c) = overrides.panel_edge {
            self.panel_edge = c;
        }
        if let Some(c) = overrides.accent {
            self.accent = c;
        }
        if let Some(c) = overrides.gold {
            self.gold = c;
        }
        if let Some(c) = overrides.text {
            self.text = c;
        }
        if let Some(c) = overrides.text_selected {
            self.text_selected = c;
        }
        if let Some(c) = overrides.text_muted {
            self.text_muted = c;
        }
        self
    }

    /// Checks whether every foreground/background text pair meets WCAG AAA (>= 7.00:1).
    #[must_use]
    pub const fn meets_wcag_aaa(&self) -> bool {
        self.min_contrast_ratio_x100() >= 700
    }

    /// Checks whether every foreground/background text pair meets WCAG AA (>= 4.50:1).
    #[must_use]
    pub const fn meets_wcag_aa(&self) -> bool {
        self.min_contrast_ratio_x100() >= 450
    }

    /// Returns the minimum WCAG 2.x contrast ratio (scaled by `100`) across
    /// all seven foreground/background text pairs in this palette.
    #[must_use]
    pub const fn min_contrast_ratio_x100(&self) -> u32 {
        let pairs = [
            contrast_ratio_x100(self.text, self.panel),
            contrast_ratio_x100(self.text_selected, self.pill_selected),
            contrast_ratio_x100(self.text_muted, self.panel),
            contrast_ratio_x100(self.accent, self.bg_top),
            contrast_ratio_x100(self.gold, self.panel),
            contrast_ratio_x100(self.lock_fg, self.lock_bg),
            contrast_ratio_x100(self.badge_fg, self.badge_bg),
        ];
        let mut min = pairs[0];
        let mut i = 1;
        while i < pairs.len() {
            if pairs[i] < min {
                min = pairs[i];
            }
            i += 1;
        }
        min
    }
}

/// Optional per-channel palette overrides parsed from `[menu.theme]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaletteOverrides {
    /// Override for background top color.
    pub bg_top: Option<Rgb>,
    /// Override for background bottom color.
    pub bg_bottom: Option<Rgb>,
    /// Override for panel fill color.
    pub panel: Option<Rgb>,
    /// Override for panel border color.
    pub panel_edge: Option<Rgb>,
    /// Override for primary accent color.
    pub accent: Option<Rgb>,
    /// Override for champagne-gold accent color.
    pub gold: Option<Rgb>,
    /// Override for primary text color.
    pub text: Option<Rgb>,
    /// Override for selected entry text color.
    pub text_selected: Option<Rgb>,
    /// Override for secondary/muted text color.
    pub text_muted: Option<Rgb>,
}

/// Parses a strict `#RRGGBB` or `RRGGBB` hexadecimal color string.
#[must_use]
pub const fn parse_hex_rgb(input: &str) -> Option<Rgb> {
    let bytes = input.as_bytes();
    let hex = if bytes.len() == 7 && bytes[0] == b'#' {
        [bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6]]
    } else if bytes.len() == 6 {
        [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]
    } else {
        return None;
    };
    let (Some(r), Some(g), Some(b)) = (
        parse_hex_byte(hex[0], hex[1]),
        parse_hex_byte(hex[2], hex[3]),
        parse_hex_byte(hex[4], hex[5]),
    ) else {
        return None;
    };
    Some(Rgb::new(r, g, b))
}

const fn parse_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn parse_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    let (Some(h), Some(l)) = (parse_hex_nibble(hi), parse_hex_nibble(lo)) else {
        return None;
    };
    Some((h << 4) | l)
}

/// 17-entry piecewise-linear sRGB-to-linear LUT scaled to `0..=10_000`
/// (exact at indices `0, 16, 32, ..., 255` with max error `< 0.0005`).
const SRGB_LINEAR_LUT: [u32; 17] = [
    0, 50, 134, 273, 474, 742, 1084, 1506, 2016, 2617, 3315, 4118, 5029, 6053, 7198, 8469, 10_000,
];

const fn srgb_channel_to_linear_x10000(v: u8) -> u32 {
    let idx = (v as usize) >> 4;
    let rem = (v as u32) & 0x0f;
    let lo = SRGB_LINEAR_LUT[idx];
    let hi = SRGB_LINEAR_LUT[idx + 1];
    lo + ((hi - lo) * rem) / 16
}

/// Computes the WCAG relative luminance scaled by `10_000` (`0..=10_000`).
#[must_use]
pub const fn relative_luminance_x10000(c: Rgb) -> u32 {
    let r = srgb_channel_to_linear_x10000(c.r);
    let g = srgb_channel_to_linear_x10000(c.g);
    let b = srgb_channel_to_linear_x10000(c.b);
    (2126 * r + 7152 * g + 722 * b) / 10_000
}

/// Computes the WCAG 2.x contrast ratio between two colors scaled by `100`
/// (for example, `2100` represents `21.00:1`, `700` represents `7.00:1`).
#[must_use]
pub const fn contrast_ratio_x100(fg: Rgb, bg: Rgb) -> u32 {
    let l1 = relative_luminance_x10000(fg);
    let l2 = relative_luminance_x10000(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    ((hi + 500) * 100) / (lo + 500)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgb_lerp_overflow_free_across_extreme_steps() {
        let a = Rgb::new(0, 40, 255);
        let b = Rgb::new(255, 200, 0);
        assert_eq!(a.lerp(b, 0, 0), a);
        assert_eq!(a.lerp(b, 5, 0), a);
        assert_eq!(a.lerp(b, 0, 100), a);
        assert_eq!(a.lerp(b, 100, 100), b);
        assert_eq!(a.lerp(b, 200, 100), b);
        let big = (i64::MAX as usize) / 10;
        assert_eq!(a.lerp(b, big, big), b);
        assert_eq!(a.lerp(b, usize::MAX, usize::MAX), b);
        let half = a.lerp(b, usize::MAX / 2, usize::MAX);
        assert!((127..=128).contains(&half.r));
        assert!((119..=121).contains(&half.g));
        assert!((127..=128).contains(&half.b));
    }
}

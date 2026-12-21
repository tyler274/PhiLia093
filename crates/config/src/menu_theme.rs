//! Declarative `[menu.theme]` configuration for the PhiLia093 Elysia boot menu.

use alloc::string::String;
use serde::{Deserialize, Serialize};

/// Top-level `[menu]` configuration block.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct MenuConfiguration {
    /// Visual theme, HiDPI scale, badges, footer, and interactive feature flags.
    #[serde(default)]
    pub theme: MenuThemeConfiguration,
}

/// Built-in color theme preset selector.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum MenuThemePreset {
    /// Pearlescent-white, sakura-pink, and champagne-gold Elysia crystalline theme.
    #[default]
    Elysia,
    /// Strict WCAG AAA high-contrast preset (`>= 7:1` contrast on all text pairs).
    HighContrast,
    /// Legacy deep plum and sakura preset.
    Twilight,
}

/// Declarative HiDPI scaling mode for the graphical boot menu.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MenuThemeScale {
    /// Automatically pick `1x`, `2x`, or `3x` based on framebuffer resolution.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    /// Force `1x` scaling.
    #[serde(rename = "1x")]
    Scale1x,
    /// Force `2x` scaling.
    #[serde(rename = "2x")]
    Scale2x,
    /// Force `3x` scaling.
    #[serde(rename = "3x")]
    Scale3x,
}

/// Optional `#RRGGBB` palette overrides under `[menu.theme.colors]`.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct MenuThemeColors {
    /// Background gradient top color (`#RRGGBB`).
    #[serde(rename = "bg-top", default)]
    pub bg_top: Option<String>,
    /// Background gradient bottom color (`#RRGGBB`).
    #[serde(rename = "bg-bottom", default)]
    pub bg_bottom: Option<String>,
    /// Panel fill color (`#RRGGBB`).
    #[serde(default)]
    pub panel: Option<String>,
    /// Panel border color (`#RRGGBB`).
    #[serde(rename = "panel-edge", default)]
    pub panel_edge: Option<String>,
    /// Primary accent color (`#RRGGBB`).
    #[serde(default)]
    pub accent: Option<String>,
    /// Champagne-gold accent color (`#RRGGBB`).
    #[serde(default)]
    pub gold: Option<String>,
    /// Primary entry text color (`#RRGGBB`).
    #[serde(default)]
    pub text: Option<String>,
    /// Selected entry text color (`#RRGGBB`).
    #[serde(rename = "text-selected", default)]
    pub text_selected: Option<String>,
    /// Secondary/footer muted text color (`#RRGGBB`).
    #[serde(rename = "text-muted", default)]
    pub text_muted: Option<String>,
}

/// Declarative `[menu.theme]` settings.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct MenuThemeConfiguration {
    /// Visual theme preset (`"elysia"`, `"high-contrast"`, or `"twilight"`).
    #[serde(default)]
    pub preset: MenuThemePreset,
    /// Start in WCAG AAA high-contrast mode (still toggleable live with `h`).
    #[serde(rename = "high-contrast", default)]
    pub high_contrast: bool,
    /// Header title rendered beside the Love Elf logo.
    #[serde(default = "default_title")]
    pub title: String,
    /// HiDPI scaling mode (`"auto"`, `"1x"`, `"2x"`, or `"3x"`).
    #[serde(default)]
    pub scale: MenuThemeScale,
    /// Show the transparent PhiLia093 emblem (`assets/logo-philia093.png`).
    #[serde(rename = "show-logo", default = "default_true")]
    pub show_logo: bool,
    /// Gently animate the logo while waiting for input.
    #[serde(rename = "animate-logo", default = "default_true")]
    pub animate_logo: bool,
    /// Show compact entry badges (`DEF`, `ELYSIA`, `ZFS`, `UKI`, `EAC`, `+NP`).
    #[serde(rename = "show-badges", default = "default_true")]
    pub show_badges: bool,
    /// Show live Secure Boot / TPM2 / IOMMU attestation footer.
    #[serde(rename = "show-attestation-footer", default = "default_true")]
    pub show_attestation_footer: bool,
    /// Allow interactive command-line editing (`e`). Always forced read-only when
    /// `[security.eac] mode = "enforce"`.
    #[serde(rename = "enable-editor", default = "default_true")]
    pub enable_editor: bool,
    /// Allow interactive `/` substring search across entries.
    #[serde(rename = "enable-search", default = "default_true")]
    pub enable_search: bool,
    /// Allow `f` (firmware setup), `r` (reboot), and `p` (poweroff) hotkeys.
    #[serde(rename = "enable-hotkeys", default = "default_true")]
    pub enable_hotkeys: bool,
    /// Optional hex RGB color overrides.
    #[serde(default)]
    pub colors: MenuThemeColors,
}

fn default_title() -> String {
    String::from("PhiLia093 \u{2014} Elysian Realm")
}

fn default_true() -> bool {
    true
}

impl Default for MenuThemeConfiguration {
    fn default() -> Self {
        Self {
            preset: MenuThemePreset::Elysia,
            high_contrast: false,
            title: default_title(),
            scale: MenuThemeScale::Auto,
            show_logo: true,
            animate_logo: true,
            show_badges: true,
            show_attestation_footer: true,
            enable_editor: true,
            enable_search: true,
            enable_hotkeys: true,
            colors: MenuThemeColors::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_theme_is_elysia_philia093() {
        let cfg = MenuThemeConfiguration::default();
        assert_eq!(cfg.preset, MenuThemePreset::Elysia);
        assert!(!cfg.high_contrast);
        assert_eq!(cfg.title, "PhiLia093 \u{2014} Elysian Realm");
        assert_eq!(cfg.scale, MenuThemeScale::Auto);
        assert!(cfg.show_logo && cfg.show_badges && cfg.show_attestation_footer);
        assert!(cfg.enable_editor && cfg.enable_search && cfg.enable_hotkeys);
    }

    #[test]
    fn deserializes_menu_theme_overrides() {
        use serde::de::value::{Error, MapDeserializer, StrDeserializer};

        struct OptStr(&'static str);
        impl<'de> serde::de::IntoDeserializer<'de, Error> for OptStr {
            type Deserializer = OptStr;
            fn into_deserializer(self) -> Self::Deserializer {
                self
            }
        }
        impl<'de> serde::Deserializer<'de> for OptStr {
            type Error = Error;
            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                visitor.visit_str(self.0)
            }
            fn deserialize_option<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                visitor.visit_some(StrDeserializer::<Error>::new(self.0))
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf unit unit_struct newtype_struct seq tuple tuple_struct
                map struct enum identifier ignored_any
            }
        }

        let empty_colors = MapDeserializer::<_, Error>::new(
            alloc::vec![("accent", OptStr("#b42366")), ("gold", OptStr("#dfb46f"))].into_iter(),
        );
        let colors = MenuThemeColors::deserialize(empty_colors).expect("valid colors");
        assert_eq!(colors.accent.as_deref(), Some("#b42366"));
        assert_eq!(colors.gold.as_deref(), Some("#dfb46f"));

        let preset = MenuThemePreset::deserialize(StrDeserializer::<Error>::new("high-contrast"))
            .expect("valid preset");
        assert_eq!(preset, MenuThemePreset::HighContrast);
        let scale =
            MenuThemeScale::deserialize(StrDeserializer::<Error>::new("2x")).expect("valid scale");
        assert_eq!(scale, MenuThemeScale::Scale2x);

        let empty_menu = MenuConfiguration::deserialize(MapDeserializer::<_, Error>::new(
            core::iter::empty::<(&str, &str)>(),
        ))
        .expect("empty menu deserializes to defaults");
        assert_eq!(empty_menu, MenuConfiguration::default());
    }
}

//! Fast, zero-`kani::assume` bounded model-checking proofs for `philia093-menu-core`.

use crate::{
    ConsoleAvailability, LayoutMetrics, LayoutRequest, MenuBackendKind, MenuKey, MenuOutcome,
    MenuPalette, MenuScaleMode, MenuState, MenuThemeId, RequestedMenuStyle, choose_menu_backend,
    compute_scale, parse_hex_rgb, scroll_window,
};
use alloc::string::String;
use alloc::vec;

#[kani::proof]
fn high_contrast_palette_wcag_aaa_all_pairs() {
    let hc = MenuPalette::for_preset(MenuThemeId::HighContrast);
    assert!(hc.meets_wcag_aaa());
}

#[kani::proof]
fn insyde_conout_unavailable_with_gop_always_promotes_to_graphical() {
    let style_sel: u8 = kani::any();
    let requested = match style_sel % 3 {
        0 => RequestedMenuStyle::Basic,
        1 => RequestedMenuStyle::Simple,
        _ => RequestedMenuStyle::Graphical,
    };
    let plan = choose_menu_backend(
        requested,
        ConsoleAvailability {
            stdout_ok: false,
            gop_ok: true,
        },
    );
    assert_eq!(plan.backend, MenuBackendKind::Graphical);
    assert!(plan.conout_fallback);
    assert!(plan.warning.is_some());
}

#[kani::proof]
#[kani::unwind(4)]
fn eac_locked_editor_never_emits_cmdline_override() {
    let mut state = MenuState::new(vec![], None, false, true, true, true, true);
    let ch: u8 = kani::any();
    let mapped = match ch % 5 {
        0 => MenuKey::Char('x'),
        1 => MenuKey::Backspace,
        2 => MenuKey::Delete,
        3 => MenuKey::Left,
        _ => MenuKey::Right,
    };
    let _ = state.handle_editor_key(mapped, 0, String::from("ro"), 2, false);
    let outcome = state.handle_editor_key(MenuKey::Enter, 0, String::from("ro"), 2, false);
    if let MenuOutcome::Boot {
        cmdline_override, ..
    } = outcome
    {
        assert!(cmdline_override.is_none());
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn layout_hidpi_scale_and_scroll_window_stay_in_bounds() {
    let w_idx: u8 = kani::any();
    let h_idx: u8 = kani::any();
    const WIDTHS: [usize; 5] = [1, 320, 640, 1920, 3840];
    const HEIGHTS: [usize; 5] = [1, 240, 480, 1080, 2160];
    let width = WIDTHS[w_idx as usize % WIDTHS.len()];
    let height = HEIGHTS[h_idx as usize % HEIGHTS.len()];
    let scale_sel: u8 = kani::any();
    let scale_mode = match scale_sel % 4 {
        0 => MenuScaleMode::Auto,
        1 => MenuScaleMode::Scale1x,
        2 => MenuScaleMode::Scale2x,
        _ => MenuScaleMode::Scale3x,
    };
    let scale = compute_scale(width, height, scale_mode);
    assert!((1..=3).contains(&scale));

    let entry_count = (kani::any::<u8>() as usize % 8) + 1;
    let m = LayoutMetrics::compute(LayoutRequest {
        screen: (width, height),
        entry_count,
        longest_title_chars: 16,
        title_len: 24,
        logo_dims: (150, 116),
        show_logo: true,
        animate_logo: true,
        scale_mode,
        extra_footer_rows: 2,
    });
    assert!(m.visible >= 1);
    assert!(m.panel.0 <= width);
    assert!(m.panel.1 <= height);
    assert!(m.panel.0.saturating_add(m.panel.2) <= width);
    assert!(m.panel.1.saturating_add(m.panel.3) <= height);

    let sel = kani::any::<u8>() as usize % entry_count;
    let off = kani::any::<u8>() as usize % entry_count;
    let next_off = scroll_window(sel, off, m.visible, entry_count);
    assert!(next_off <= entry_count.saturating_sub(m.visible));
}

#[kani::proof]
#[kani::unwind(10)]
fn parse_hex_rgb_rejects_short_and_non_hex() {
    assert!(parse_hex_rgb("").is_none());
    assert!(parse_hex_rgb("#12345").is_none());
    assert!(parse_hex_rgb("#12345Z").is_none());
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let hex_digit = |n: u8| -> u8 {
        let v = n & 0x0f;
        if v < 10 { b'0' + v } else { b'a' + (v - 10) }
    };
    let buf = [
        b'#',
        hex_digit(b0 >> 4),
        hex_digit(b0),
        hex_digit(b1 >> 4),
        hex_digit(b1),
        b'0',
        b'f',
    ];
    let s = core::str::from_utf8(&buf).unwrap();
    let parsed = parse_hex_rgb(s).unwrap();
    assert_eq!(parsed.r, b0);
    assert_eq!(parsed.g, b1);
    assert_eq!(parsed.b, 0x0f);
}

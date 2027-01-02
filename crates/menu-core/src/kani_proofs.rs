//! Fast, zero-`kani::assume` bounded model-checking proofs for `philia093-menu-core`.

use crate::{
    ConsoleAvailability, EacEnforcementOutcome, EacRuntimeObservations, EacRuntimePolicy,
    LayoutMetrics, LayoutRequest, MenuBackendKind, MenuKey, MenuOutcome, MenuPalette,
    MenuScaleMode, MenuState, MenuThemeId, RequestedMenuStyle, RollbackMenuAction,
    RollbackMenuEntry, RollbackSubmenuState, choose_menu_backend, compute_scale,
    evaluate_eac_runtime, parse_hex_rgb, scroll_window, verify_karl_handoff_slot,
};
use alloc::string::String;
use alloc::vec;

#[kani::proof]
fn high_contrast_palette_wcag_aaa_all_pairs() {
    let hc = MenuPalette::for_preset(MenuThemeId::HighContrast);
    assert!(hc.meets_wcag_aaa());
    assert!(hc.meets_wcag_aa());
}

#[kani::proof]
fn all_builtin_themes_meet_wcag_aa() {
    let sel: u8 = kani::any();
    let preset = match sel % 3 {
        0 => MenuThemeId::Elysia,
        1 => MenuThemeId::HighContrast,
        _ => MenuThemeId::Twilight,
    };
    let palette = MenuPalette::for_preset(preset);
    assert!(palette.meets_wcag_aa());
    assert!(palette.min_contrast_ratio_x100() >= 450);
}

#[kani::proof]
fn layout_1280x800_and_hidpi_centered_and_in_bounds() {
    const SCREENS: [(usize, usize); 4] = [(1280, 800), (1920, 1080), (2560, 1440), (3840, 2160)];
    let idx = kani::any::<u8>() as usize % SCREENS.len();
    let screen = SCREENS[idx];
    let m = LayoutMetrics::compute(LayoutRequest {
        screen,
        entry_count: 4,
        longest_title_chars: 28,
        title_len: 25,
        logo_dims: (160, 160),
        show_logo: true,
        animate_logo: true,
        scale_mode: MenuScaleMode::Auto,
        extra_footer_rows: 2,
    });
    assert!(m.is_centered_within(screen.0));
    assert!(m.panel.0.saturating_add(m.panel.2) <= screen.0);
    assert!(m.panel.1.saturating_add(m.panel.3) <= screen.1);
    assert!(m.footer_y < m.panel.1.saturating_add(m.panel.3));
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

#[kani::proof]
fn eac_enforce_never_passes_with_missing_invariant() {
    let policy = EacRuntimePolicy {
        enabled: true,
        enforce: true,
        require_secure_boot: true,
        require_tpm_pcr_policy: true,
        required_pcr_mask: kani::any(),
        require_dma_lock: true,
        require_karl: true,
        min_blocklist_epoch: kani::any(),
    };
    let obs = EacRuntimeObservations {
        secure_boot_enforcing: kani::any(),
        tpm2_pcr_banks: kani::any(),
        observed_pcr_mask: kani::any(),
        dma_locked: kani::any(),
        karl_boot_gen: kani::any(),
        karl_seed_commitment: kani::any(),
        blocklist_loaded: kani::any(),
        blocklist_epoch: kani::any(),
        cmdline_override_requested: kani::any(),
    };
    if let Ok(outcome) = evaluate_eac_runtime(&policy, &obs) {
        assert_eq!(outcome, EacEnforcementOutcome::Enforced);
        assert!(!obs.cmdline_override_requested);
        assert!(obs.secure_boot_enforcing);
        assert!(obs.tpm2_pcr_banks != 0);
        assert!((obs.observed_pcr_mask & policy.required_pcr_mask) == policy.required_pcr_mask);
        assert!(obs.dma_locked);
        assert!(obs.karl_boot_gen != 0);
        assert!(obs.karl_seed_commitment != 0);
        if policy.min_blocklist_epoch > 0 {
            assert!(obs.blocklist_loaded);
            assert!(obs.blocklist_epoch >= policy.min_blocklist_epoch);
        }
    }
}

#[kani::proof]
fn karl_slot_validator_rejects_partial_pairs() {
    let boot_gen: u32 = kani::any();
    let seed: u64 = kani::any();
    match verify_karl_handoff_slot(boot_gen, seed) {
        Ok(present) => {
            assert_eq!(present, boot_gen != 0);
            assert_eq!(boot_gen == 0, seed == 0);
        }
        Err(_) => {
            assert_ne!(boot_gen == 0, seed == 0);
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn rollback_submenu_navigation_stays_in_bounds() {
    let g0: u64 = kani::any();
    let g1: u64 = kani::any();
    let mut state = RollbackSubmenuState::new(vec![
        RollbackMenuEntry {
            generation: g0,
            snapshot_name: String::from("a"),
            root_uri: String::from("zfs:rpool@a:/"),
            creation_txg: 1,
        },
        RollbackMenuEntry {
            generation: g1,
            snapshot_name: String::from("b"),
            root_uri: String::from("zfs:rpool@b:/"),
            creation_txg: 2,
        },
    ]);
    assert!(state.len() <= 2);
    let key_sel: u8 = kani::any();
    let key = match key_sel % 6 {
        0 => MenuKey::Up,
        1 => MenuKey::Down,
        2 => MenuKey::Home,
        3 => MenuKey::End,
        4 => MenuKey::Escape,
        _ => MenuKey::Enter,
    };
    let action = state.handle_key(key, 2);
    assert!(state.selected() < state.len());
    if let RollbackMenuAction::ConfirmBoot { index, generation } = action {
        assert_eq!(state.entries()[index].generation, generation);
    }
}

#[kani::proof]
fn try_compute_and_checked_scroll_reject_invalid_geometry() {
    use crate::{
        MAX_FRAMEBUFFER_DIM, MAX_MENU_ENTRIES, checked_scroll_window, is_valid_fb_request,
    };

    let width: usize = kani::any();
    let height: usize = kani::any();
    let entries: usize = kani::any();
    if is_valid_fb_request(width, height, entries) {
        assert!(width > 0 && width <= MAX_FRAMEBUFFER_DIM);
        assert!(height > 0 && height <= MAX_FRAMEBUFFER_DIM);
        assert!(entries <= MAX_MENU_ENTRIES);
    }
    let sel: usize = kani::any();
    let off: usize = kani::any();
    let vis: usize = kani::any();
    let total: usize = kani::any();
    if let Some(next) = checked_scroll_window(sel, off, vis, total) {
        assert!(vis > 0 && total > 0 && off < total);
        assert!(next <= total.saturating_sub(vis));
    }
}

#[kani::proof]
fn rgb_lerp_overflow_free_and_clamped_to_endpoints() {
    use crate::Rgb;

    const STEPS: [usize; 6] = [
        0,
        1,
        16,
        (i64::MAX as usize) / 10,
        i64::MAX as usize,
        usize::MAX,
    ];
    let a = Rgb::new(kani::any(), kani::any(), kani::any());
    let b = Rgb::new(kani::any(), kani::any(), kani::any());
    let steps = STEPS[kani::any::<u8>() as usize % STEPS.len()];
    let step = match kani::any::<u8>() % 5 {
        0 => 0,
        1 => 1,
        2 => steps / 2,
        3 => steps,
        _ => usize::MAX,
    };
    let out = a.lerp(b, step, steps);
    assert!((a.r.min(b.r)..=a.r.max(b.r)).contains(&out.r));
    assert!((a.g.min(b.g)..=a.g.max(b.g)).contains(&out.g));
    assert!((a.b.min(b.b)..=a.b.max(b.b)).contains(&out.b));
    if steps == 0 || step == 0 {
        assert_eq!(out, a);
    } else if step >= steps {
        assert_eq!(out, b);
    }
}

#[kani::proof]
fn scroll_window_extreme_totals_never_overflow() {
    let sel: usize = kani::any();
    let off: usize = kani::any();
    let vis: usize = kani::any();
    let total: usize = kani::any();
    let next = scroll_window(sel, off, vis, total);
    if total == 0 || vis == 0 || total <= vis {
        assert_eq!(next, 0);
    } else {
        assert!(next <= total - vis);
    }
}

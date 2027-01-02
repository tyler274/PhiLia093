//! HiDPI (`1x`/`2x`/`3x`) layout geometry calculator with overflow-free invariants.

/// Glyph pixel width/height for the embedded 8x8 bitmap font.
pub const GLYPH_SIZE: usize = 8;

/// Maximum accepted framebuffer width or height in pixels.
pub const MAX_FRAMEBUFFER_DIM: usize = 16_384;

/// Maximum accepted boot-menu entry count for layout geometry computation.
pub const MAX_MENU_ENTRIES: usize = 65_536;

/// Spacing between header and main panel in character cells.
pub const HEADER_GAP_CELLS: usize = 2;

/// Maximum column count reserved for the concise keybind hint footer.
pub const HOTKEY_BAR_MAX_COLS: usize = 66;

/// Declarative HiDPI scaling override for the graphical boot menu.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MenuScaleMode {
    /// Derive `1x`, `2x`, or `3x` from screen resolution.
    #[default]
    Auto,
    /// Force `1x` scaling.
    Scale1x,
    /// Force `2x` scaling.
    Scale2x,
    /// Force `3x` scaling.
    Scale3x,
}

/// Computes the clamped integer UI scale factor in `1..=3`.
#[must_use]
pub const fn compute_scale(width: usize, height: usize, mode: MenuScaleMode) -> usize {
    match mode {
        MenuScaleMode::Auto => {
            let by_h = height / 540;
            let by_w = width / 640;
            let raw = if by_h < by_w { by_h } else { by_w };
            if raw < 1 {
                1
            } else if raw > 3 {
                3
            } else {
                raw
            }
        }
        MenuScaleMode::Scale1x => 1,
        MenuScaleMode::Scale2x => 2,
        MenuScaleMode::Scale3x => 3,
    }
}

/// Keeps `selected` inside `[offset, offset + visible)` while staying within `total`.
#[must_use]
pub const fn scroll_window(selected: usize, offset: usize, visible: usize, total: usize) -> usize {
    if total == 0 || visible == 0 || total <= visible {
        return 0;
    }
    let max_offset = total - visible;
    let clamped_sel = if selected >= total {
        total - 1
    } else {
        selected
    };
    let next = if clamped_sel < offset {
        clamped_sel
    } else if clamped_sel >= offset.saturating_add(visible) {
        clamped_sel.saturating_add(1).saturating_sub(visible)
    } else {
        offset
    };
    if next > max_offset { max_offset } else { next }
}

/// Bounds-checked variant of [`scroll_window`] returning `None` on zero
/// `visible`, zero `total`, or `offset >= total`.
#[must_use]
pub const fn checked_scroll_window(
    selected: usize,
    offset: usize,
    visible: usize,
    total: usize,
) -> Option<usize> {
    if visible == 0 || total == 0 || offset >= total {
        return None;
    }
    Some(scroll_window(selected, offset, visible, total))
}

/// Computed pixel rectangles for one framebuffer resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutMetrics {
    /// Effective HiDPI scale factor (`1..=3`).
    pub scale: usize,
    /// Scaled glyph cell size (`GLYPH_SIZE * scale`).
    pub cell: usize,
    /// Left X coordinate of entry rows.
    pub x: usize,
    /// Top Y coordinate of the first entry row.
    pub y: usize,
    /// Width of each entry row.
    pub width: usize,
    /// Height of each entry row.
    pub height: usize,
    /// Vertical gap between entry rows.
    pub gap: usize,
    /// Number of visible entry rows (`>= 1`).
    pub visible: usize,
    /// Panel bounding rectangle `(x, y, width, height)`.
    pub panel: (usize, usize, usize, usize),
    /// Panel corner radius.
    pub radius: usize,
    /// Left X coordinate where entry title text starts.
    pub text_x: usize,
    /// Maximum title columns before truncation with ellipsis.
    pub columns: usize,
    /// Y coordinate of the horizontal divider above status/attestation footer.
    pub footer_y: usize,
    /// Logo anchor rectangle `(x, y, width, height)` when logo is enabled.
    pub logo: Option<(usize, usize, usize, usize)>,
    /// Maximum vertical bounce amplitude in pixels.
    pub bounce: usize,
    /// Header title position `(x, y, scale)` when it fits beside/above the logo.
    pub title: Option<(usize, usize, usize)>,
    /// True when a scrollbar gutter is reserved.
    pub scrolls: bool,
}

/// Pure bounds predicate checked by [`LayoutMetrics::try_compute`].
#[must_use]
pub const fn is_valid_fb_request(width: usize, height: usize, entry_count: usize) -> bool {
    width > 0
        && width <= MAX_FRAMEBUFFER_DIM
        && height > 0
        && height <= MAX_FRAMEBUFFER_DIM
        && entry_count <= MAX_MENU_ENTRIES
}

/// Parameters passed to [`LayoutMetrics::compute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutRequest {
    /// Framebuffer resolution `(width, height)`.
    pub screen: (usize, usize),
    /// Number of boot entries.
    pub entry_count: usize,
    /// Character length of the longest entry title.
    pub longest_title_chars: usize,
    /// Character length of the header title.
    pub title_len: usize,
    /// Source dimensions `(width, height)` of the logo bitmap.
    pub logo_dims: (usize, usize),
    /// Whether the logo is shown.
    pub show_logo: bool,
    /// Whether the logo animates vertically.
    pub animate_logo: bool,
    /// HiDPI scaling mode (`Auto`, `1x`, `2x`, or `3x`).
    pub scale_mode: MenuScaleMode,
    /// Extra footer text rows beyond the status line (`0..=3`).
    pub extra_footer_rows: usize,
}

impl LayoutMetrics {
    /// Bounds-checked variant of [`LayoutMetrics::compute`] rejecting zero or
    /// oversized framebuffer dimensions and excessive entry counts.
    #[must_use]
    pub fn try_compute(req: LayoutRequest) -> Option<Self> {
        let (width, height) = req.screen;
        if !is_valid_fb_request(width, height, req.entry_count) {
            return None;
        }
        Some(Self::compute(req))
    }

    /// Calculates overflow-free layout metrics for `req`.
    #[must_use]
    pub fn compute(req: LayoutRequest) -> Self {
        let (width, height) = req.screen;
        let entry_count = req.entry_count;
        let longest_title_chars = req.longest_title_chars;
        let title_len = req.title_len;
        let logo_dims = req.logo_dims;
        let show_logo = req.show_logo;
        let animate_logo = req.animate_logo;
        let scale_mode = req.scale_mode;
        let extra_footer_rows = req.extra_footer_rows;
        let scale = compute_scale(width, height, scale_mode);
        let cell = GLYPH_SIZE * scale;
        let margin = (cell * 2).max(height / 20).min(width / 8);
        let padding = cell * 3 / 2;
        let row = cell * 2;
        let gap = scale * 2;
        let header_gap = cell * HEADER_GAP_CELLS;

        // Footer holds divider + status line + optional attestation/hotkey lines.
        let footer_rows = 1usize.saturating_add(extra_footer_rows.min(3));
        let footer_height = cell
            .saturating_add(scale)
            .saturating_add(cell / 2)
            .saturating_add(footer_rows.saturating_mul(cell + cell / 2));

        // Fit the full 66-column hotkey bar without ellipsis when the screen permits.
        let min_panel_chars = 68usize;
        let max_panel_w = width
            .saturating_sub(margin.saturating_mul(2))
            .min(width * 9 / 10);
        let desired_w = longest_title_chars
            .saturating_add(14)
            .max(min_panel_chars)
            .saturating_mul(cell)
            .saturating_add(padding.saturating_mul(2));
        let panel_width = desired_w.min(max_panel_w.max(width.min(cell.saturating_mul(8))));

        let logo_src_w = logo_dims.0.max(1);
        let logo_src_h = logo_dims.1.max(1);

        let fit = |logo_h: usize| -> (usize, usize) {
            let header = logo_h.saturating_add(logo_h / 16);
            let reserved = margin
                .saturating_mul(2)
                .saturating_add(header)
                .saturating_add(header_gap)
                .saturating_add(padding.saturating_mul(2))
                .saturating_add(footer_height);
            let space = height.saturating_sub(reserved);
            let step = row.saturating_add(gap).max(1);
            let vis = space
                .saturating_add(gap)
                .checked_div(step)
                .unwrap_or(1)
                .clamp(1, entry_count.max(1));
            (header, vis)
        };

        let mut logo_height = (logo_src_h.saturating_mul(2)).min(height / 7).max(32);
        let (mut header, mut visible) = fit(logo_height);
        if visible < entry_count.min(3) {
            logo_height = (logo_height / 2).max(32);
            (header, visible) = fit(logo_height);
        }
        let logo_width = logo_height.saturating_mul(logo_src_w) / logo_src_h;
        let bounce = if animate_logo { logo_height / 16 } else { 0 };

        let title_scale = (logo_height / 36).clamp(scale, scale.saturating_mul(2));
        let max_title_px = width.saturating_sub(margin.saturating_mul(2));
        let logo_shown_w = if show_logo {
            logo_width.saturating_add(cell)
        } else {
            0
        };
        let mut effective_title_scale = title_scale;
        while effective_title_scale > scale
            && logo_shown_w.saturating_add(
                title_len
                    .saturating_mul(GLYPH_SIZE)
                    .saturating_mul(effective_title_scale),
            ) > max_title_px
        {
            effective_title_scale -= 1;
        }
        let title_width = title_len
            .saturating_mul(GLYPH_SIZE)
            .saturating_mul(effective_title_scale);
        let fits = logo_shown_w.saturating_add(title_width) <= max_title_px;
        let group_w = match (show_logo, fits) {
            (true, true) => logo_shown_w.saturating_add(title_width),
            (true, false) => logo_width.min(width),
            (false, _) => title_width.min(width),
        };
        let group_x = width.saturating_sub(group_w) / 2;

        let list_h = visible
            .saturating_mul(row.saturating_add(gap))
            .saturating_sub(gap);
        let panel_height = padding
            .saturating_mul(2)
            .saturating_add(list_h)
            .saturating_add(footer_height)
            .min(height);
        let total_h = header
            .saturating_add(header_gap)
            .saturating_add(panel_height);
        let top = (height.saturating_sub(total_h) / 2)
            .max(margin.min(height.saturating_sub(total_h.min(height))));
        let panel_x = width.saturating_sub(panel_width) / 2;
        let panel_y = top
            .saturating_add(header)
            .saturating_add(header_gap)
            .min(height.saturating_sub(panel_height));

        let scrolls = visible < entry_count;
        let gutter = if scrolls { cell } else { 0 };
        let list_width =
            panel_width.saturating_sub(padding.saturating_mul(2).saturating_add(gutter));
        let list_y = panel_y.saturating_add(padding);

        Self {
            scale,
            cell,
            x: panel_x.saturating_add(padding).min(width),
            y: list_y.min(height),
            width: list_width,
            height: row,
            gap,
            visible,
            panel: (panel_x, panel_y, panel_width, panel_height),
            radius: cell,
            text_x: panel_x
                .saturating_add(padding)
                .saturating_add(cell)
                .min(width),
            columns: list_width.saturating_sub(cell.saturating_mul(2)) / cell.max(1),
            footer_y: list_y
                .saturating_add(list_h)
                .saturating_add(cell)
                .min(height),
            logo: show_logo.then_some((
                group_x,
                top.saturating_add(bounce).min(height),
                logo_width.min(width),
                logo_height.min(height),
            )),
            bounce,
            title: fits.then_some((
                group_x.saturating_add(logo_shown_w).min(width),
                top.saturating_add(bounce)
                    .saturating_add(
                        logo_height
                            .saturating_sub(GLYPH_SIZE.saturating_mul(effective_title_scale))
                            / 2,
                    )
                    .min(height),
                effective_title_scale,
            )),
            scrolls,
        }
    }

    /// Returns the row top Y coordinate for visible `slot`.
    #[must_use]
    pub const fn row_y(&self, slot: usize) -> usize {
        self.y
            .saturating_add(slot.saturating_mul(self.height.saturating_add(self.gap)))
    }

    /// Maps a pixel pointer position back to a visible entry slot, if hit.
    #[must_use]
    pub const fn slot_at(&self, pos: (usize, usize)) -> Option<usize> {
        let Some(dx) = pos.0.checked_sub(self.x) else {
            return None;
        };
        let Some(dy) = pos.1.checked_sub(self.y) else {
            return None;
        };
        let step = self.height.saturating_add(self.gap);
        if step == 0 {
            return None;
        }
        let slot = dy / step;
        if dx < self.width && (dy % step) < self.height && slot < self.visible {
            Some(slot)
        } else {
            None
        }
    }

    /// Returns `true` when the panel and header remain horizontally centered
    /// within at most 1 pixel of left/right margin symmetry on `screen_width`.
    #[must_use]
    pub const fn is_centered_within(&self, screen_width: usize) -> bool {
        let panel_end = self.panel.0.saturating_add(self.panel.2);
        if panel_end > screen_width {
            return false;
        }
        let panel_right = screen_width - panel_end;
        let panel_diff = self.panel.0.abs_diff(panel_right);
        if panel_diff > 1 {
            return false;
        }
        match (self.logo, self.title) {
            (Some((lx, _, lw, _)), Some((tx, _, _))) => {
                tx >= lx.saturating_add(lw) && tx <= screen_width
            }
            (Some((lx, _, lw, _)), None) => {
                let end = lx.saturating_add(lw);
                end <= screen_width && lx.abs_diff(screen_width - end) <= 1
            }
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_compute_and_checked_scroll_enforce_bounds() {
        let ok = LayoutRequest {
            screen: (1920, 1080),
            entry_count: 8,
            longest_title_chars: 24,
            title_len: 10,
            logo_dims: (128, 128),
            show_logo: true,
            animate_logo: false,
            scale_mode: MenuScaleMode::Auto,
            extra_footer_rows: 1,
        };
        assert!(LayoutMetrics::try_compute(ok).is_some());
        assert!(
            LayoutMetrics::try_compute(LayoutRequest {
                screen: (0, 1080),
                ..ok
            })
            .is_none()
        );
        assert!(
            LayoutMetrics::try_compute(LayoutRequest {
                screen: (MAX_FRAMEBUFFER_DIM + 1, 1080),
                ..ok
            })
            .is_none()
        );
        assert!(
            LayoutMetrics::try_compute(LayoutRequest {
                entry_count: MAX_MENU_ENTRIES + 1,
                ..ok
            })
            .is_none()
        );
        assert_eq!(checked_scroll_window(0, 0, 0, 4), None);
        assert_eq!(checked_scroll_window(0, 4, 2, 4), None);
        assert_eq!(checked_scroll_window(3, 0, 2, 4), Some(2));
    }

    #[test]
    fn showcase_and_hidpi_layouts_stay_centered_with_footer_headroom() {
        for (screen, expected_scale) in [
            ((1280, 800), 1),
            ((1920, 1080), 2),
            ((2560, 1440), 2),
            ((3840, 2160), 3),
        ] {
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
            assert_eq!(m.scale, expected_scale);
            assert!(m.is_centered_within(screen.0));
            assert!(m.footer_y < m.panel.1.saturating_add(m.panel.3));
            assert!(m.columns >= 1);
            if let Some((lx, ly, lw, lh)) = m.logo {
                assert!(lx.saturating_add(lw) <= screen.0);
                assert!(ly.saturating_add(lh) <= m.panel.1);
            }
        }
    }

    #[test]
    fn scroll_window_extreme_totals_and_centering_bounds() {
        assert_eq!(scroll_window(usize::MAX, 0, 4, usize::MAX), usize::MAX - 4);
        assert_eq!(
            scroll_window(usize::MAX - 1, usize::MAX - 10, 4, usize::MAX),
            usize::MAX - 4
        );
        let mut m = LayoutMetrics::compute(LayoutRequest {
            screen: (1920, 1080),
            entry_count: 4,
            longest_title_chars: 28,
            title_len: 25,
            logo_dims: (160, 160),
            show_logo: true,
            animate_logo: false,
            scale_mode: MenuScaleMode::Auto,
            extra_footer_rows: 2,
        });
        assert!(m.is_centered_within(1920));
        // Title overlapping logo or exceeding screen width must fail centering check.
        m.logo = Some((100, 50, 80, 80));
        m.title = Some((150, 60, 2));
        assert!(!m.is_centered_within(1920));
        m.title = Some((1921, 60, 2));
        assert!(!m.is_centered_within(1920));
    }
}

//! Elysia-themed GOP framebuffer progress dashboard for `philia093-memtest`.
//!
//! Uses `philia093_menu_core::MenuPalette::elysia()` so diagnostics share the
//! pearlescent-white, sakura-pink, and champagne-gold aesthetic of PhiLia093.
//! Falls back silently when GOP is unavailable (headless serial mode).

#![forbid(unsafe_code)]

use crate::diag::HardwareDiag;
use crate::uefi_mem::ExecutionSummary;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use philia093_memtest_core::{TestResult, TestSuite};
use philia093_menu_core::{MenuPalette, Rgb};
use uefi::boot::ScopedProtocol;
use uefi::proto::console::gop::{BltOp, BltPixel, BltRegion, GraphicsOutput};

const GLYPH_SIZE: usize = 8;

/// Public-domain 8x8 ASCII font (printable characters `0x20..=0x7E`, LSB = left pixel).
const FONT_ASCII: [[u8; GLYPH_SIZE]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    [0x18, 0x3C, 0x3C, 0x18, 0x18, 0x00, 0x18, 0x00],
    [0x36, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    [0x36, 0x36, 0x7F, 0x36, 0x7F, 0x36, 0x36, 0x00],
    [0x0C, 0x3E, 0x03, 0x1E, 0x30, 0x1F, 0x0C, 0x00],
    [0x00, 0x63, 0x33, 0x18, 0x0C, 0x66, 0x63, 0x00],
    [0x1C, 0x36, 0x1C, 0x6E, 0x3B, 0x33, 0x6E, 0x00],
    [0x06, 0x06, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00],
    [0x18, 0x0C, 0x06, 0x06, 0x06, 0x0C, 0x18, 0x00],
    [0x06, 0x0C, 0x18, 0x18, 0x18, 0x0C, 0x06, 0x00],
    [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00],
    [0x00, 0x0C, 0x0C, 0x3F, 0x0C, 0x0C, 0x00, 0x00],
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C, 0x06],
    [0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x00],
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C, 0x00],
    [0x60, 0x30, 0x18, 0x0C, 0x06, 0x03, 0x01, 0x00],
    [0x3E, 0x63, 0x73, 0x7B, 0x6F, 0x67, 0x3E, 0x00],
    [0x0C, 0x0E, 0x0C, 0x0C, 0x0C, 0x0C, 0x3F, 0x00],
    [0x1E, 0x33, 0x30, 0x1C, 0x06, 0x33, 0x3F, 0x00],
    [0x1E, 0x33, 0x30, 0x1C, 0x30, 0x33, 0x1E, 0x00],
    [0x38, 0x3C, 0x36, 0x33, 0x7F, 0x30, 0x78, 0x00],
    [0x3F, 0x03, 0x1F, 0x30, 0x30, 0x33, 0x1E, 0x00],
    [0x1C, 0x06, 0x03, 0x1F, 0x33, 0x33, 0x1E, 0x00],
    [0x3F, 0x33, 0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x00],
    [0x1E, 0x33, 0x33, 0x1E, 0x33, 0x33, 0x1E, 0x00],
    [0x1E, 0x33, 0x33, 0x3E, 0x30, 0x18, 0x0E, 0x00],
    [0x00, 0x0C, 0x0C, 0x00, 0x00, 0x0C, 0x0C, 0x00],
    [0x00, 0x0C, 0x0C, 0x00, 0x00, 0x0C, 0x0C, 0x06],
    [0x18, 0x0C, 0x06, 0x03, 0x06, 0x0C, 0x18, 0x00],
    [0x00, 0x00, 0x3F, 0x00, 0x00, 0x3F, 0x00, 0x00],
    [0x06, 0x0C, 0x18, 0x30, 0x18, 0x0C, 0x06, 0x00],
    [0x1E, 0x33, 0x30, 0x18, 0x0C, 0x00, 0x0C, 0x00],
    [0x3E, 0x63, 0x7B, 0x7B, 0x7B, 0x03, 0x1E, 0x00],
    [0x0C, 0x1E, 0x33, 0x33, 0x3F, 0x33, 0x33, 0x00],
    [0x3F, 0x66, 0x66, 0x3E, 0x66, 0x66, 0x3F, 0x00],
    [0x3C, 0x66, 0x03, 0x03, 0x03, 0x66, 0x3C, 0x00],
    [0x1F, 0x36, 0x66, 0x66, 0x66, 0x36, 0x1F, 0x00],
    [0x7F, 0x46, 0x16, 0x1E, 0x16, 0x46, 0x7F, 0x00],
    [0x7F, 0x46, 0x16, 0x1E, 0x16, 0x06, 0x0F, 0x00],
    [0x3C, 0x66, 0x03, 0x03, 0x73, 0x66, 0x7C, 0x00],
    [0x33, 0x33, 0x33, 0x3F, 0x33, 0x33, 0x33, 0x00],
    [0x1E, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x1E, 0x00],
    [0x78, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1E, 0x00],
    [0x67, 0x66, 0x36, 0x1E, 0x36, 0x66, 0x67, 0x00],
    [0x0F, 0x06, 0x06, 0x06, 0x46, 0x66, 0x7F, 0x00],
    [0x63, 0x77, 0x7F, 0x7F, 0x6B, 0x63, 0x63, 0x00],
    [0x63, 0x67, 0x6F, 0x7B, 0x73, 0x63, 0x63, 0x00],
    [0x1C, 0x36, 0x63, 0x63, 0x63, 0x36, 0x1C, 0x00],
    [0x3F, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x0F, 0x00],
    [0x1E, 0x33, 0x33, 0x33, 0x3B, 0x1E, 0x38, 0x00],
    [0x3F, 0x66, 0x66, 0x3E, 0x36, 0x66, 0x67, 0x00],
    [0x1E, 0x33, 0x07, 0x0E, 0x38, 0x33, 0x1E, 0x00],
    [0x3F, 0x2D, 0x0C, 0x0C, 0x0C, 0x0C, 0x1E, 0x00],
    [0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x3F, 0x00],
    [0x33, 0x33, 0x33, 0x33, 0x33, 0x1E, 0x0C, 0x00],
    [0x63, 0x63, 0x63, 0x6B, 0x7F, 0x77, 0x63, 0x00],
    [0x63, 0x63, 0x36, 0x1C, 0x1C, 0x36, 0x63, 0x00],
    [0x33, 0x33, 0x33, 0x1E, 0x0C, 0x0C, 0x1E, 0x00],
    [0x7F, 0x63, 0x31, 0x18, 0x4C, 0x66, 0x7F, 0x00],
    [0x1E, 0x06, 0x06, 0x06, 0x06, 0x06, 0x1E, 0x00],
    [0x03, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x40, 0x00],
    [0x1E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x1E, 0x00],
    [0x08, 0x1C, 0x36, 0x63, 0x00, 0x00, 0x00, 0x00],
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF],
    [0x0C, 0x0C, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00],
    [0x00, 0x00, 0x1E, 0x30, 0x3E, 0x33, 0x6E, 0x00],
    [0x07, 0x06, 0x06, 0x3E, 0x66, 0x66, 0x3B, 0x00],
    [0x00, 0x00, 0x1E, 0x33, 0x03, 0x33, 0x1E, 0x00],
    [0x38, 0x30, 0x30, 0x3E, 0x33, 0x33, 0x6E, 0x00],
    [0x00, 0x00, 0x1E, 0x33, 0x3F, 0x03, 0x1E, 0x00],
    [0x1C, 0x36, 0x06, 0x0F, 0x06, 0x06, 0x0F, 0x00],
    [0x00, 0x00, 0x6E, 0x33, 0x33, 0x3E, 0x30, 0x1F],
    [0x07, 0x06, 0x36, 0x6E, 0x66, 0x66, 0x67, 0x00],
    [0x0C, 0x00, 0x0E, 0x0C, 0x0C, 0x0C, 0x1E, 0x00],
    [0x30, 0x00, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1E],
    [0x07, 0x06, 0x66, 0x36, 0x1E, 0x36, 0x67, 0x00],
    [0x0E, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x1E, 0x00],
    [0x00, 0x00, 0x33, 0x7F, 0x7F, 0x6B, 0x63, 0x00],
    [0x00, 0x00, 0x1F, 0x33, 0x33, 0x33, 0x33, 0x00],
    [0x00, 0x00, 0x1E, 0x33, 0x33, 0x33, 0x1E, 0x00],
    [0x00, 0x00, 0x3B, 0x66, 0x66, 0x3E, 0x06, 0x0F],
    [0x00, 0x00, 0x6E, 0x33, 0x33, 0x3E, 0x30, 0x78],
    [0x00, 0x00, 0x3B, 0x6E, 0x66, 0x06, 0x0F, 0x00],
    [0x00, 0x00, 0x3E, 0x03, 0x1E, 0x30, 0x1F, 0x00],
    [0x08, 0x0C, 0x3E, 0x0C, 0x0C, 0x2C, 0x18, 0x00],
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x6E, 0x00],
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x1E, 0x0C, 0x00],
    [0x00, 0x00, 0x63, 0x6B, 0x7F, 0x7F, 0x36, 0x00],
    [0x00, 0x00, 0x63, 0x36, 0x1C, 0x36, 0x63, 0x00],
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x3E, 0x30, 0x1F],
    [0x00, 0x00, 0x3F, 0x19, 0x0C, 0x26, 0x3F, 0x00],
    [0x38, 0x0C, 0x0C, 0x07, 0x0C, 0x0C, 0x38, 0x00],
    [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00],
    [0x07, 0x0C, 0x0C, 0x38, 0x0C, 0x0C, 0x07, 0x00],
    [0x6E, 0x3B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
];

#[inline]
const fn to_blt(c: Rgb) -> BltPixel {
    BltPixel::new(c.r, c.g, c.b)
}

fn glyph(c: char) -> &'static [u8; GLYPH_SIZE] {
    let idx = if c.is_ascii() && (' '..='~').contains(&c) {
        c as usize - ' ' as usize
    } else {
        '?' as usize - ' ' as usize
    };
    &FONT_ASCII[idx]
}

/// Optional GOP-backed Elysia dashboard surface.
pub struct DiagUi {
    gop: ScopedProtocol<GraphicsOutput>,
    width: usize,
    height: usize,
    pixels: Vec<BltPixel>,
    palette: MenuPalette,
}

impl DiagUi {
    /// Attempts to open the primary GOP display for rendering the diagnostics dashboard.
    pub fn open() -> Option<Self> {
        let handle = uefi::boot::get_handle_for_protocol::<GraphicsOutput>().ok()?;
        let gop = uefi::boot::open_protocol_exclusive::<GraphicsOutput>(handle).ok()?;
        let (width, height) = gop.current_mode_info().resolution();
        let size = width.checked_mul(height)?;
        if size == 0 || size > 4096 * 2160 {
            return None;
        }
        Some(Self {
            gop,
            width,
            height,
            pixels: vec![BltPixel::new(0, 0, 0); size],
            palette: MenuPalette::elysia(),
        })
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: BltPixel) {
        let ex = x.saturating_add(w).min(self.width);
        let ey = y.saturating_add(h).min(self.height);
        if x >= ex {
            return;
        }
        for row in y..ey {
            let start = row * self.width + x;
            let end = row * self.width + ex;
            self.pixels[start..end].fill(color);
        }
    }

    fn draw_text(
        &mut self,
        x: usize,
        y: usize,
        scale: usize,
        max_cols: usize,
        text: &str,
        color: BltPixel,
    ) {
        for (i, ch) in text.chars().take(max_cols).enumerate() {
            let g = glyph(ch);
            for (row, bits) in g.iter().enumerate() {
                for col in 0..GLYPH_SIZE {
                    if (bits >> col) & 1 != 0 {
                        self.fill_rect(
                            x + (i * GLYPH_SIZE + col) * scale,
                            y + row * scale,
                            scale,
                            scale,
                            color,
                        );
                    }
                }
            }
        }
    }

    fn draw_frame_base(&mut self, diag: &HardwareDiag, suite: TestSuite) {
        let p = self.palette;
        let w = self.width;
        let h = self.height;
        let scale = if h >= 1000 && w >= 1600 { 2 } else { 1 };
        let cell = GLYPH_SIZE * scale;

        // Pearlescent Elysia vertical gradient.
        for row in 0..h {
            let c = to_blt(p.bg_top.lerp(p.bg_bottom, row, h.max(1)));
            self.fill_rect(0, row, w, 1, c);
        }

        let pad = (cell * 2).min(w / 10);
        let panel_x = pad;
        let panel_y = pad;
        let panel_w = w.saturating_sub(pad * 2);
        let panel_h = h.saturating_sub(pad * 2);

        // Sakura outer rim, champagne-gold hairline, white panel fill.
        self.fill_rect(panel_x, panel_y, panel_w, panel_h, to_blt(p.panel_edge));
        self.fill_rect(
            panel_x + scale,
            panel_y + scale,
            panel_w.saturating_sub(scale * 2),
            panel_h.saturating_sub(scale * 2),
            to_blt(p.gold_hairline),
        );
        self.fill_rect(
            panel_x + scale * 2,
            panel_y + scale * 2,
            panel_w.saturating_sub(scale * 4),
            panel_h.saturating_sub(scale * 4),
            to_blt(p.panel),
        );

        let ix = panel_x + cell * 2;
        let max_cols = panel_w.saturating_sub(cell * 4) / cell.max(1);
        let mut y = panel_y + cell * 2;

        self.draw_text(
            ix,
            y,
            scale,
            max_cols,
            "PhiLia093 - Hardware Diagnostics & Memory Test",
            to_blt(p.accent),
        );
        y += cell + scale * 4;
        self.fill_rect(
            ix,
            y,
            panel_w.saturating_sub(cell * 4),
            scale,
            to_blt(p.gold_hairline),
        );
        y += cell;

        let cpu_line = format!("CPU: {} ({})", diag.cpu.brand, diag.cpu.arch);
        self.draw_text(ix, y, scale, max_cols, &cpu_line, to_blt(p.text));
        y += cell + scale * 2;

        let cache_line = format!(
            "Cache: L1d {}K  L1i {}K  L2 {}K  L3 {}K  Line {}B  MCA: {}",
            diag.cpu.l1d_kib,
            diag.cpu.l1i_kib,
            diag.cpu.l2_kib,
            diag.cpu.l3_kib,
            diag.cpu.cache_line_bytes,
            diag.cpu.mca_status
        );
        self.draw_text(ix, y, scale, max_cols, &cache_line, to_blt(p.text_muted));
        y += cell + scale * 2;

        let mem_line = format!(
            "RAM: Conventional {} MiB | SMBIOS: {}/{} DIMMs ({} MiB, {} MT/s) | Suite: {}",
            diag.memmap.conventional_bytes / (1024 * 1024),
            diag.smbios.populated_slots,
            diag.smbios.total_slots,
            diag.smbios.total_mib,
            diag.smbios.max_speed_mts,
            suite.as_str()
        );
        self.draw_text(ix, y, scale, max_cols, &mem_line, to_blt(p.text_muted));
        y += cell + scale * 2;

        let io_line = format!(
            "ACPI: {} tables [{}] | PCIe: {} devs, {} NVMe, {} GPU, {} NIC",
            diag.acpi.table_count,
            diag.acpi.format_flags(),
            diag.pcie.device_count,
            diag.pcie.nvme_count,
            diag.pcie.gpu_count,
            diag.pcie.nic_count
        );
        self.draw_text(ix, y, scale, max_cols, &io_line, to_blt(p.text_muted));
    }

    /// Renders progress while tests are executing.
    pub fn render_progress(
        &mut self,
        diag: &HardwareDiag,
        suite: TestSuite,
        done: usize,
        total: usize,
        last: Option<TestResult>,
    ) {
        self.draw_frame_base(diag, suite);
        let p = self.palette;
        let scale = if self.height >= 1000 && self.width >= 1600 {
            2
        } else {
            1
        };
        let cell = GLYPH_SIZE * scale;
        let pad = (cell * 2).min(self.width / 10);
        let ix = pad + cell * 2;
        let bar_w = self.width.saturating_sub(pad * 2 + cell * 4);
        let bar_y = pad + cell * 11;
        let bar_h = cell * 2;

        // Progress bar track + fill.
        self.fill_rect(ix, bar_y, bar_w, bar_h, to_blt(p.badge_bg));
        let fill_w = bar_w
            .saturating_mul(done.min(total))
            .checked_div(total)
            .unwrap_or(0);
        self.fill_rect(ix, bar_y, fill_w, bar_h, to_blt(p.pill_selected));

        let max_cols = bar_w / cell.max(1);
        let status = match last {
            Some(r) => format!(
                "Progress {}/{}: {} -> {} ({} errors)",
                done,
                total,
                r.test.label(),
                if r.passed() { "PASS" } else { "FAIL" },
                r.errors
            ),
            None => format!("Starting {suite_name}...", suite_name = suite.as_str()),
        };
        self.draw_text(
            ix,
            bar_y + bar_h + cell,
            scale,
            max_cols,
            &status,
            to_blt(p.text),
        );
        self.blit();
    }

    /// Renders the final pass/fail summary dashboard and action legend.
    pub fn render_summary(
        &mut self,
        diag: &HardwareDiag,
        suite: TestSuite,
        summary: &ExecutionSummary,
    ) {
        self.draw_frame_base(diag, suite);
        let p = self.palette;
        let scale = if self.height >= 1000 && self.width >= 1600 {
            2
        } else {
            1
        };
        let cell = GLYPH_SIZE * scale;
        let pad = (cell * 2).min(self.width / 10);
        let ix = pad + cell * 2;
        let iw = self.width.saturating_sub(pad * 2 + cell * 4);
        let max_cols = iw / cell.max(1);
        let mut y = pad + cell * 10;

        let ok = summary.errors.is_empty() && summary.spans_tested > 0;
        let banner_bg = if ok { p.gold_hairline } else { p.lock_bg };
        let banner_fg = if ok {
            Rgb::new(0x28, 0x14, 0x26)
        } else {
            p.lock_fg
        };
        self.fill_rect(ix, y, iw, cell * 2, to_blt(banner_bg));
        let banner = if ok {
            format!(
                "MEMTEST_PASS_OK  |  {} spans  |  {} KiB tested  |  0 errors",
                summary.spans_tested,
                summary.bytes_tested / 1024
            )
        } else {
            format!(
                "MEMTEST_FAIL  |  {} spans  |  {} errors",
                summary.spans_tested,
                summary.errors.total_errors()
            )
        };
        self.draw_text(
            ix + cell,
            y + cell / 2,
            scale,
            max_cols.saturating_sub(2),
            &banner,
            to_blt(banner_fg),
        );
        y += cell * 3;

        for r in summary.per_test.iter().take(14) {
            let line = format!(
                "[{:>4}] {:<34} err={}",
                if r.passed() { "PASS" } else { "FAIL" },
                r.test.label(),
                r.errors
            );
            let col = if r.passed() { p.text } else { p.accent };
            self.draw_text(ix, y, scale, max_cols, &line, to_blt(col));
            y += cell + scale * 2;
            if y + cell * 3 > self.height.saturating_sub(pad) {
                break;
            }
        }

        let footer_y = self.height.saturating_sub(pad + cell * 2);
        self.draw_text(
            ix,
            footer_y,
            scale,
            max_cols,
            "Enter/Esc Return to Menu   S Extended Stress   R Reboot   P Power Off",
            to_blt(p.text_muted),
        );
        self.blit();
    }

    fn blit(&mut self) {
        let _ = self.gop.blt(BltOp::BufferToVideo {
            buffer: &self.pixels,
            src: BltRegion::Full,
            dest: (0, 0),
            dims: (self.width, self.height),
        });
    }
}

use gtk4::glib;
use gtk4::prelude::*;
use omacleaner_core::{format_bytes, StorageCategorySlice, ThemePalette};
use std::cell::RefCell;
use std::f64::consts::PI;
use std::rc::Rc;

#[derive(Clone)]
struct GaugeState {
    target_reclaimable: u64,
    displayed_reclaimable: f64,
    quick_clean_bytes: u64,
    used_bytes: u64,
    total_bytes: u64,
    subtitle: String,
    palette: ThemePalette,
}

/// Prominent custom Cairo radial space-recovery gauge with smooth easing animation.
#[derive(Clone)]
pub struct SpaceRecoveryGauge {
    pub area: gtk4::DrawingArea,
    state: Rc<RefCell<GaugeState>>,
}

impl SpaceRecoveryGauge {
    pub fn new(palette: ThemePalette) -> Self {
        let area = gtk4::DrawingArea::builder()
            .content_width(210)
            .content_height(210)
            .halign(gtk4::Align::Center)
            .valign(gtk4::Align::Center)
            .build();

        let state = Rc::new(RefCell::new(GaugeState {
            target_reclaimable: 0,
            displayed_reclaimable: 0.0,
            quick_clean_bytes: 0,
            used_bytes: 0,
            total_bytes: 1,
            subtitle: "READY TO SCAN".to_string(),
            palette,
        }));

        let draw_state = state.clone();
        area.set_draw_func(move |_area, cr, width, height| {
            let st = draw_state.borrow();
            let w = width as f64;
            let h = height as f64;
            let cx = w / 2.0;
            let cy = h / 2.0;
            let radius = (w.min(h) / 2.0) - 18.0;

            let start_angle = 0.75 * PI;
            let sweep_full = 1.5 * PI;

            // Background arc track
            let (br, bg, bb) = ThemePalette::parse_rgb(&st.palette.border);
            cr.set_source_rgba(br, bg, bb, 0.55);
            cr.set_line_width(13.0);
            cr.set_line_cap(gtk4::cairo::LineCap::Round);
            cr.arc(cx, cy, radius, start_angle, start_angle + sweep_full);
            let _ = cr.stroke();

            // Subtle inner ring showing overall disk usage ratio
            let disk_ratio = if st.total_bytes > 0 {
                (st.used_bytes as f64 / st.total_bytes as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let (mr, mg, mb) = ThemePalette::parse_rgb(&st.palette.muted_foreground);
            cr.set_source_rgba(mr, mg, mb, 0.22);
            cr.set_line_width(4.0);
            cr.arc(cx, cy, radius - 14.0, start_angle, start_angle + sweep_full);
            let _ = cr.stroke();

            if disk_ratio > 0.005 {
                let (ir, ig, ib) = ThemePalette::parse_rgb(&st.palette.info);
                cr.set_source_rgba(ir, ig, ib, 0.55);
                cr.set_line_width(4.0);
                cr.arc(
                    cx,
                    cy,
                    radius - 14.0,
                    start_angle,
                    start_angle + sweep_full * disk_ratio,
                );
                let _ = cr.stroke();
            }

            // Reclaimable space outer arc (log-scaled visual fullness so 50 MB to 20 GB all look expressive)
            let disp = st.displayed_reclaimable.max(0.0);
            let visual_ratio = if disp <= 0.0 {
                0.0
            } else {
                let mb = (disp / (1024.0 * 1024.0)).max(1.0);
                // 10 MB -> ~0.18, 500 MB -> ~0.58, 5 GB+ -> ~0.92
                ((mb.ln() + 1.0) / 9.5).clamp(0.08, 0.96)
            };

            if visual_ratio > 0.0 {
                let (ar, ag, ab) = ThemePalette::parse_rgb(&st.palette.accent);
                // Soft glow halo
                cr.set_source_rgba(ar, ag, ab, 0.20);
                cr.set_line_width(20.0);
                cr.arc(
                    cx,
                    cy,
                    radius,
                    start_angle,
                    start_angle + sweep_full * visual_ratio,
                );
                let _ = cr.stroke();

                // Main reclaimable arc
                cr.set_source_rgb(ar, ag, ab);
                cr.set_line_width(13.0);
                cr.arc(
                    cx,
                    cy,
                    radius,
                    start_angle,
                    start_angle + sweep_full * visual_ratio,
                );
                let _ = cr.stroke();

                // Quick-clean safe portion overlaid at start in green
                if st.target_reclaimable > 0 && st.quick_clean_bytes > 0 {
                    let quick_frac = (st.quick_clean_bytes as f64
                        / st.target_reclaimable.max(1) as f64)
                        .clamp(0.0, 1.0);
                    let (sr, sg, sb) = ThemePalette::parse_rgb(&st.palette.success);
                    cr.set_source_rgb(sr, sg, sb);
                    cr.set_line_width(13.0);
                    cr.arc(
                        cx,
                        cy,
                        radius,
                        start_angle,
                        start_angle + sweep_full * visual_ratio * quick_frac,
                    );
                    let _ = cr.stroke();
                }
            }

            // Center hero typography
            let (fr, fg_c, fb) = ThemePalette::parse_rgb(&st.palette.foreground);
            cr.set_source_rgb(fr, fg_c, fb);
            cr.select_font_face(
                "JetBrains Mono",
                gtk4::cairo::FontSlant::Normal,
                gtk4::cairo::FontWeight::Bold,
            );
            cr.set_font_size(23.0);
            let main_txt = format_bytes(disp as u64);
            if let Ok(ext) = cr.text_extents(&main_txt) {
                cr.move_to(cx - ext.width() / 2.0 - ext.x_bearing(), cy - 2.0);
                let _ = cr.show_text(&main_txt);
            }

            cr.set_source_rgba(mr, mg, mb, 0.95);
            cr.select_font_face(
                "Inter",
                gtk4::cairo::FontSlant::Normal,
                gtk4::cairo::FontWeight::Bold,
            );
            cr.set_font_size(10.0);
            if let Ok(ext) = cr.text_extents(&st.subtitle) {
                cr.move_to(cx - ext.width() / 2.0 - ext.x_bearing(), cy + 19.0);
                let _ = cr.show_text(&st.subtitle);
            }

            if st.total_bytes > 0 {
                let pct_txt = format!("{:.0}% DISK USED", disk_ratio * 100.0);
                cr.set_font_size(9.5);
                cr.set_source_rgba(mr, mg, mb, 0.72);
                if let Ok(ext) = cr.text_extents(&pct_txt) {
                    cr.move_to(cx - ext.width() / 2.0 - ext.x_bearing(), cy + 56.0);
                    let _ = cr.show_text(&pct_txt);
                }
            }
        });

        Self { area, state }
    }

    pub fn set_palette(&self, palette: ThemePalette) {
        self.state.borrow_mut().palette = palette;
        self.area.queue_draw();
    }

    pub fn update_metrics(
        &self,
        reclaimable: u64,
        quick_clean: u64,
        used_bytes: u64,
        total_bytes: u64,
        subtitle: &str,
    ) {
        let start_val = {
            let mut st = self.state.borrow_mut();
            let prev = st.displayed_reclaimable;
            st.target_reclaimable = reclaimable;
            st.quick_clean_bytes = quick_clean;
            st.used_bytes = used_bytes;
            st.total_bytes = total_bytes.max(1);
            st.subtitle = subtitle.to_string();
            prev
        };

        let target_val = reclaimable as f64;
        let state_ref = self.state.clone();
        let area_ref = self.area.clone();
        let step = Rc::new(RefCell::new(0u32));
        const TOTAL_STEPS: u32 = 22;

        glib::timeout_add_local(std::time::Duration::from_millis(16), move || {
            let mut s = step.borrow_mut();
            *s += 1;
            let t = (*s as f64 / TOTAL_STEPS as f64).clamp(0.0, 1.0);
            // Cubic ease-out
            let eased = 1.0 - (1.0 - t).powi(3);
            state_ref.borrow_mut().displayed_reclaimable =
                start_val + (target_val - start_val) * eased;
            area_ref.queue_draw();

            if *s >= TOTAL_STEPS {
                state_ref.borrow_mut().displayed_reclaimable = target_val;
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            }
        });
    }
}

#[derive(Clone)]
pub struct SegmentedStorageBar {
    pub area: gtk4::DrawingArea,
    slices: Rc<RefCell<Vec<StorageCategorySlice>>>,
    used_ratio: Rc<RefCell<f64>>,
    palette: Rc<RefCell<ThemePalette>>,
}

impl SegmentedStorageBar {
    pub fn new(palette: ThemePalette) -> Self {
        let area = gtk4::DrawingArea::builder()
            .content_height(18)
            .hexpand(true)
            .build();

        let slices: Rc<RefCell<Vec<StorageCategorySlice>>> = Rc::new(RefCell::new(Vec::new()));
        let used_ratio: Rc<RefCell<f64>> = Rc::new(RefCell::new(0.0_f64));
        let pal = Rc::new(RefCell::new(palette));

        let s_ref = slices.clone();
        let u_ref = used_ratio.clone();
        let p_ref = pal.clone();

        area.set_draw_func(move |_area, cr, width, height| {
            let w = width as f64;
            let h = height as f64;
            let r = h / 2.0;
            let palette = p_ref.borrow();

            // Clip to rounded pill
            rounded_rect(cr, 0.0, 0.0, w, h, r);
            cr.clip();

            let (br, bg, bb) = ThemePalette::parse_rgb(&palette.background);
            cr.set_source_rgb(br, bg, bb);
            cr.rectangle(0.0, 0.0, w, h);
            let _ = cr.fill();

            let ratio = (*u_ref.borrow()).clamp(0.0, 1.0);
            let used_w = (w * ratio).max(if ratio > 0.0 { 6.0 } else { 0.0 });
            let slice_list = s_ref.borrow();

            if slice_list.is_empty() {
                let (ar, ag, ab) = ThemePalette::parse_rgb(&palette.accent);
                cr.set_source_rgb(ar, ag, ab);
                cr.rectangle(0.0, 0.0, used_w, h);
                let _ = cr.fill();
            } else {
                let mut x = 0.0;
                for sl in slice_list.iter() {
                    let seg_w = (used_w * (sl.share_percent / 100.0)).max(2.0);
                    let hex = match sl.color_role.as_str() {
                        "accent" => &palette.accent,
                        "info" => &palette.info,
                        "warning" => &palette.warning,
                        "success" => &palette.success,
                        "danger" => &palette.danger,
                        _ => &palette.muted_foreground,
                    };
                    let (cr_r, cr_g, cr_b) = ThemePalette::parse_rgb(hex);
                    cr.set_source_rgb(cr_r, cr_g, cr_b);
                    cr.rectangle(x, 0.0, seg_w, h);
                    let _ = cr.fill();
                    x += seg_w + 1.5;
                    if x >= used_w {
                        break;
                    }
                }
            }
        });

        Self {
            area,
            slices,
            used_ratio,
            palette: pal,
        }
    }

    pub fn set_data(&self, used_ratio: f64, slices: Vec<StorageCategorySlice>) {
        *self.used_ratio.borrow_mut() = used_ratio;
        *self.slices.borrow_mut() = slices;
        self.area.queue_draw();
    }

    pub fn set_palette(&self, palette: ThemePalette) {
        *self.palette.borrow_mut() = palette;
        self.area.queue_draw();
    }
}

#[derive(Clone)]
struct ShieldRingState {
    target_score: u8,
    displayed_score: f64,
    layers_count: usize,
    threat_count: usize,
    palette: ThemePalette,
}

/// Custom Cairo radial 0-100 Security Shield gauge with dynamic threat-level coloring.
#[derive(Clone)]
pub struct SecurityScoreRing {
    pub area: gtk4::DrawingArea,
    state: Rc<RefCell<ShieldRingState>>,
}

impl SecurityScoreRing {
    pub fn new(palette: ThemePalette) -> Self {
        let area = gtk4::DrawingArea::builder()
            .content_width(148)
            .content_height(148)
            .halign(gtk4::Align::Center)
            .valign(gtk4::Align::Center)
            .build();

        let state = Rc::new(RefCell::new(ShieldRingState {
            target_score: 100,
            displayed_score: 100.0,
            layers_count: 8,
            threat_count: 0,
            palette,
        }));

        let draw_state = state.clone();
        area.set_draw_func(move |_area, cr, width, height| {
            let st = draw_state.borrow();
            let w = width as f64;
            let h = height as f64;
            let cx = w / 2.0;
            let cy = h / 2.0;
            let radius = (w.min(h) / 2.0) - 14.0;

            let start_angle = 0.75 * PI;
            let sweep_full = 1.5 * PI;

            let (br, bg, bb) = ThemePalette::parse_rgb(&st.palette.border);
            cr.set_source_rgba(br, bg, bb, 0.55);
            cr.set_line_width(10.0);
            cr.set_line_cap(gtk4::cairo::LineCap::Round);
            cr.arc(cx, cy, radius, start_angle, start_angle + sweep_full);
            let _ = cr.stroke();

            let ratio = (st.displayed_score / 100.0).clamp(0.0, 1.0);
            let ring_hex = if st.threat_count > 0 || st.target_score < 65 {
                &st.palette.danger
            } else if st.target_score < 90 {
                &st.palette.warning
            } else {
                &st.palette.success
            };
            let (rr, rg, rb) = ThemePalette::parse_rgb(ring_hex);

            if ratio > 0.01 {
                cr.set_source_rgba(rr, rg, rb, 0.20);
                cr.set_line_width(16.0);
                cr.arc(
                    cx,
                    cy,
                    radius,
                    start_angle,
                    start_angle + sweep_full * ratio,
                );
                let _ = cr.stroke();

                cr.set_source_rgb(rr, rg, rb);
                cr.set_line_width(10.0);
                cr.arc(
                    cx,
                    cy,
                    radius,
                    start_angle,
                    start_angle + sweep_full * ratio,
                );
                let _ = cr.stroke();
            }

            let (fr, fg_c, fb) = ThemePalette::parse_rgb(&st.palette.foreground);
            cr.set_source_rgb(fr, fg_c, fb);
            cr.select_font_face(
                "JetBrains Mono",
                gtk4::cairo::FontSlant::Normal,
                gtk4::cairo::FontWeight::Bold,
            );
            cr.set_font_size(24.0);
            let score_txt = format!("{:.0}", st.displayed_score.round());
            if let Ok(ext) = cr.text_extents(&score_txt) {
                cr.move_to(cx - ext.width() / 2.0 - ext.x_bearing(), cy + 1.0);
                let _ = cr.show_text(&score_txt);
            }

            let (mr, mg, mb) = ThemePalette::parse_rgb(&st.palette.muted_foreground);
            cr.set_source_rgba(mr, mg, mb, 0.92);
            cr.select_font_face(
                "Inter",
                gtk4::cairo::FontSlant::Normal,
                gtk4::cairo::FontWeight::Bold,
            );
            cr.set_font_size(9.0);
            let sub_txt = "SHIELD / 100";
            if let Ok(ext) = cr.text_extents(sub_txt) {
                cr.move_to(cx - ext.width() / 2.0 - ext.x_bearing(), cy + 18.0);
                let _ = cr.show_text(sub_txt);
            }

            let layers_txt = format!("{} LAYERS", st.layers_count);
            cr.set_font_size(8.5);
            cr.set_source_rgba(mr, mg, mb, 0.72);
            if let Ok(ext) = cr.text_extents(&layers_txt) {
                cr.move_to(cx - ext.width() / 2.0 - ext.x_bearing(), cy + 42.0);
                let _ = cr.show_text(&layers_txt);
            }
        });

        Self { area, state }
    }

    pub fn set_palette(&self, palette: ThemePalette) {
        self.state.borrow_mut().palette = palette;
        self.area.queue_draw();
    }

    pub fn update_score(&self, score: u8, layers_count: usize, threat_count: usize) {
        let start_val = {
            let mut st = self.state.borrow_mut();
            let prev = st.displayed_score;
            st.target_score = score;
            st.layers_count = layers_count;
            st.threat_count = threat_count;
            prev
        };
        let target_val = score as f64;
        let state_ref = self.state.clone();
        let area_ref = self.area.clone();
        let step = Rc::new(RefCell::new(0u32));
        const TOTAL_STEPS: u32 = 18;

        glib::timeout_add_local(std::time::Duration::from_millis(16), move || {
            let mut s = step.borrow_mut();
            *s += 1;
            let t = (*s as f64 / TOTAL_STEPS as f64).clamp(0.0, 1.0);
            let eased = 1.0 - (1.0 - t).powi(3);
            state_ref.borrow_mut().displayed_score = start_val + (target_val - start_val) * eased;
            area_ref.queue_draw();

            if *s >= TOTAL_STEPS {
                state_ref.borrow_mut().displayed_score = target_val;
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            }
        });
    }
}

fn rounded_rect(cr: &gtk4::cairo::Context, x: f64, y: f64, w: f64, h: f64, r: f64) {
    let radius = r.min(w / 2.0).min(h / 2.0);
    cr.new_sub_path();
    cr.arc(x + w - radius, y + radius, radius, -PI / 2.0, 0.0);
    cr.arc(x + w - radius, y + h - radius, radius, 0.0, PI / 2.0);
    cr.arc(x + radius, y + h - radius, radius, PI / 2.0, PI);
    cr.arc(x + radius, y + radius, radius, PI, 1.5 * PI);
    cr.close_path();
}

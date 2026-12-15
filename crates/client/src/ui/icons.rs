use crate::ui::theme::{STATUS_DND, STATUS_IDLE, STATUS_ONLINE};
use egui::{Color32, Pos2, Rect, Response, Sense, Stroke, Vec2};

pub fn icon_button(
    ui: &mut egui::Ui,
    size: Vec2,
    active_bg: Option<Color32>,
    tooltip: &str,
    draw: impl FnOnce(&egui::Painter, Pos2, f32, Color32),
    base_color: Color32,
    hover_color: Color32,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if ui.is_rect_visible(rect) {
        let bg = if let Some(c) = active_bg {
            c
        } else if resp.hovered() {
            Color32::from_rgb(63, 66, 73)
        } else {
            Color32::TRANSPARENT
        };
        if bg != Color32::TRANSPARENT {
            ui.painter().rect_filled(rect, 5.0, bg);
        }
        let col = if resp.hovered() {
            hover_color
        } else {
            base_color
        };
        let r = size.x.min(size.y) * 0.34;
        draw(ui.painter(), rect.center(), r, col);
    }
    if !tooltip.is_empty() {
        resp.on_hover_text(tooltip)
    } else {
        resp
    }
}

pub fn draw_hash_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new((r * 0.22).max(1.4), col);
    let d = r * 0.40;
    let slant = r * 0.16;
    p.line_segment(
        [c + Vec2::new(-d + slant, -r), c + Vec2::new(-d - slant, r)],
        s,
    );
    p.line_segment(
        [c + Vec2::new(d + slant, -r), c + Vec2::new(d - slant, r)],
        s,
    );
    p.line_segment(
        [c + Vec2::new(-r * 0.9, -d), c + Vec2::new(r * 0.95, -d)],
        s,
    );
    p.line_segment([c + Vec2::new(-r * 0.95, d), c + Vec2::new(r * 0.9, d)], s);
}

pub fn draw_speaker_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new((r * 0.22).max(1.4), col);
    let box_rect =
        Rect::from_center_size(c + Vec2::new(-r * 0.48, 0.0), Vec2::new(r * 0.45, r * 0.65));
    p.rect_filled(box_rect, 1.0, col);
    p.add(egui::Shape::convex_polygon(
        vec![
            c + Vec2::new(-r * 0.35, -r * 0.3),
            c + Vec2::new(r * 0.12, -r * 0.8),
            c + Vec2::new(r * 0.12, r * 0.8),
            c + Vec2::new(-r * 0.35, r * 0.3),
        ],
        col,
        Stroke::NONE,
    ));
    p.line_segment(
        [
            c + Vec2::new(r * 0.42, -r * 0.36),
            c + Vec2::new(r * 0.42, r * 0.36),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(r * 0.74, -r * 0.62),
            c + Vec2::new(r * 0.74, r * 0.62),
        ],
        s,
    );
}

pub fn draw_mic_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32, muted: bool) {
    let s = Stroke::new((r * 0.2).max(1.4), col);
    let capsule =
        Rect::from_center_size(c + Vec2::new(0.0, -r * 0.2), Vec2::new(r * 0.64, r * 0.96));
    p.rect_filled(capsule, r * 0.32, col);
    p.line_segment(
        [
            c + Vec2::new(-r * 0.58, -r * 0.1),
            c + Vec2::new(-r * 0.58, r * 0.28),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.58, r * 0.28),
            c + Vec2::new(0.0, r * 0.52),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(0.0, r * 0.52),
            c + Vec2::new(r * 0.58, r * 0.28),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(r * 0.58, r * 0.28),
            c + Vec2::new(r * 0.58, -r * 0.1),
        ],
        s,
    );
    p.line_segment(
        [c + Vec2::new(0.0, r * 0.52), c + Vec2::new(0.0, r * 0.88)],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.36, r * 0.88),
            c + Vec2::new(r * 0.36, r * 0.88),
        ],
        s,
    );
    if muted {
        p.line_segment(
            [
                c + Vec2::new(-r * 0.85, r * 0.85),
                c + Vec2::new(r * 0.85, -r * 0.85),
            ],
            Stroke::new((r * 0.24).max(1.8), STATUS_DND),
        );
    }
}

pub fn draw_headphone_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32, deafened: bool) {
    let s = Stroke::new((r * 0.22).max(1.5), col);
    p.line_segment(
        [
            c + Vec2::new(-r * 0.78, r * 0.1),
            c + Vec2::new(-r * 0.78, -r * 0.35),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.78, -r * 0.35),
            c + Vec2::new(-r * 0.35, -r * 0.78),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.35, -r * 0.78),
            c + Vec2::new(r * 0.35, -r * 0.78),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(r * 0.35, -r * 0.78),
            c + Vec2::new(r * 0.78, -r * 0.35),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(r * 0.78, -r * 0.35),
            c + Vec2::new(r * 0.78, r * 0.1),
        ],
        s,
    );
    p.rect_filled(
        Rect::from_center_size(
            c + Vec2::new(-r * 0.66, r * 0.35),
            Vec2::new(r * 0.42, r * 0.74),
        ),
        r * 0.15,
        col,
    );
    p.rect_filled(
        Rect::from_center_size(
            c + Vec2::new(r * 0.66, r * 0.35),
            Vec2::new(r * 0.42, r * 0.74),
        ),
        r * 0.15,
        col,
    );
    if deafened {
        p.line_segment(
            [
                c + Vec2::new(-r * 0.85, r * 0.85),
                c + Vec2::new(r * 0.85, -r * 0.85),
            ],
            Stroke::new((r * 0.24).max(1.8), STATUS_DND),
        );
    }
}

pub fn draw_gear_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let teeth = 8;
    for i in 0..teeth {
        let ang = (i as f32) * std::f32::consts::TAU / (teeth as f32);
        let dir = Vec2::new(ang.cos(), ang.sin());
        p.line_segment(
            [c + dir * (r * 0.55), c + dir * (r * 0.92)],
            Stroke::new((r * 0.28).max(1.8), col),
        );
    }
    p.circle_stroke(c, r * 0.56, Stroke::new((r * 0.28).max(1.8), col));
}

pub fn draw_pin_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new((r * 0.2).max(1.4), col);
    p.line_segment(
        [
            c + Vec2::new(-r * 0.35, -r * 0.7),
            c + Vec2::new(r * 0.35, -r * 0.7),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.25, -r * 0.7),
            c + Vec2::new(-r * 0.45, r * 0.1),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(r * 0.25, -r * 0.7),
            c + Vec2::new(r * 0.45, r * 0.1),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.65, r * 0.1),
            c + Vec2::new(r * 0.65, r * 0.1),
        ],
        s,
    );
    p.line_segment(
        [c + Vec2::new(0.0, r * 0.1), c + Vec2::new(0.0, r * 0.85)],
        s,
    );
}

pub fn draw_members_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    p.circle_filled(c + Vec2::new(-r * 0.26, -r * 0.32), r * 0.30, col);
    p.rect_filled(
        Rect::from_center_size(
            c + Vec2::new(-r * 0.26, r * 0.44),
            Vec2::new(r * 0.82, r * 0.52),
        ),
        r * 0.24,
        col,
    );
    p.circle_filled(c + Vec2::new(r * 0.44, -r * 0.22), r * 0.22, col);
    p.rect_filled(
        Rect::from_center_size(
            c + Vec2::new(r * 0.46, r * 0.42),
            Vec2::new(r * 0.52, r * 0.40),
        ),
        r * 0.18,
        col,
    );
}

pub fn draw_search_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new((r * 0.22).max(1.5), col);
    let center = c + Vec2::new(-r * 0.15, -r * 0.15);
    p.circle_stroke(center, r * 0.56, s);
    p.line_segment(
        [
            center + Vec2::new(r * 0.38, r * 0.38),
            c + Vec2::new(r * 0.82, r * 0.82),
        ],
        s,
    );
}

pub fn draw_shield_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let pts = vec![
        c + Vec2::new(0.0, -r * 0.92),
        c + Vec2::new(r * 0.78, -r * 0.56),
        c + Vec2::new(r * 0.66, r * 0.28),
        c + Vec2::new(0.0, r * 0.92),
        c + Vec2::new(-r * 0.66, r * 0.28),
        c + Vec2::new(-r * 0.78, -r * 0.56),
    ];
    p.add(egui::Shape::closed_line(
        pts,
        Stroke::new((r * 0.22).max(1.5), col),
    ));
    p.line_segment(
        [
            c + Vec2::new(-r * 0.3, 0.0),
            c + Vec2::new(-r * 0.05, r * 0.3),
        ],
        Stroke::new((r * 0.2).max(1.4), col),
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.05, r * 0.3),
            c + Vec2::new(r * 0.36, -r * 0.25),
        ],
        Stroke::new((r * 0.2).max(1.4), col),
    );
}

pub fn draw_signal_bars(p: &egui::Painter, c: Pos2, r: f32, latency_ms: u64) {
    let col = if latency_ms <= 60 {
        STATUS_ONLINE
    } else if latency_ms <= 160 {
        STATUS_IDLE
    } else {
        STATUS_DND
    };
    let bw = (r * 0.28).max(2.0);
    for (i, h) in [0.42f32, 0.72, 1.0].iter().enumerate() {
        let x = c.x - r * 0.65 + (i as f32) * (r * 0.62);
        let bh = r * 1.45 * h;
        let rect = Rect::from_min_max(
            Pos2::new(x, c.y + r * 0.72 - bh),
            Pos2::new(x + bw, c.y + r * 0.72),
        );
        p.rect_filled(rect, 1.0, col);
    }
}

pub fn draw_phone_hangup_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new((r * 0.26).max(1.8), col);
    p.line_segment(
        [
            c + Vec2::new(-r * 0.85, r * 0.15),
            c + Vec2::new(-r * 0.35, -r * 0.2),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.35, -r * 0.2),
            c + Vec2::new(r * 0.35, -r * 0.2),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(r * 0.35, -r * 0.2),
            c + Vec2::new(r * 0.85, r * 0.15),
        ],
        s,
    );
}

pub fn draw_reply_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new((r * 0.2).max(1.4), col);
    p.line_segment(
        [
            c + Vec2::new(-r * 0.75, -r * 0.1),
            c + Vec2::new(-r * 0.25, -r * 0.55),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.75, -r * 0.1),
            c + Vec2::new(-r * 0.25, r * 0.35),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.75, -r * 0.1),
            c + Vec2::new(r * 0.45, -r * 0.1),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(r * 0.45, -r * 0.1),
            c + Vec2::new(r * 0.7, r * 0.2),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(r * 0.7, r * 0.2),
            c + Vec2::new(r * 0.7, r * 0.65),
        ],
        s,
    );
}

pub fn draw_edit_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new((r * 0.24).max(1.6), col);
    p.line_segment(
        [
            c + Vec2::new(-r * 0.6, r * 0.6),
            c + Vec2::new(r * 0.55, -r * 0.55),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.72, r * 0.72),
            c + Vec2::new(-r * 0.5, r * 0.7),
        ],
        s,
    );
}

pub fn draw_trash_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new((r * 0.19).max(1.3), col);
    p.line_segment(
        [
            c + Vec2::new(-r * 0.75, -r * 0.52),
            c + Vec2::new(r * 0.75, -r * 0.52),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(-r * 0.3, -r * 0.78),
            c + Vec2::new(r * 0.3, -r * 0.78),
        ],
        s,
    );
    p.rect_stroke(
        Rect::from_center_size(c + Vec2::new(0.0, r * 0.16), Vec2::new(r * 1.05, r * 1.15)),
        1.5,
        s,
        egui::StrokeKind::Inside,
    );
}

pub fn draw_plus_circle_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    p.circle_filled(c, r * 0.92, col);
    let inner = Color32::from_rgb(49, 51, 56);
    let s = Stroke::new((r * 0.22).max(1.6), inner);
    p.line_segment(
        [c + Vec2::new(-r * 0.45, 0.0), c + Vec2::new(r * 0.45, 0.0)],
        s,
    );
    p.line_segment(
        [c + Vec2::new(0.0, -r * 0.45), c + Vec2::new(0.0, r * 0.45)],
        s,
    );
}

pub fn draw_music_note_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new((r * 0.2).max(1.4), col);
    p.circle_filled(c + Vec2::new(-r * 0.28, r * 0.52), r * 0.28, col);
    p.line_segment(
        [c + Vec2::new(0.0, r * 0.52), c + Vec2::new(0.0, -r * 0.7)],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(0.0, -r * 0.7),
            c + Vec2::new(r * 0.58, -r * 0.4),
        ],
        s,
    );
}

pub fn draw_chevron_icon(p: &egui::Painter, c: Pos2, r: f32, col: Color32, expanded: bool) {
    let s = Stroke::new(1.4, col);
    if expanded {
        p.line_segment(
            [
                c + Vec2::new(-r * 0.55, -r * 0.25),
                c + Vec2::new(0.0, r * 0.35),
            ],
            s,
        );
        p.line_segment(
            [
                c + Vec2::new(0.0, r * 0.35),
                c + Vec2::new(r * 0.55, -r * 0.25),
            ],
            s,
        );
    } else {
        p.line_segment(
            [
                c + Vec2::new(-r * 0.25, -r * 0.55),
                c + Vec2::new(r * 0.35, 0.0),
            ],
            s,
        );
        p.line_segment(
            [
                c + Vec2::new(r * 0.35, 0.0),
                c + Vec2::new(-r * 0.25, r * 0.55),
            ],
            s,
        );
    }
}

pub fn draw_window_minimize(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    p.line_segment(
        [c + Vec2::new(-r, 0.0), c + Vec2::new(r, 0.0)],
        Stroke::new(1.3, col),
    );
}

pub fn draw_window_maximize(p: &egui::Painter, c: Pos2, r: f32, col: Color32, maximized: bool) {
    let s = Stroke::new(1.2, col);
    if maximized {
        p.rect_stroke(
            Rect::from_center_size(c + Vec2::new(-1.5, 1.5), Vec2::splat(r * 1.5)),
            0.0,
            s,
            egui::StrokeKind::Inside,
        );
        p.line_segment(
            [
                c + Vec2::new(-r * 0.5, -r * 0.9),
                c + Vec2::new(r * 0.95, -r * 0.9),
            ],
            s,
        );
        p.line_segment(
            [
                c + Vec2::new(r * 0.95, -r * 0.9),
                c + Vec2::new(r * 0.95, r * 0.55),
            ],
            s,
        );
    } else {
        p.rect_stroke(
            Rect::from_center_size(c, Vec2::splat(r * 1.7)),
            0.0,
            s,
            egui::StrokeKind::Inside,
        );
    }
}

pub fn draw_window_close(p: &egui::Painter, c: Pos2, r: f32, col: Color32) {
    let s = Stroke::new(1.4, col);
    p.line_segment(
        [
            c + Vec2::new(-r * 0.85, -r * 0.85),
            c + Vec2::new(r * 0.85, r * 0.85),
        ],
        s,
    );
    p.line_segment(
        [
            c + Vec2::new(r * 0.85, -r * 0.85),
            c + Vec2::new(-r * 0.85, r * 0.85),
        ],
        s,
    );
}

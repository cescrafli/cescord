use crate::ui::theme::{
    ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_DOCK, STATUS_DND, STATUS_IDLE, STATUS_OFFLINE,
    STATUS_ONLINE,
};
use cescord_proto::PresenceStatus;
use egui::{Color32, Pos2, Rect, Stroke, Vec2};

#[allow(clippy::too_many_arguments)]
pub fn draw_duck_avatar_with_status(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    body_rgb: [u8; 3],
    talk_amount: f32,
    speaking: bool,
    quantum_ring: bool,
    presence: Option<(PresenceStatus, Color32)>,
) {
    let body_color = Color32::from_rgb(body_rgb[0], body_rgb[1], body_rgb[2]);

    if speaking {
        painter.circle_stroke(center, radius + 3.0, Stroke::new(2.4, STATUS_ONLINE));
    } else if quantum_ring {
        painter.circle_stroke(center, radius + 2.0, Stroke::new(1.3, ACCENT_QUANTUM));
    }

    painter.circle_filled(center, radius, body_color);

    let band_stroke = Stroke::new((radius * 0.13).max(1.4), Color32::from_rgb(46, 49, 56));
    painter.line_segment(
        [
            center + Vec2::new(-radius * 0.86, -radius * 0.15),
            center + Vec2::new(-radius * 0.52, -radius * 0.90),
        ],
        band_stroke,
    );
    painter.line_segment(
        [
            center + Vec2::new(-radius * 0.52, -radius * 0.90),
            center + Vec2::new(radius * 0.52, -radius * 0.90),
        ],
        band_stroke,
    );
    painter.line_segment(
        [
            center + Vec2::new(radius * 0.52, -radius * 0.90),
            center + Vec2::new(radius * 0.86, -radius * 0.15),
        ],
        band_stroke,
    );
    let cup_r = (radius * 0.22).max(2.2);
    painter.circle_filled(
        center + Vec2::new(-radius * 0.90, -radius * 0.05),
        cup_r,
        ACCENT_QUANTUM,
    );
    painter.circle_filled(
        center + Vec2::new(radius * 0.90, -radius * 0.05),
        cup_r,
        ACCENT_QUANTUM,
    );

    let eye_y = center.y - radius * 0.20;
    let eye_dx = radius * 0.31;
    let eye_r = (radius * 0.14).max(1.5);
    painter.circle_filled(
        Pos2::new(center.x - eye_dx, eye_y),
        eye_r,
        Color32::from_rgb(24, 24, 28),
    );
    painter.circle_filled(
        Pos2::new(center.x + eye_dx, eye_y),
        eye_r,
        Color32::from_rgb(24, 24, 28),
    );
    painter.circle_filled(
        Pos2::new(center.x - eye_dx - eye_r * 0.25, eye_y - eye_r * 0.25),
        (eye_r * 0.34).max(0.7),
        Color32::WHITE,
    );
    painter.circle_filled(
        Pos2::new(center.x + eye_dx - eye_r * 0.25, eye_y - eye_r * 0.25),
        (eye_r * 0.34).max(0.7),
        Color32::WHITE,
    );

    let mouth_open = (talk_amount.clamp(0.0, 1.0) * radius * 0.32).max(if speaking {
        radius * 0.14
    } else {
        0.0
    });
    let beak_top = Rect::from_center_size(
        Pos2::new(center.x, center.y + radius * 0.16),
        Vec2::new(radius * 0.76, radius * 0.23),
    );
    painter.rect_filled(beak_top, radius * 0.11, Color32::from_rgb(244, 128, 36));
    let beak_bottom = Rect::from_center_size(
        Pos2::new(center.x, center.y + radius * 0.28 + mouth_open),
        Vec2::new(radius * 0.60, radius * 0.17),
    );
    painter.rect_filled(beak_bottom, radius * 0.08, Color32::from_rgb(218, 98, 22));
    if mouth_open > 1.0 {
        let mouth_hole = Rect::from_center_size(
            Pos2::new(center.x, center.y + radius * 0.22 + mouth_open * 0.45),
            Vec2::new(radius * 0.46, mouth_open * 0.82),
        );
        painter.rect_filled(mouth_hole, 2.0, Color32::from_rgb(130, 32, 42));
    }

    if let Some((status, cutout_bg)) = presence {
        let dot_c = center + Vec2::new(radius * 0.70, radius * 0.70);
        let dot_r = (radius * 0.32).max(4.0);
        draw_presence_dot(painter, dot_c, dot_r, status, cutout_bg);
    }
}

pub fn draw_presence_dot(
    painter: &egui::Painter,
    center: Pos2,
    r: f32,
    status: PresenceStatus,
    cutout_bg: Color32,
) {
    painter.circle_filled(center, r + 2.0, cutout_bg);
    match status {
        PresenceStatus::Online => {
            painter.circle_filled(center, r, STATUS_ONLINE);
        }
        PresenceStatus::Idle => {
            painter.circle_filled(center, r, STATUS_IDLE);
            painter.circle_filled(
                center + Vec2::new(-r * 0.35, -r * 0.35),
                r * 0.62,
                cutout_bg,
            );
        }
        PresenceStatus::DoNotDisturb => {
            painter.circle_filled(center, r, STATUS_DND);
            let bar = Rect::from_center_size(center, Vec2::new(r * 1.25, (r * 0.42).max(1.8)));
            painter.rect_filled(bar, 1.0, BG_DOCK);
        }
        PresenceStatus::Invisible => {
            painter.circle_filled(center, r, STATUS_OFFLINE);
            painter.circle_filled(center, r * 0.48, cutout_bg);
        }
    }
}

pub fn build_window_icon() -> egui::IconData {
    let w = 32usize;
    let h = 32usize;
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        for x in 0..w {
            let idx = (y * w + x) * 4;
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let (r, g, b, a) = if dist <= 14.5 {
                if dist >= 12.8 {
                    (
                        ACCENT_QUANTUM.r(),
                        ACCENT_QUANTUM.g(),
                        ACCENT_QUANTUM.b(),
                        255,
                    )
                } else if dy > 2.0 && dy < 8.5 && dx.abs() < 6.0 {
                    (244, 128, 36, 255)
                } else if (dy + 3.0).abs() < 2.1 && (dx.abs() - 4.5).abs() < 2.1 {
                    (24, 24, 28, 255)
                } else {
                    (
                        ACCENT_DUCK_GOLD.r(),
                        ACCENT_DUCK_GOLD.g(),
                        ACCENT_DUCK_GOLD.b(),
                        255,
                    )
                }
            } else {
                (0, 0, 0, 0)
            };
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = a;
        }
    }
    egui::IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    }
}

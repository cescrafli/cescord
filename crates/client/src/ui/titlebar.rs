use crate::ui::icons::{
    draw_shield_icon, draw_window_close, draw_window_maximize, draw_window_minimize,
};
use crate::ui::theme::{
    ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_TERTIARY, STATUS_DND, TEXT_MUTED, TEXT_PRIMARY,
};
use egui::{
    Align, Color32, CursorIcon, Frame, Layout, Panel, ResizeDirection, RichText, Sense, Vec2,
    ViewportCommand,
};

pub fn render_dark_titlebar(ui: &mut egui::Ui, pqc_connected: bool) {
    let ctx = ui.ctx().clone();
    handle_borderless_resize(&ctx);
    let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

    Panel::top("cescord_titlebar")
        .exact_size(26.0)
        .frame(
            Frame::NONE
                .fill(BG_TERTIARY)
                .inner_margin(egui::Margin::symmetric(10, 2)),
        )
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                ui.painter()
                    .circle_filled(dot_r.center(), 5.5, ACCENT_DUCK_GOLD);
                ui.label(
                    RichText::new("CesCord")
                        .size(12.0)
                        .strong()
                        .color(TEXT_MUTED),
                );
                if pqc_connected {
                    let (sr, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                    draw_shield_icon(ui.painter(), sr.center(), 5.5, ACCENT_QUANTUM);
                    ui.label(
                        RichText::new("True E2EE • Hybrid PQC")
                            .size(11.0)
                            .color(ACCENT_QUANTUM),
                    );
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let btn_sz = Vec2::new(34.0, 22.0);

                    let (cr, c_resp) = ui.allocate_exact_size(btn_sz, Sense::click());
                    if c_resp.hovered() {
                        ui.painter().rect_filled(cr, 3.0, STATUS_DND);
                    }
                    draw_window_close(
                        ui.painter(),
                        cr.center(),
                        4.5,
                        if c_resp.hovered() {
                            Color32::WHITE
                        } else {
                            TEXT_MUTED
                        },
                    );
                    if c_resp.clicked() {
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }

                    let (mr, m_resp) = ui.allocate_exact_size(btn_sz, Sense::click());
                    if m_resp.hovered() {
                        ui.painter()
                            .rect_filled(mr, 3.0, Color32::from_rgb(53, 55, 60));
                    }
                    draw_window_maximize(
                        ui.painter(),
                        mr.center(),
                        4.8,
                        if m_resp.hovered() {
                            TEXT_PRIMARY
                        } else {
                            TEXT_MUTED
                        },
                        is_max,
                    );
                    if m_resp.clicked() {
                        ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_max));
                    }

                    let (nr, n_resp) = ui.allocate_exact_size(btn_sz, Sense::click());
                    if n_resp.hovered() {
                        ui.painter()
                            .rect_filled(nr, 3.0, Color32::from_rgb(53, 55, 60));
                    }
                    draw_window_minimize(
                        ui.painter(),
                        nr.center(),
                        4.8,
                        if n_resp.hovered() {
                            TEXT_PRIMARY
                        } else {
                            TEXT_MUTED
                        },
                    );
                    if n_resp.clicked() {
                        ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
                    }

                    let drag_avail = ui.available_size();
                    let (_, drag_resp) = ui.allocate_exact_size(
                        Vec2::new(drag_avail.x.max(10.0), 22.0),
                        Sense::click_and_drag(),
                    );
                    if drag_resp.drag_started() {
                        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                    }
                    if drag_resp.double_clicked() {
                        ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_max));
                    }
                });
            });
        });
}

fn handle_borderless_resize(ctx: &egui::Context) {
    if ctx.input(|i| i.viewport().maximized.unwrap_or(false)) || ctx.dragged_id().is_some() {
        return;
    }
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let rect = ctx.content_rect();
    let edge = 5.0;
    // Keep right edge strip narrower (2.5 px) so it never collides with 6 px scrollbars.
    let left = (pos.x - rect.left()).abs() <= edge;
    let right = (rect.right() - pos.x).abs() <= 2.5;
    let top = (pos.y - rect.top()).abs() <= edge;
    let bottom = (rect.bottom() - pos.y).abs() <= edge;

    let dir = match (left, right, top, bottom) {
        (true, false, true, false) => Some((ResizeDirection::NorthWest, CursorIcon::ResizeNwSe)),
        (false, true, true, false) => Some((ResizeDirection::NorthEast, CursorIcon::ResizeNeSw)),
        (true, false, false, true) => Some((ResizeDirection::SouthWest, CursorIcon::ResizeNeSw)),
        (false, true, false, true) => Some((ResizeDirection::SouthEast, CursorIcon::ResizeNwSe)),
        (true, false, false, false) => Some((ResizeDirection::West, CursorIcon::ResizeHorizontal)),
        (false, true, false, false) => Some((ResizeDirection::East, CursorIcon::ResizeHorizontal)),
        (false, false, true, false) => Some((ResizeDirection::North, CursorIcon::ResizeVertical)),
        (false, false, false, true) => Some((ResizeDirection::South, CursorIcon::ResizeVertical)),
        _ => None,
    };

    if let Some((resize_dir, cursor)) = dir {
        ctx.set_cursor_icon(cursor);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(ViewportCommand::BeginResize(resize_dir));
        }
    }
}

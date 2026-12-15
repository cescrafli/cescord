pub mod composer;
pub mod feed;
pub mod header;
pub mod message_row;
pub mod pinned_popover;

use crate::ui::cache::UiCaches;
use crate::ui::theme::{BG_PRIMARY, BORDER_HEADER, STATUS_DND, STATUS_ONLINE};
use cescord_client_core::core::state::ActiveSession;
use egui::{CentralPanel, Frame, Sense, Vec2};

pub(crate) fn render_chat_stage(
    sess: &mut ActiveSession,
    caches: &mut UiCaches,
    ui: &mut egui::Ui,
    banner: &Option<(String, bool)>,
) {
    let ch_info = sess
        .channels
        .iter()
        .find(|c| c.id == sess.selected_channel)
        .cloned();

    CentralPanel::default_margins()
        .frame(Frame::NONE.fill(BG_PRIMARY))
        .show(ui, |ui| {
            header::render_chat_header(sess, ui, ch_info.as_ref());

            let (hdr_sep, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
            ui.painter().rect_filled(hdr_sep, 0.0, BORDER_HEADER);

            if !sess.equivocation_alerts.is_empty()
                && let Some(alert) = sess.equivocation_alerts.last()
            {
                Frame::NONE
                    .fill(STATUS_DND.linear_multiply(0.24))
                    .inner_margin(egui::Margin::symmetric(14, 6))
                    .show(ui, |ui| {
                        ui.colored_label(STATUS_DND, alert);
                    });
            }

            if let Some((msg, is_err)) = banner {
                Frame::NONE
                    .fill(if *is_err { STATUS_DND } else { STATUS_ONLINE }.linear_multiply(0.18))
                    .inner_margin(egui::Margin::symmetric(14, 6))
                    .show(ui, |ui| {
                        ui.colored_label(if *is_err { STATUS_DND } else { STATUS_ONLINE }, msg);
                    });
            }

            composer::render_composer(sess, ui, ch_info.as_ref());
            feed::render_message_feed(sess, caches, ui, ch_info.as_ref());
            composer::handle_drag_drop_files(sess, ui);
        });

    if sess.show_pinned_popover {
        pinned_popover::render_pinned_popover(sess, caches, ui);
    }
}

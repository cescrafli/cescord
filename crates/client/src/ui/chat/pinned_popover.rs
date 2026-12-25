use crate::ui::cache::UiCaches;
use crate::ui::theme::{ACCENT_DUCK_GOLD, BG_FLOATING, BG_SECONDARY, TEXT_MUTED};
use cescord_client_core::core::state::ActiveSession;
use cescord_proto::ControlClientFrame;
use egui::{Align, Frame, Layout, RichText, ScrollArea, WidgetText};
use std::sync::Arc;

pub fn render_pinned_popover(sess: &mut ActiveSession, caches: &mut UiCaches, ui: &mut egui::Ui) {
    let mut open = sess.ui.show_pinned_popover;
    let ch_id = sess.selected_channel;
    let pinned_indices: Vec<usize> = sess
        .messages
        .get(&ch_id)
        .map(|list| {
            list.iter()
                .enumerate()
                .filter_map(|(i, m)| m.pinned.then_some(i))
                .collect()
        })
        .unwrap_or_default();

    let mut unpin_id = None;
    egui::Window::new("Pinned Messages")
        .open(&mut open)
        .resizable(true)
        .default_width(380.0)
        .frame(
            Frame::NONE
                .fill(BG_FLOATING)
                .corner_radius(8.0)
                .inner_margin(12.0),
        )
        .show(ui.ctx(), |ui| {
            if pinned_indices.is_empty() {
                ui.label(
                    RichText::new("No pinned messages in this channel yet.").color(TEXT_MUTED),
                );
            } else if let Some(list) = sess.messages.get(&ch_id) {
                ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                    for idx in pinned_indices {
                        let Some(pm) = list.get(idx) else { continue };
                        Frame::NONE
                            .fill(BG_SECONDARY)
                            .corner_radius(6.0)
                            .inner_margin(8.0)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&pm.sender_name)
                                            .strong()
                                            .color(ACCENT_DUCK_GOLD),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.small_button("Unpin").clicked() {
                                            unpin_id = Some(pm.id);
                                        }
                                    });
                                });
                                let job = caches.markdown_job(pm.id, &pm.body, 13.0);
                                ui.label(WidgetText::LayoutJob(Arc::clone(&job)));
                            });
                        ui.add_space(6.0);
                    }
                });
            }
        });
    if let Some(mid) = unpin_id {
        sess.conn.send(ControlClientFrame::TogglePinMessage {
            channel_id: ch_id,
            message_id: mid,
        });
    }
    sess.ui.show_pinned_popover = open;
}

use crate::ui::cache::UiCaches;
use crate::ui::chat::message_row::render_message_row;
use crate::ui::theme::{TEXT_MUTED, TEXT_PRIMARY};
use cescord_client_core::core::state::{ActiveSession, DecryptedChatMessage};
use cescord_proto::{ChannelInfo, ChannelKind, ControlClientFrame};
use egui::{Frame, RichText, ScrollArea, Vec2};

const GROUP_WINDOW_MS: u64 = 5 * 60 * 1000;
const VIEWPORT_MARGIN_PX: f32 = 320.0;

pub fn render_message_feed(
    sess: &mut ActiveSession,
    caches: &mut UiCaches,
    ui: &mut egui::Ui,
    ch_info: Option<&ChannelInfo>,
) {
    let ch_id = sess.selected_channel;
    let all_msgs = sess.messages.get(&ch_id).cloned().unwrap_or_default();
    let query = sess.search_query.trim().to_ascii_lowercase();
    let msgs: Vec<DecryptedChatMessage> = if query.is_empty() {
        all_msgs
    } else {
        all_msgs
            .into_iter()
            .filter(|m| {
                m.body.to_ascii_lowercase().contains(&query)
                    || m.sender_name.to_ascii_lowercase().contains(&query)
            })
            .collect()
    };

    ScrollArea::vertical()
        .id_salt(("chat_feed", ch_id))
        .stick_to_bottom(true)
        .show_viewport(ui, |ui, viewport| {
            let content_top = ui.cursor().top();
            ui.add_space(10.0);

            if let Some(first) = msgs.first()
                && query.is_empty()
            {
                ui.horizontal(|ui| {
                    ui.add_space(18.0);
                    if ui.small_button("Load Older Messages").clicked() {
                        sess.conn.send(ControlClientFrame::LoadOlderMessages {
                            channel_id: ch_id,
                            before_message_id: first.id,
                            limit: 30,
                        });
                    }
                });
                ui.add_space(6.0);
            }

            if let Some(ch) = ch_info
                && query.is_empty()
            {
                Frame::NONE
                    .inner_margin(egui::Margin::symmetric(18, 8))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(if ch.kind == ChannelKind::DirectMessage {
                                "Beginning of your E2EE PQC-Encrypted Direct Message"
                            } else {
                                "Welcome to the beginning of this E2EE channel"
                            })
                            .size(18.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                        );
                        ui.label(RichText::new(&ch.topic).size(12.5).color(TEXT_MUTED));
                    });
                ui.separator();
            }

            let mut prev_sender: Option<u64> = None;
            let mut prev_ts: u64 = 0;

            for msg in &msgs {
                let is_grouped = prev_sender == Some(msg.sender_id)
                    && msg.reply_to.is_none()
                    && msg.timestamp_unix_ms.saturating_sub(prev_ts) <= GROUP_WINDOW_MS;
                prev_sender = Some(msg.sender_id);
                prev_ts = msg.timestamp_unix_ms;

                let rel_y = ui.cursor().top() - content_top;
                let cached_h = caches.row_heights.get(&(msg.id, msg.edited_at_ms)).copied();
                let is_offscreen = cached_h.is_some_and(|h| {
                    rel_y + h < viewport.min.y - VIEWPORT_MARGIN_PX
                        || rel_y > viewport.max.y + VIEWPORT_MARGIN_PX
                });

                if is_offscreen && let Some(h) = cached_h {
                    ui.allocate_space(Vec2::new(ui.available_width(), h));
                    continue;
                }

                let row_height = ui
                    .vertical(|ui| {
                        render_message_row(sess, caches, ui, ch_id, msg, &msgs, is_grouped);
                    })
                    .response
                    .rect
                    .height()
                    .max(20.0);
                caches.record_row_height(msg.id, msg.edited_at_ms, row_height);
            }
            ui.add_space(12.0);
        });
}

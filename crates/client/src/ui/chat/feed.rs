use crate::ui::cache::UiCaches;
use crate::ui::chat::message_row::{RowActions, render_message_row};
use crate::ui::theme::{TEXT_MUTED, TEXT_PRIMARY};
use cescord_client_core::core::save_edited_message;
use cescord_client_core::core::state::{ActiveSession, DecryptedChatMessage};
use cescord_proto::{ChannelInfo, ChannelKind, ControlClientFrame, MessageId, Role, UserId};
use egui::{Frame, RichText, ScrollArea, Vec2};
use std::collections::HashMap;

const GROUP_WINDOW_MS: u64 = 5 * 60 * 1000;
const VIEWPORT_MARGIN_PX: f32 = 320.0;

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

pub fn render_message_feed(
    sess: &mut ActiveSession,
    caches: &mut UiCaches,
    ui: &mut egui::Ui,
    ch_info: Option<&ChannelInfo>,
) {
    let ch_id = sess.selected_channel;
    let query = sess.ui.search_query.trim().to_ascii_lowercase();
    let oldest_id = sess
        .messages
        .get(&ch_id)
        .and_then(|v| v.first())
        .map(|m| m.id);

    let mut actions = RowActions::default();

    ScrollArea::vertical()
        .id_salt(("chat_feed", ch_id))
        .stick_to_bottom(true)
        .show_viewport(ui, |ui, viewport| {
            let content_top = ui.cursor().top();
            ui.add_space(10.0);

            if let Some(first_id) = oldest_id
                && first_id > 1
                && query.is_empty()
                && !sess.history.history_exhausted_channels.contains(&ch_id)
            {
                let loading = sess.history.history_load_inflight.contains_key(&ch_id);
                ui.horizontal(|ui| {
                    ui.add_space(18.0);
                    ui.add_enabled_ui(!loading, |ui| {
                        let label = if loading {
                            "Loading..."
                        } else {
                            "Load Older Messages"
                        };
                        if ui.small_button(label).clicked() {
                            sess.history
                                .history_load_inflight
                                .insert(ch_id, std::time::Instant::now());
                            sess.conn.send(ControlClientFrame::LoadOlderMessages {
                                channel_id: ch_id,
                                before_message_id: first_id,
                                limit: 30,
                            });
                        }
                    });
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

            let Some(raw_list) = sess.messages.get(&ch_id) else {
                ui.add_space(12.0);
                return;
            };

            let role_map: HashMap<UserId, Role> =
                sess.users.iter().map(|u| (u.id, u.role)).collect();
            let msg_index: HashMap<MessageId, usize> = raw_list
                .iter()
                .enumerate()
                .map(|(i, m)| (m.id, i))
                .collect();

            let width_bucket = UiCaches::width_bucket(ui.available_width());
            let mut prev_sender: Option<u64> = None;
            let mut prev_ts: u64 = 0;

            for msg in raw_list {
                if !query.is_empty()
                    && !contains_ascii_ci(&msg.body, &query)
                    && !contains_ascii_ci(&msg.sender_name, &query)
                {
                    continue;
                }

                let is_grouped = prev_sender == Some(msg.sender_id)
                    && msg.reply_to.is_none()
                    && msg.timestamp_unix_ms.saturating_sub(prev_ts) <= GROUP_WINDOW_MS;
                prev_sender = Some(msg.sender_id);
                prev_ts = msg.timestamp_unix_ms;

                let has_img = msg
                    .attachment
                    .as_ref()
                    .is_some_and(|a| caches.has_image(&a.meta.hash));
                let is_editing_this = sess.ui.editing_message == Some((ch_id, msg.id));

                let row_key = (
                    msg.id,
                    msg.edited_at_ms,
                    width_bucket,
                    has_img,
                    is_grouped,
                    msg.reactions.len().min(255) as u8,
                    msg.locked_notice.is_some(),
                );
                let rel_y = ui.cursor().top() - content_top;
                let cached_h = caches.row_heights.get(&row_key).copied();
                let is_offscreen = !is_editing_this
                    && cached_h.is_some_and(|h| {
                        rel_y + h < viewport.min.y - VIEWPORT_MARGIN_PX
                            || rel_y > viewport.max.y + VIEWPORT_MARGIN_PX
                    });

                if is_offscreen && let Some(h) = cached_h {
                    ui.allocate_space(Vec2::new(ui.available_width(), h));
                    continue;
                }

                let fallback_reply = if msg.reply_preview.is_none() {
                    msg.reply_to
                        .map(|rid| format_reply_preview(raw_list, &msg_index, rid))
                } else {
                    None
                };
                let reply_preview = msg.reply_preview.as_deref().or(fallback_reply.as_deref());

                let sender_role = role_map.get(&msg.sender_id).copied();
                let row_height = ui
                    .vertical(|ui| {
                        render_message_row(
                            &sess.me,
                            sender_role,
                            &sess.transfers.file_downloads,
                            &mut sess.ui.editing_message,
                            &mut sess.ui.editing_draft,
                            caches,
                            ui,
                            ch_id,
                            msg,
                            reply_preview,
                            is_grouped,
                            &mut actions,
                        );
                    })
                    .response
                    .rect
                    .height()
                    .max(20.0);
                caches.record_row_height(row_key, row_height);
            }
            ui.add_space(12.0);
        });

    if let Some(uid) = actions.open_profile {
        sess.ui.selected_profile_popover = Some(uid);
    }
    if let Some(rid) = actions.reply_to {
        sess.ui.reply_to = Some(rid);
    }
    if let Some((mid, new_body)) = actions.save_edit {
        save_edited_message(sess, ch_id, mid, new_body);
        sess.ui.editing_message = None;
        sess.ui.editing_draft.clear();
    }
    for req_hash in actions.download_hashes {
        if !sess.transfers.undecodable_images.contains(&req_hash) {
            sess.ensure_inline_image_ready(req_hash);
        }
    }
    if let Some((fname, data)) = actions.save_file_now {
        crate::ui::spawn_save_file_dialog(sess, fname, data);
    }
    if let Some(hash) = actions.request_save_download {
        sess.request_attachment_download(hash, true);
    }
    for frame in actions.frames {
        sess.conn.send(frame);
    }
}

fn format_reply_preview(
    list: &[DecryptedChatMessage],
    idx: &HashMap<MessageId, usize>,
    rid: u64,
) -> String {
    idx.get(&rid)
        .and_then(|&i| list.get(i))
        .map(|m| {
            format!(
                "{}: {}",
                m.sender_name,
                m.body.chars().take(60).collect::<String>()
            )
        })
        .unwrap_or_else(|| format!("Original message #{rid}"))
}

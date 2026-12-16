use crate::ui::cache::UiCaches;
use crate::ui::chat::message_row::{RowActions, render_message_row};
use crate::ui::theme::{TEXT_MUTED, TEXT_PRIMARY};
use cescord_client_core::core::save_edited_message;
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
                && query.is_empty()
            {
                ui.horizontal(|ui| {
                    ui.add_space(18.0);
                    if ui.small_button("Load Older Messages").clicked() {
                        sess.conn.send(ControlClientFrame::LoadOlderMessages {
                            channel_id: ch_id,
                            before_message_id: first_id,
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

            let Some(raw_list) = sess.messages.get(&ch_id) else {
                ui.add_space(12.0);
                return;
            };

            let width_bucket = UiCaches::width_bucket(ui.available_width());
            let mut prev_sender: Option<u64> = None;
            let mut prev_ts: u64 = 0;

            for msg in raw_list {
                if !query.is_empty()
                    && !msg.body.to_ascii_lowercase().contains(&query)
                    && !msg.sender_name.to_ascii_lowercase().contains(&query)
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
                    .is_some_and(|a| caches.get_image(&a.meta.hash).is_some());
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

                let reply_preview = msg.reply_to.map(|rid| find_reply_preview(raw_list, rid));

                let row_height = ui
                    .vertical(|ui| {
                        render_message_row(
                            &sess.me,
                            &sess.file_downloads,
                            &mut sess.ui.editing_message,
                            &mut sess.ui.editing_draft,
                            caches,
                            ui,
                            ch_id,
                            msg,
                            reply_preview.as_deref(),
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
        if let std::collections::hash_map::Entry::Vacant(e) =
            sess.requested_attachments.entry(req_hash)
        {
            e.insert(true);
            sess.conn
                .send(ControlClientFrame::DownloadAttachment { hash: req_hash });
        }
    }
    if let Some((fname, data)) = actions.save_file_now {
        let tx = sess.bg_tx.clone();
        let wakeup = std::sync::Arc::clone(&sess.wakeup);
        sess.rt_handle.spawn(async move {
            if let Some(handle) = rfd::AsyncFileDialog::new()
                .set_file_name(&fname)
                .save_file()
                .await
                && let Err(e) = tokio::fs::write(handle.path(), &data).await
            {
                let _ = tx.send(cescord_client_core::core::state::BgOpResult::Error(
                    format!("Gagal menyimpan file: {e}"),
                ));
                if let Ok(g) = wakeup.read()
                    && let Some(cb) = g.as_ref()
                {
                    cb();
                }
            }
        });
    }
    if let Some(hash) = actions.request_save_download {
        sess.pending_save_dialog_hash = Some(hash);
        sess.conn
            .send(ControlClientFrame::DownloadAttachment { hash });
    }
    for frame in actions.frames {
        sess.conn.send(frame);
    }
}

fn find_reply_preview(list: &[DecryptedChatMessage], rid: u64) -> String {
    list.iter()
        .find(|m| m.id == rid)
        .map(|m| {
            format!(
                "{}: {}",
                m.sender_name,
                m.body.chars().take(60).collect::<String>()
            )
        })
        .unwrap_or_else(|| format!("Original message #{rid}"))
}

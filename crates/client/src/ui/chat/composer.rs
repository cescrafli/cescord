use crate::ui::icons::{draw_plus_circle_icon, icon_button};
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_COMPOSER, BG_PRIMARY, BG_SECONDARY,
    STATUS_DND, STATUS_ONLINE, TEXT_MUTED, TEXT_PRIMARY,
};
use cescord_client_core::core::state::{ActiveSession, BgOpResult};
use cescord_client_core::core::{
    seal_and_send_upload_op, send_active_message, upload_file_for_session,
};
use cescord_proto::{
    ChannelInfo, ChannelKind, ControlClientFrame, MAX_ATTACHMENT_BYTES, MAX_PLAINTEXT_BODY_LEN,
};
use egui::{Align, Button, Color32, Frame, Key, Layout, Modifiers, Panel, RichText, Vec2};
use std::sync::Arc;

pub fn render_composer(sess: &mut ActiveSession, ui: &mut egui::Ui, ch_info: Option<&ChannelInfo>) {
    Panel::bottom("chat_composer_dock")
        .frame(
            Frame::NONE
                .fill(BG_PRIMARY)
                .inner_margin(egui::Margin::symmetric(16, 8)),
        )
        .show(ui, |ui| {
            let now = std::time::Instant::now();
            sess.typing_users
                .retain(|_, (_, ts)| now.duration_since(*ts).as_secs_f32() < 4.5);
            let names: Vec<&str> = sess
                .typing_users
                .iter()
                .filter(|((_, cid), _)| *cid == sess.selected_channel)
                .map(|(_, (n, _))| n.as_str())
                .collect();
            if !names.is_empty() {
                let t = ui.ctx().input(|i| i.time) as f32;
                let dots = ".".repeat(((t * 3.0) as usize % 3) + 1);
                ui.label(
                    RichText::new(format!("{} sedang mengetik{dots}", names.join(", ")))
                        .size(11.5)
                        .strong()
                        .color(TEXT_MUTED),
                );
            }

            if let Some(rid) = sess.ui.reply_to {
                Frame::NONE
                    .fill(BG_SECONDARY)
                    .corner_radius(6.0)
                    .inner_margin(egui::Margin::symmetric(10, 4))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("Replying to message #{rid}"))
                                    .size(11.5)
                                    .color(ACCENT_DUCK_GOLD),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Cancel").clicked() {
                                    sess.ui.reply_to = None;
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }

            if let Some((fname, _)) = sess.pending_attachment_for_active() {
                let fname_owned = fname.to_string();
                Frame::NONE
                    .fill(BG_SECONDARY)
                    .corner_radius(6.0)
                    .inner_margin(egui::Margin::symmetric(10, 4))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Encrypted attachment ready (BLAKE3): {fname_owned}"
                                ))
                                .size(11.5)
                                .color(STATUS_ONLINE),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Remove").clicked() {
                                    sess.clear_pending_attachment();
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }

            Frame::NONE
                .fill(BG_COMPOSER)
                .corner_radius(8.0)
                .inner_margin(egui::Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let attach = icon_button(
                            ui,
                            Vec2::splat(26.0),
                            None,
                            "Encrypt & Attach File (or Drag & Drop)",
                            draw_plus_circle_icon,
                            TEXT_MUTED,
                            TEXT_PRIMARY,
                        );
                        if attach.clicked() {
                            let tid = sess.next_transfer_id;
                            sess.next_transfer_id += 1;
                            spawn_async_pick_and_upload(sess, tid);
                        }

                        let hint = ch_info
                            .map(|c| {
                                if c.kind == ChannelKind::DirectMessage {
                                    "Message privately (True E2EE Hybrid PQC)...".into()
                                } else {
                                    format!(
                                        "Message #{} (E2EE • Enter send, Shift+Enter newline)",
                                        c.name
                                    )
                                }
                            })
                            .unwrap_or_else(|| "Message...".into());

                        let composer_id =
                            ui.make_persistent_id(("composer_edit", sess.selected_channel));
                        let had_focus = ui.ctx().memory(|m| m.has_focus(composer_id));
                        let send_via_enter = had_focus
                            && ui
                                .ctx()
                                .input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter));

                        let char_count = sess.ui.draft.chars().count();
                        let over_limit = char_count > MAX_PLAINTEXT_BODY_LEN;

                        let edit_resp = ui.add(
                            egui::TextEdit::multiline(&mut sess.ui.draft)
                                .id(composer_id)
                                .hint_text(hint)
                                .desired_rows(1)
                                .frame(Frame::NONE)
                                .desired_width((ui.available_width() - 120.0).max(120.0)),
                        );

                        if edit_resp.changed()
                            && !sess.ui.draft.is_empty()
                            && sess.last_typing_sent.elapsed().as_secs_f32() >= 2.8
                        {
                            sess.last_typing_sent = std::time::Instant::now();
                            sess.conn.send(ControlClientFrame::TypingStart {
                                channel_id: sess.selected_channel,
                            });
                        }

                        // Only trigger ArrowUp inline edit while the composer itself is focused and empty.
                        let arrow_up_empty = edit_resp.has_focus()
                            && sess.ui.draft.is_empty()
                            && ui.input(|i| i.key_pressed(Key::ArrowUp));
                        if arrow_up_empty
                            && let Some(last_own) =
                                sess.messages.get(&sess.selected_channel).and_then(|list| {
                                    list.iter().rev().find(|m| {
                                        m.sender_id == sess.me.id && m.locked_notice.is_none()
                                    })
                                })
                        {
                            sess.ui.editing_message = Some((sess.selected_channel, last_own.id));
                            sess.ui.editing_draft = last_own.body.clone();
                        }

                        if char_count > MAX_PLAINTEXT_BODY_LEN * 3 / 4 {
                            ui.label(
                                RichText::new(format!("{char_count}/{MAX_PLAINTEXT_BODY_LEN}"))
                                    .size(10.5)
                                    .color(if over_limit { STATUS_DND } else { TEXT_MUTED }),
                            );
                        }

                        let has_att = sess.pending_attachment_for_active().is_some();
                        let can_send = !over_limit && (!sess.ui.draft.trim().is_empty() || has_att);

                        if send_via_enter && can_send {
                            send_active_message(sess);
                            edit_resp.request_focus();
                        }

                        if ui
                            .add_enabled(can_send, Button::new("Send").fill(ACCENT_BLURPLE))
                            .clicked()
                        {
                            send_active_message(sess);
                        }
                    });
                });
        });
}

fn spawn_async_pick_and_upload(sess: &ActiveSession, tid: u64) {
    let channel_id = sess.selected_channel;
    let sender_id = sess.me.id;
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);

    sess.rt_handle.spawn(async move {
        let Some(handle) = rfd::AsyncFileDialog::new().pick_file().await else {
            return;
        };
        let fname = handle.file_name();
        let path = handle.path().to_path_buf();
        let _ = tokio::task::spawn_blocking(move || {
            match std::fs::metadata(&path) {
                Ok(md) if md.len() > 0 && md.len() as usize <= MAX_ATTACHMENT_BYTES => {}
                Ok(_) => {
                    let _ = tx.send(BgOpResult::Error(
                        "Ukuran file harus antara 1 byte sampai 8 MiB.".into(),
                    ));
                    if let Ok(g) = wakeup.read()
                        && let Some(cb) = g.as_ref()
                    {
                        cb();
                    }
                    return;
                }
                Err(e) => {
                    let _ = tx.send(BgOpResult::Error(format!("Gagal mengakses file: {e}")));
                    if let Ok(g) = wakeup.read()
                        && let Some(cb) = g.as_ref()
                    {
                        cb();
                    }
                    return;
                }
            }
            match std::fs::read(&path) {
                Ok(bytes) => {
                    seal_and_send_upload_op(
                        channel_id, sender_id, tid, fname, &bytes, &tx, &wakeup,
                    );
                }
                Err(e) => {
                    let _ = tx.send(BgOpResult::Error(format!("Gagal baca file: {e}")));
                    if let Ok(g) = wakeup.read()
                        && let Some(cb) = g.as_ref()
                    {
                        cb();
                    }
                }
            }
        })
        .await;
    });
}

pub fn handle_drag_drop_files(sess: &mut ActiveSession, ui: &egui::Ui) {
    let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    if hovering {
        let rect = ui.max_rect();
        ui.painter()
            .rect_filled(rect, 0.0, Color32::from_black_alpha(140));
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "Drop file here to encrypt (ChaCha20-Poly1305) & upload with BLAKE3",
            egui::FontId::proportional(18.0),
            ACCENT_QUANTUM,
        );
    }
    let dropped = ui.ctx().input(|i| i.raw.dropped_files.clone());
    if let Some(first) = dropped.first() {
        upload_file_for_session(sess, first.path());
        if dropped.len() > 1 {
            let _ = sess.bg_tx.send(BgOpResult::Error(
                "Satu lampiran diunggah per pesan; sisanya diabaikan.".into(),
            ));
            sess.notify_wakeup();
        }
    }
}

use crate::ui::icons::{draw_plus_circle_icon, icon_button};
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_COMPOSER, BG_PRIMARY, BG_SECONDARY,
    STATUS_ONLINE, TEXT_MUTED, TEXT_PRIMARY,
};
use cescord_client_core::core::state::ActiveSession;
use cescord_client_core::core::{send_active_message, upload_file_for_session};
use cescord_proto::{ChannelInfo, ChannelKind, ControlClientFrame};
use egui::{Align, Button, Color32, Frame, Layout, Panel, RichText, Vec2};

pub fn render_composer(sess: &mut ActiveSession, ui: &mut egui::Ui, ch_info: Option<&ChannelInfo>) {
    Panel::bottom("chat_composer_dock")
        .frame(
            Frame::NONE
                .fill(BG_PRIMARY)
                .inner_margin(egui::Margin::symmetric(16, 8)),
        )
        .show(ui, |ui| {
            let now = std::time::Instant::now();
            sess.typing_users.retain(|(_, cid), (_, ts)| {
                *cid == sess.selected_channel && now.duration_since(*ts).as_secs_f32() < 4.5
            });
            if !sess.typing_users.is_empty() {
                let names: Vec<String> =
                    sess.typing_users.values().map(|(n, _)| n.clone()).collect();
                let t = ui.ctx().input(|i| i.time) as f32;
                let dots = ".".repeat(((t * 3.0) as usize % 3) + 1);
                ui.label(
                    RichText::new(format!("{} sedang mengetik{dots}", names.join(", ")))
                        .size(11.5)
                        .strong()
                        .color(TEXT_MUTED),
                );
            }

            if let Some(rid) = sess.reply_to {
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
                                    sess.reply_to = None;
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }

            if let Some(fname) = sess.pending_attachment_name.clone() {
                Frame::NONE
                    .fill(BG_SECONDARY)
                    .corner_radius(6.0)
                    .inner_margin(egui::Margin::symmetric(10, 4))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Encrypted attachment ready (BLAKE3): {fname}"
                                ))
                                .size(11.5)
                                .color(STATUS_ONLINE),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Remove").clicked() {
                                    sess.pending_attachment_name = None;
                                    sess.pending_attachment_ref = None;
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
                        if attach.clicked()
                            && let Some(path) = rfd::FileDialog::new().pick_file()
                        {
                            upload_file_for_session(sess, &path);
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

                        let enter_without_shift =
                            ui.input(|i| i.key_pressed(egui::Key::Enter) && !i.modifiers.shift);
                        let arrow_up_empty = sess.draft.is_empty()
                            && ui.input(|i| i.key_pressed(egui::Key::ArrowUp));

                        let edit_resp = ui.add(
                            egui::TextEdit::multiline(&mut sess.draft)
                                .hint_text(hint)
                                .desired_rows(1)
                                .frame(Frame::NONE)
                                .desired_width((ui.available_width() - 62.0).max(120.0)),
                        );

                        if edit_resp.changed()
                            && !sess.draft.is_empty()
                            && sess.last_typing_sent.elapsed().as_secs_f32() >= 2.8
                        {
                            sess.last_typing_sent = std::time::Instant::now();
                            sess.conn.send(ControlClientFrame::TypingStart {
                                channel_id: sess.selected_channel,
                            });
                        }

                        if arrow_up_empty
                            && let Some(last_own) =
                                sess.messages.get(&sess.selected_channel).and_then(|list| {
                                    list.iter().rev().find(|m| {
                                        m.sender_id == sess.me.id && m.locked_notice.is_none()
                                    })
                                })
                        {
                            sess.editing_message = Some((sess.selected_channel, last_own.id));
                            sess.editing_draft = last_own.body.clone();
                        }

                        if edit_resp.has_focus() && enter_without_shift {
                            while sess.draft.ends_with('\n') || sess.draft.ends_with('\r') {
                                sess.draft.pop();
                            }
                            if !sess.draft.trim().is_empty()
                                || sess.pending_attachment_ref.is_some()
                            {
                                send_active_message(sess);
                                edit_resp.request_focus();
                            }
                        }

                        if ui.add(Button::new("Send").fill(ACCENT_BLURPLE)).clicked()
                            && (!sess.draft.trim().is_empty()
                                || sess.pending_attachment_ref.is_some())
                        {
                            send_active_message(sess);
                        }
                    });
                });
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
    if let Some(file) = dropped.first() {
        upload_file_for_session(sess, file.path());
    }
}

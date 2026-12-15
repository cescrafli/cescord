use crate::ui::cache::UiCaches;
use crate::ui::icons::{
    draw_edit_icon, draw_pin_icon, draw_reply_icon, draw_trash_icon, icon_button,
};
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_FLOATING, BG_SECONDARY, STATUS_DND,
    STATUS_IDLE, TEXT_MUTED, TEXT_NORMAL, TEXT_PRIMARY,
};
use cescord_client_core::core::save_edited_message;
use cescord_client_core::core::state::{ActiveSession, DecryptedChatMessage};
use cescord_proto::{ControlClientFrame, ReactionKind};
use egui::{Button, Color32, Frame, Pos2, RichText, Sense, Stroke, Vec2};

pub fn render_message_row(
    sess: &mut ActiveSession,
    caches: &mut UiCaches,
    ui: &mut egui::Ui,
    ch_id: u64,
    msg: &DecryptedChatMessage,
    all_msgs: &[DecryptedChatMessage],
    grouped: bool,
) {
    let row_resp = Frame::NONE
        .inner_margin(egui::Margin::symmetric(16, if grouped { 2 } else { 6 }))
        .show(ui, |ui| {
            let row_rect = ui.max_rect();
            let row_hovered = ui.rect_contains_pointer(row_rect);
            if row_hovered {
                ui.painter().rect_filled(
                    row_rect.expand2(Vec2::new(0.0, 1.0)),
                    0.0,
                    Color32::from_rgb(46, 48, 53),
                );
            }

            if let Some(rid) = msg.reply_to {
                let target_preview = all_msgs
                    .iter()
                    .find(|m| m.id == rid)
                    .map(|m| {
                        format!(
                            "{}: {}",
                            m.sender_name,
                            m.body.chars().take(60).collect::<String>()
                        )
                    })
                    .unwrap_or_else(|| format!("Original message #{rid}"));
                ui.horizontal(|ui| {
                    let (spine_r, _) =
                        ui.allocate_exact_size(Vec2::new(44.0, 14.0), Sense::hover());
                    let s = Stroke::new(1.5, Color32::from_rgb(100, 105, 114));
                    let p = ui.painter();
                    let mid_x = spine_r.center().x + 4.0;
                    p.line_segment(
                        [
                            Pos2::new(mid_x, spine_r.bottom()),
                            Pos2::new(mid_x, spine_r.center().y),
                        ],
                        s,
                    );
                    p.line_segment(
                        [
                            Pos2::new(mid_x, spine_r.center().y),
                            Pos2::new(spine_r.right() - 2.0, spine_r.center().y),
                        ],
                        s,
                    );
                    ui.label(RichText::new(target_preview).size(11.5).color(TEXT_MUTED));
                });
            }

            ui.horizontal_top(|ui| {
                if grouped {
                    let (gr, _) = ui.allocate_exact_size(Vec2::new(50.0, 18.0), Sense::hover());
                    if row_hovered {
                        ui.painter().text(
                            gr.center(),
                            egui::Align2::CENTER_CENTER,
                            format_hhmm(msg.timestamp_unix_ms),
                            egui::FontId::proportional(10.5),
                            TEXT_MUTED,
                        );
                    }
                } else {
                    let (av_r, av_resp) =
                        ui.allocate_exact_size(Vec2::new(50.0, 40.0), Sense::click());
                    draw_duck_avatar_with_status(
                        ui.painter(),
                        Pos2::new(av_r.left() + 20.0, av_r.top() + 20.0),
                        18.0,
                        msg.sender_color,
                        0.0,
                        false,
                        msg.sender_id == 0,
                        None,
                    );
                    if av_resp.clicked() && msg.sender_id != 0 {
                        sess.selected_profile_popover = Some(msg.sender_id);
                    }
                }

                ui.vertical(|ui| {
                    if !grouped {
                        ui.horizontal(|ui| {
                            let name_resp = ui.add(
                                Button::new(
                                    RichText::new(&msg.sender_name).strong().size(14.5).color(
                                        if msg.sender_id == 0 {
                                            ACCENT_QUANTUM
                                        } else {
                                            ACCENT_DUCK_GOLD
                                        },
                                    ),
                                )
                                .frame(false),
                            );
                            if name_resp.clicked() && msg.sender_id != 0 {
                                sess.selected_profile_popover = Some(msg.sender_id);
                            }
                            if msg.sender_id == 0 {
                                Frame::NONE
                                    .fill(ACCENT_BLURPLE)
                                    .corner_radius(3.0)
                                    .inner_margin(egui::Margin::symmetric(4, 1))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new("SYSTEM")
                                                .size(9.5)
                                                .strong()
                                                .color(Color32::WHITE),
                                        );
                                    });
                            }
                            ui.label(
                                RichText::new(format_hhmm(msg.timestamp_unix_ms))
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                            if msg.pinned {
                                ui.label(
                                    RichText::new("PINNED").size(10.0).color(ACCENT_DUCK_GOLD),
                                );
                            }
                        });
                    }

                    if let Some(ref lock_err) = msg.locked_notice {
                        ui.label(
                            RichText::new(lock_err)
                                .italics()
                                .size(12.5)
                                .color(STATUS_IDLE),
                        );
                    } else if sess.editing_message == Some((ch_id, msg.id)) {
                        ui.horizontal(|ui| {
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut sess.editing_draft)
                                    .desired_width((ui.available_width() - 120.0).max(160.0)),
                            );
                            let enter =
                                resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if ui.small_button("Save").clicked() || enter {
                                let new_body = sess.editing_draft.clone();
                                save_edited_message(sess, ch_id, msg.id, new_body);
                                sess.editing_message = None;
                                sess.editing_draft.clear();
                            }
                            if ui.small_button("Cancel").clicked() {
                                sess.editing_message = None;
                                sess.editing_draft.clear();
                            }
                        });
                    } else if !msg.body.is_empty() {
                        let job = caches.markdown_job(msg.id, &msg.body, 14.5);
                        ui.horizontal_wrapped(|ui| {
                            ui.label((*job).clone());
                            if msg.edited_at_ms.is_some() {
                                ui.label(RichText::new("(edited)").size(10.5).color(TEXT_MUTED));
                            }
                        });
                    }

                    if let Some(ref att) = msg.attachment {
                        let hash = att.meta.hash;
                        if att.meta.mime.starts_with("image/") {
                            if let Some(tex) = caches.images.get(&hash) {
                                let sz = tex.resolution_vec2();
                                let scale = (320.0 / sz.x.max(1.0)).min(1.0);
                                ui.add_space(4.0);
                                ui.image((tex.id(), sz * scale));
                            } else if let std::collections::hash_map::Entry::Vacant(e) =
                                sess.requested_attachments.entry(hash)
                            {
                                e.insert(true);
                                sess.conn
                                    .send(ControlClientFrame::DownloadAttachment { hash });
                            }
                        }
                        ui.add_space(2.0);
                        Frame::NONE
                            .fill(BG_SECONDARY)
                            .corner_radius(6.0)
                            .inner_margin(8.0)
                            .stroke(Stroke::new(1.0, Color32::from_rgb(56, 58, 64)))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&att.meta.filename)
                                            .strong()
                                            .size(12.5)
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(format!("{} B (E2EE)", att.meta.size_bytes))
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    );
                                    if ui.small_button("Save").clicked() {
                                        if let Some((fname, data)) = sess.file_downloads.get(&hash)
                                        {
                                            if let Some(path) = rfd::FileDialog::new()
                                                .set_file_name(fname)
                                                .save_file()
                                            {
                                                let _ = std::fs::write(path, data);
                                            }
                                        } else {
                                            sess.pending_save_dialog_hash = Some(hash);
                                            sess.conn.send(
                                                ControlClientFrame::DownloadAttachment { hash },
                                            );
                                        }
                                    }
                                });
                            });
                    }

                    if !msg.reactions.is_empty() {
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            for rc in &msg.reactions {
                                let active = rc.users.contains(&sess.me.id);
                                let resp = ui.add(
                                    Button::new(
                                        RichText::new(format!(
                                            "{} {}",
                                            rc.kind.badge(),
                                            rc.users.len()
                                        ))
                                        .size(11.5)
                                        .color(if active { Color32::WHITE } else { TEXT_NORMAL }),
                                    )
                                    .corner_radius(6.0)
                                    .fill(if active {
                                        ACCENT_BLURPLE.linear_multiply(0.45)
                                    } else {
                                        BG_SECONDARY
                                    }),
                                );
                                if resp.clicked() {
                                    sess.conn.send(ControlClientFrame::ToggleReaction {
                                        channel_id: ch_id,
                                        message_id: msg.id,
                                        kind: rc.kind,
                                    });
                                }
                            }
                        });
                    }
                });
            });

            row_hovered
        });

    if row_resp.inner {
        let bar_pos = Pos2::new(
            (row_resp.response.rect.right() - 186.0).max(row_resp.response.rect.left() + 40.0),
            row_resp.response.rect.top() - 8.0,
        );
        egui::Area::new(ui.scope_id().with(("hover_bar", msg.id)))
            .order(egui::Order::Foreground)
            .fixed_pos(bar_pos)
            .show(ui.ctx(), |ui| {
                Frame::NONE
                    .fill(BG_FLOATING)
                    .corner_radius(6.0)
                    .inner_margin(egui::Margin::symmetric(4, 2))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(56, 58, 64)))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            if ui
                                .small_button("Quack")
                                .on_hover_text("Toggle Quack Reaction")
                                .clicked()
                            {
                                sess.conn.send(ControlClientFrame::ToggleReaction {
                                    channel_id: ch_id,
                                    message_id: msg.id,
                                    kind: ReactionKind::Kwek,
                                });
                            }
                            if icon_button(
                                ui,
                                Vec2::splat(22.0),
                                None,
                                "Reply",
                                draw_reply_icon,
                                TEXT_MUTED,
                                TEXT_PRIMARY,
                            )
                            .clicked()
                            {
                                sess.reply_to = Some(msg.id);
                            }
                            if icon_button(
                                ui,
                                Vec2::splat(22.0),
                                None,
                                if msg.pinned { "Unpin" } else { "Pin" },
                                draw_pin_icon,
                                if msg.pinned {
                                    ACCENT_DUCK_GOLD
                                } else {
                                    TEXT_MUTED
                                },
                                TEXT_PRIMARY,
                            )
                            .clicked()
                            {
                                sess.conn.send(ControlClientFrame::TogglePinMessage {
                                    channel_id: ch_id,
                                    message_id: msg.id,
                                });
                            }
                            if msg.sender_id == sess.me.id
                                && msg.locked_notice.is_none()
                                && icon_button(
                                    ui,
                                    Vec2::splat(22.0),
                                    None,
                                    "Edit",
                                    draw_edit_icon,
                                    TEXT_MUTED,
                                    TEXT_PRIMARY,
                                )
                                .clicked()
                            {
                                sess.editing_message = Some((ch_id, msg.id));
                                sess.editing_draft = msg.body.clone();
                            }
                            if (msg.sender_id == sess.me.id || sess.me.role.can_moderate_messages())
                                && msg.sender_id != 0
                                && icon_button(
                                    ui,
                                    Vec2::splat(22.0),
                                    None,
                                    "Delete",
                                    draw_trash_icon,
                                    TEXT_MUTED,
                                    STATUS_DND,
                                )
                                .clicked()
                            {
                                sess.conn.send(ControlClientFrame::DeleteMessage {
                                    channel_id: ch_id,
                                    message_id: msg.id,
                                });
                            }
                        });
                    });
            });
    }
}

fn format_hhmm(unix_ms: u64) -> String {
    let secs = (unix_ms / 1000) % 86_400;
    let hours = secs / 3_600;
    let mins = (secs % 3_600) / 60;
    format!("{hours:02}:{mins:02} UTC")
}

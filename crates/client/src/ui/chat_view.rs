use crate::core::controller::{
    save_edited_message, send_active_message, upload_file_for_session,
};
use crate::core::state::{ActiveSession, DecryptedChatMessage};
use crate::ui::icons::{
    draw_edit_icon, draw_hash_icon, draw_members_icon, draw_pin_icon, draw_plus_circle_icon,
    draw_reply_icon, draw_search_icon, draw_shield_icon, draw_trash_icon, icon_button,
};
use crate::ui::markdown::build_markdown_layout;
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_COMPOSER, BG_FLOATING,
    BG_MODIFIER_SELECTED, BG_PRIMARY, BG_SECONDARY, BORDER_HEADER, STATUS_DND, STATUS_IDLE,
    STATUS_ONLINE, TEXT_MUTED, TEXT_NORMAL, TEXT_PRIMARY,
};
use cescord_proto::{ChannelInfo, ChannelKind, ControlClientFrame, ReactionKind};
use egui::{
    Align, Button, CentralPanel, Color32, Frame, Layout, Panel, Pos2, RichText, ScrollArea, Sense,
    Stroke, Vec2,
};
use std::collections::HashMap;

const GROUP_WINDOW_MS: u64 = 5 * 60 * 1000;

pub(crate) fn render_chat_stage(
    sess: &mut ActiveSession,
    image_cache: &HashMap<[u8; 32], egui::TextureHandle>,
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
            Panel::top("chat_header")
                .exact_size(48.0)
                .frame(Frame::NONE.fill(BG_PRIMARY).inner_margin(egui::Margin::symmetric(14, 8)))
                .show(ui, |ui| {
                    ui.horizontal_centered(|ui| {
                        if let Some(ref ch) = ch_info {
                            if ch.kind == ChannelKind::DirectMessage {
                                let peer_name = ch
                                    .dm_participants
                                    .and_then(|(a, b)| {
                                        let pid = if a == sess.me.id { b } else { a };
                                        sess.users.iter().find(|u| u.id == pid)
                                    })
                                    .map(|u| u.display_name.clone())
                                    .unwrap_or_else(|| ch.name.clone());
                                ui.label(
                                    RichText::new(format!("@ {peer_name}"))
                                        .strong()
                                        .size(16.0)
                                        .color(TEXT_PRIMARY),
                                );
                            } else {
                                let (ir, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                                draw_hash_icon(ui.painter(), ir.center(), 8.0, TEXT_MUTED);
                                ui.label(RichText::new(&ch.name).strong().size(15.5).color(TEXT_PRIMARY));
                            }
                            if !ch.topic.is_empty() {
                                ui.separator();
                                ui.label(RichText::new(&ch.topic).size(12.5).color(TEXT_MUTED));
                            }
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            Frame::NONE
                                .fill(Color32::from_rgb(30, 31, 34))
                                .corner_radius(4.0)
                                .inner_margin(egui::Margin::symmetric(6, 3))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut sess.search_query)
                                                .hint_text("Search")
                                                .frame(Frame::NONE)
                                                .desired_width(120.0),
                                        );
                                        let (sr, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                        draw_search_icon(ui.painter(), sr.center(), 6.5, TEXT_MUTED);
                                    });
                                });

                            let has_conflicts = !sess.peer_trust.active_conflicts().is_empty();
                            let shield = icon_button(
                                ui,
                                Vec2::splat(28.0),
                                if sess.show_quantum_modal {
                                    Some(BG_MODIFIER_SELECTED)
                                } else {
                                    None
                                },
                                "Quantum Shield & True E2EE Inspector",
                                draw_shield_icon,
                                if has_conflicts { STATUS_IDLE } else { ACCENT_QUANTUM },
                                Color32::WHITE,
                            );
                            if shield.clicked() {
                                sess.show_quantum_modal = !sess.show_quantum_modal;
                            }

                            if ch_info
                                .as_ref()
                                .is_some_and(|c| c.kind != ChannelKind::DirectMessage)
                            {
                                let members = icon_button(
                                    ui,
                                    Vec2::splat(28.0),
                                    if sess.show_member_list {
                                        Some(BG_MODIFIER_SELECTED)
                                    } else {
                                        None
                                    },
                                    "Toggle Member List",
                                    draw_members_icon,
                                    if sess.show_member_list { TEXT_PRIMARY } else { TEXT_MUTED },
                                    TEXT_PRIMARY,
                                );
                                if members.clicked() {
                                    sess.show_member_list = !sess.show_member_list;
                                }
                            }

                            let pin_btn = icon_button(
                                ui,
                                Vec2::splat(28.0),
                                if sess.show_pinned_popover {
                                    Some(BG_MODIFIER_SELECTED)
                                } else {
                                    None
                                },
                                "Pinned Messages",
                                draw_pin_icon,
                                if sess.show_pinned_popover { TEXT_PRIMARY } else { TEXT_MUTED },
                                TEXT_PRIMARY,
                            );
                            if pin_btn.clicked() {
                                sess.show_pinned_popover = !sess.show_pinned_popover;
                            }
                        });
                    });
                });

            let (hdr_sep, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
            ui.painter().rect_filled(hdr_sep, 0.0, BORDER_HEADER);

            if let Some((msg, is_err)) = banner {
                Frame::NONE
                    .fill(if *is_err { STATUS_DND } else { STATUS_ONLINE }.linear_multiply(0.18))
                    .inner_margin(egui::Margin::symmetric(14, 6))
                    .show(ui, |ui| {
                        ui.colored_label(if *is_err { STATUS_DND } else { STATUS_ONLINE }, msg);
                    });
            }

            render_composer(sess, ui, ch_info.as_ref());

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
                .show(ui, |ui| {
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

                    if let Some(ref ch) = ch_info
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

                        render_message_row(sess, image_cache, ui, ch_id, msg, &msgs, is_grouped);
                    }
                    ui.add_space(12.0);
                });

            handle_drag_drop_files(sess, ui);
        });

    if sess.show_pinned_popover {
        let mut open = sess.show_pinned_popover;
        let ch_id = sess.selected_channel;
        let pinned: Vec<_> = sess
            .messages
            .get(&ch_id)
            .map(|list| list.iter().filter(|m| m.pinned).cloned().collect())
            .unwrap_or_default();
        egui::Window::new("Pinned Messages")
            .open(&mut open)
            .resizable(true)
            .default_width(380.0)
            .frame(Frame::NONE.fill(BG_FLOATING).corner_radius(8.0).inner_margin(12.0))
            .show(ui.ctx(), |ui| {
                if pinned.is_empty() {
                    ui.label(RichText::new("Belum ada pesan yang di-pin di channel ini.").color(TEXT_MUTED));
                } else {
                    ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        for pm in pinned {
                            Frame::NONE
                                .fill(BG_SECONDARY)
                                .corner_radius(6.0)
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&pm.sender_name).strong().color(ACCENT_DUCK_GOLD));
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui.small_button("Unpin").clicked() {
                                                sess.conn.send(ControlClientFrame::TogglePinMessage {
                                                    channel_id: ch_id,
                                                    message_id: pm.id,
                                                });
                                            }
                                        });
                                    });
                                    ui.label(build_markdown_layout(&pm.body, 13.0));
                                });
                            ui.add_space(6.0);
                        }
                    });
                }
            });
        sess.show_pinned_popover = open;
    }
}

fn render_message_row(
    sess: &mut ActiveSession,
    image_cache: &HashMap<[u8; 32], egui::TextureHandle>,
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
                    let (spine_r, _) = ui.allocate_exact_size(Vec2::new(44.0, 14.0), Sense::hover());
                    let s = Stroke::new(1.5, Color32::from_rgb(100, 105, 114));
                    let p = ui.painter();
                    let mid_x = spine_r.center().x + 4.0;
                    p.line_segment(
                        [Pos2::new(mid_x, spine_r.bottom()), Pos2::new(mid_x, spine_r.center().y)],
                        s,
                    );
                    p.line_segment(
                        [Pos2::new(mid_x, spine_r.center().y), Pos2::new(spine_r.right() - 2.0, spine_r.center().y)],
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
                                    RichText::new(&msg.sender_name)
                                        .strong()
                                        .size(14.5)
                                        .color(if msg.sender_id == 0 {
                                            ACCENT_QUANTUM
                                        } else {
                                            ACCENT_DUCK_GOLD
                                        }),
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
                                ui.label(RichText::new("PINNED").size(10.0).color(ACCENT_DUCK_GOLD));
                            }
                        });
                    }

                    if let Some(ref lock_err) = msg.locked_notice {
                        ui.label(RichText::new(lock_err).italics().size(12.5).color(STATUS_IDLE));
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
                        ui.horizontal_wrapped(|ui| {
                            ui.label(build_markdown_layout(&msg.body, 14.5));
                            if msg.edited_at_ms.is_some() {
                                ui.label(RichText::new("(edited)").size(10.5).color(TEXT_MUTED));
                            }
                        });
                    }

                    if let Some(ref att) = msg.attachment {
                        let hash = att.meta.hash;
                        if att.meta.mime.starts_with("image/") {
                            if let Some(tex) = image_cache.get(&hash) {
                                let sz = tex.resolution_vec2();
                                let scale = (320.0 / sz.x.max(1.0)).min(1.0);
                                ui.add_space(4.0);
                                ui.image((tex.id(), sz * scale));
                            } else if !sess.requested_attachments.contains_key(&hash) {
                                sess.requested_attachments.insert(hash, true);
                                sess.conn.send(ControlClientFrame::DownloadAttachment { hash });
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
                                        if let Some((fname, data)) = sess.file_downloads.get(&hash) {
                                            if let Some(path) =
                                                rfd::FileDialog::new().set_file_name(fname).save_file()
                                            {
                                                let _ = std::fs::write(path, data);
                                            }
                                        } else {
                                            sess.pending_save_dialog_hash = Some(hash);
                                            sess.conn
                                                .send(ControlClientFrame::DownloadAttachment { hash });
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
                                        RichText::new(format!("{} {}", rc.kind.badge(), rc.users.len()))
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
                                if msg.pinned { ACCENT_DUCK_GOLD } else { TEXT_MUTED },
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

fn render_composer(sess: &mut ActiveSession, ui: &mut egui::Ui, ch_info: Option<&ChannelInfo>) {
    Panel::bottom("chat_composer_dock")
        .frame(Frame::NONE.fill(BG_PRIMARY).inner_margin(egui::Margin::symmetric(16, 8)))
        .show(ui, |ui| {
            let now = std::time::Instant::now();
            sess.typing_users
                .retain(|(_, cid), (_, ts)| *cid == sess.selected_channel && now.duration_since(*ts).as_secs_f32() < 4.5);
            if !sess.typing_users.is_empty() {
                let names: Vec<String> = sess.typing_users.values().map(|(n, _)| n.clone()).collect();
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
                                RichText::new(format!("Encrypted attachment ready (BLAKE3): {fname}"))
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
                                    format!("Message #{} (E2EE • Enter send, Shift+Enter newline)", c.name)
                                }
                            })
                            .unwrap_or_else(|| "Message...".into());

                        let enter_without_shift =
                            ui.input(|i| i.key_pressed(egui::Key::Enter) && !i.modifiers.shift);
                        let arrow_up_empty =
                            sess.draft.is_empty() && ui.input(|i| i.key_pressed(egui::Key::ArrowUp));

                        let edit_resp = ui.add(
                            egui::TextEdit::multiline(&mut sess.draft)
                                .hint_text(hint)
                                .desired_rows(1)
                                .frame(Frame::NONE)
                                .desired_width((ui.available_width() - 62.0).max(120.0)),
                        );

                        if edit_resp.changed() && !sess.draft.is_empty()
                            && sess.last_typing_sent.elapsed().as_secs_f32() >= 2.8
                        {
                            sess.last_typing_sent = std::time::Instant::now();
                            sess.conn.send(ControlClientFrame::TypingStart {
                                channel_id: sess.selected_channel,
                            });
                        }

                        if arrow_up_empty
                            && let Some(last_own) = sess
                                .messages
                                .get(&sess.selected_channel)
                                .and_then(|list| {
                                    list.iter()
                                        .rev()
                                        .find(|m| m.sender_id == sess.me.id && m.locked_notice.is_none())
                                })
                        {
                            sess.editing_message = Some((sess.selected_channel, last_own.id));
                            sess.editing_draft = last_own.body.clone();
                        }

                        if edit_resp.has_focus() && enter_without_shift {
                            while sess.draft.ends_with('\n') || sess.draft.ends_with('\r') {
                                sess.draft.pop();
                            }
                            if !sess.draft.trim().is_empty() || sess.pending_attachment_ref.is_some()
                            {
                                send_active_message(sess);
                                edit_resp.request_focus();
                            }
                        }

                        if ui.add(Button::new("Send").fill(ACCENT_BLURPLE)).clicked()
                            && (!sess.draft.trim().is_empty() || sess.pending_attachment_ref.is_some())
                        {
                            send_active_message(sess);
                        }
                    });
                });
        });
}

fn handle_drag_drop_files(sess: &mut ActiveSession, ui: &egui::Ui) {
    let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    if hovering {
        let rect = ui.max_rect();
        ui.painter().rect_filled(rect, 0.0, Color32::from_black_alpha(140));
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

fn format_hhmm(unix_ms: u64) -> String {
    let secs = (unix_ms / 1000) % 86_400;
    let hours = secs / 3_600;
    let mins = (secs % 3_600) / 60;
    format!("{hours:02}:{mins:02} UTC")
}

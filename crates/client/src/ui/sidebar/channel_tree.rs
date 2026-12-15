use crate::ui::icons::{
    draw_chevron_icon, draw_hash_icon, draw_headphone_icon, draw_mic_icon, draw_speaker_icon,
    draw_trash_icon,
};
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    BG_MODIFIER_HOVER, BG_MODIFIER_SELECTED, STATUS_DND, STATUS_ONLINE, TEXT_CHANNEL, TEXT_MUTED,
    TEXT_PRIMARY,
};
use cescord_client_core::core::state::ActiveSession;
use cescord_client_core::core::{join_voice_channel, switch_text_or_dm_channel};
use cescord_proto::{ChannelKind, ControlClientFrame};
use egui::{Color32, Pos2, Rect, Sense, Vec2};
use std::collections::BTreeMap;

pub fn render_guild_channels(sess: &mut ActiveSession, ui: &mut egui::Ui, guild_id: u64) {
    let mut grouped: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for ch in sess
        .channels
        .iter()
        .filter(|c| c.guild_id == guild_id && c.kind != ChannelKind::DirectMessage)
    {
        grouped
            .entry(ch.category.clone())
            .or_default()
            .push(ch.clone());
    }

    for (cat_name, ch_list) in grouped {
        let collapsed = sess.collapsed_categories.contains(&cat_name);

        let (cat_rect, cat_resp) = ui.allocate_exact_size(Vec2::new(232.0, 24.0), Sense::click());
        if ui.is_rect_visible(cat_rect) {
            let col = if cat_resp.hovered() {
                TEXT_PRIMARY
            } else {
                TEXT_MUTED
            };
            draw_chevron_icon(
                ui.painter(),
                Pos2::new(cat_rect.left() + 12.0, cat_rect.center().y),
                4.5,
                col,
                !collapsed,
            );
            ui.painter().text(
                Pos2::new(cat_rect.left() + 22.0, cat_rect.center().y),
                egui::Align2::LEFT_CENTER,
                cat_name.to_uppercase(),
                egui::FontId::proportional(11.0),
                col,
            );
        }
        if cat_resp.clicked() {
            if collapsed {
                sess.collapsed_categories.remove(&cat_name);
            } else {
                sess.collapsed_categories.insert(cat_name.clone());
            }
            continue;
        }
        if collapsed {
            continue;
        }

        for ch in ch_list {
            let is_voice = ch.kind == ChannelKind::WarungSuara;
            let active = if is_voice {
                sess.me.voice_channel == Some(ch.id) && sess.show_voice_stage
            } else {
                sess.selected_channel == ch.id && !sess.show_voice_stage
            };
            let unread = sess.unread_counts.get(&ch.id).copied().unwrap_or(0);

            let (row_rect, resp) = ui.allocate_exact_size(Vec2::new(224.0, 32.0), Sense::click());
            let row_rect = row_rect.translate(Vec2::new(8.0, 0.0));
            let hovered = resp.hovered() || ui.rect_contains_pointer(row_rect);

            if ui.is_rect_visible(row_rect) {
                let bg = if active {
                    BG_MODIFIER_SELECTED
                } else if hovered {
                    BG_MODIFIER_HOVER
                } else {
                    Color32::TRANSPARENT
                };
                if bg != Color32::TRANSPARENT {
                    ui.painter().rect_filled(row_rect, 5.0, bg);
                }

                if unread > 0 && !active {
                    ui.painter().circle_filled(
                        Pos2::new(row_rect.left() - 3.0, row_rect.center().y),
                        3.0,
                        TEXT_PRIMARY,
                    );
                }

                let icon_col = if active || unread > 0 || hovered {
                    TEXT_PRIMARY
                } else {
                    TEXT_CHANNEL
                };
                let icon_c = Pos2::new(row_rect.left() + 14.0, row_rect.center().y);
                if is_voice {
                    draw_speaker_icon(ui.painter(), icon_c, 7.0, icon_col);
                } else {
                    draw_hash_icon(ui.painter(), icon_c, 7.0, icon_col);
                }

                let label_col = if is_voice && sess.me.voice_channel == Some(ch.id) {
                    STATUS_ONLINE
                } else if active || unread > 0 || hovered {
                    TEXT_PRIMARY
                } else {
                    TEXT_MUTED
                };
                ui.painter().text(
                    Pos2::new(row_rect.left() + 28.0, row_rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    &ch.name,
                    egui::FontId::proportional(14.0),
                    label_col,
                );
            }

            if hovered && sess.me.role.can_manage_channels() {
                let del_rect = Rect::from_center_size(
                    Pos2::new(row_rect.right() - 14.0, row_rect.center().y),
                    Vec2::splat(20.0),
                );
                let del_resp = ui.interact(
                    del_rect,
                    ui.scope_id().with(("del_ch", ch.id)),
                    Sense::click(),
                );
                draw_trash_icon(
                    ui.painter(),
                    del_rect.center(),
                    5.5,
                    if del_resp.hovered() {
                        STATUS_DND
                    } else {
                        TEXT_MUTED
                    },
                );
                if del_resp.on_hover_text("Delete Channel").clicked() {
                    sess.conn
                        .send(ControlClientFrame::DeleteChannel { channel_id: ch.id });
                    continue;
                }
            }

            if resp.clicked() {
                if is_voice {
                    if sess.me.voice_channel != Some(ch.id) {
                        join_voice_channel(sess, ch.id);
                    } else {
                        sess.show_voice_stage = true;
                    }
                } else {
                    switch_text_or_dm_channel(sess, ch.id, false);
                }
            }

            if is_voice {
                let participants: Vec<_> = sess
                    .users
                    .iter()
                    .filter(|u| u.voice_channel == Some(ch.id))
                    .cloned()
                    .collect();
                for u in participants {
                    let speaking = if u.id == sess.me.id {
                        sess.voice.as_ref().is_some_and(|v| v.is_local_speaking())
                    } else {
                        sess.voice
                            .as_ref()
                            .is_some_and(|v| v.is_user_speaking(u.id))
                    };
                    let (u_rect, u_resp) =
                        ui.allocate_exact_size(Vec2::new(204.0, 26.0), Sense::click());
                    let u_rect = u_rect.translate(Vec2::new(26.0, 0.0));
                    if ui.is_rect_visible(u_rect) {
                        if u_resp.hovered() {
                            ui.painter().rect_filled(u_rect, 4.0, BG_MODIFIER_HOVER);
                        }
                        draw_duck_avatar_with_status(
                            ui.painter(),
                            Pos2::new(u_rect.left() + 14.0, u_rect.center().y),
                            9.5,
                            u.duck_color,
                            if speaking { 0.85 } else { 0.0 },
                            speaking,
                            false,
                            None,
                        );
                        ui.painter().text(
                            Pos2::new(u_rect.left() + 30.0, u_rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            &u.display_name,
                            egui::FontId::proportional(12.5),
                            if speaking { TEXT_PRIMARY } else { TEXT_MUTED },
                        );
                        if u.deafened {
                            draw_headphone_icon(
                                ui.painter(),
                                Pos2::new(u_rect.right() - 12.0, u_rect.center().y),
                                6.0,
                                TEXT_MUTED,
                                true,
                            );
                        } else if u.muted {
                            draw_mic_icon(
                                ui.painter(),
                                Pos2::new(u_rect.right() - 12.0, u_rect.center().y),
                                6.0,
                                TEXT_MUTED,
                                true,
                            );
                        }
                    }
                    if u_resp.clicked() {
                        sess.selected_profile_popover = Some(u.id);
                    }
                }
            }
        }
        ui.add_space(6.0);
    }
}

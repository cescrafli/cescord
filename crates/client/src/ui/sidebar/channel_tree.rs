use crate::ui::icons::{
    draw_chevron_icon, draw_hash_icon, draw_headphone_icon, draw_mic_icon, draw_speaker_icon,
    draw_trash_icon,
};
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    BG_MODIFIER_HOVER, BG_MODIFIER_SELECTED, STATUS_DND, STATUS_ONLINE, TEXT_CHANNEL, TEXT_MUTED,
    TEXT_PRIMARY, paint_clipped_text,
};
use cescord_client_core::core::state::ActiveSession;
use cescord_client_core::core::{join_voice_channel, switch_text_or_dm_channel};
use cescord_proto::{ChannelId, ChannelKind, UserId};
use egui::{Color32, Pos2, Rect, Sense, Vec2};
use std::collections::BTreeMap;

pub fn render_guild_channels(sess: &mut ActiveSession, ui: &mut egui::Ui, guild_id: u64) {
    let mut grouped: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, ch) in sess.channels.iter().enumerate() {
        if ch.guild_id == guild_id && ch.kind != ChannelKind::DirectMessage {
            grouped.entry(ch.category.clone()).or_default().push(idx);
        }
    }

    let mut action_switch: Option<(ChannelId, bool)> = None;
    let mut action_join_voice: Option<ChannelId> = None;
    let mut action_show_voice = false;
    let mut action_confirm_del: Option<(ChannelId, String)> = None;
    let mut action_profile: Option<UserId> = None;

    for (cat_name, ch_indices) in grouped {
        let collapsed = sess.ui.collapsed_categories.contains(&cat_name);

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
            let cat_clip = Rect::from_min_max(
                Pos2::new(cat_rect.left() + 20.0, cat_rect.top()),
                Pos2::new(cat_rect.right() - 4.0, cat_rect.bottom()),
            );
            paint_clipped_text(
                ui.painter(),
                cat_clip,
                Pos2::new(cat_rect.left() + 22.0, cat_rect.center().y),
                egui::Align2::LEFT_CENTER,
                &cat_name.to_uppercase(),
                egui::FontId::proportional(11.0),
                col,
            );
        }
        if cat_resp.clicked() {
            if collapsed {
                sess.ui.collapsed_categories.remove(&cat_name);
            } else {
                sess.ui.collapsed_categories.insert(cat_name);
            }
            continue;
        }
        if collapsed {
            continue;
        }

        for idx in ch_indices {
            let ch = &sess.channels[idx];
            let is_voice = ch.kind == ChannelKind::WarungSuara;
            let active = if is_voice {
                sess.me.voice_channel == Some(ch.id) && sess.ui.show_voice_stage
            } else {
                sess.selected_channel == ch.id && !sess.ui.show_voice_stage
            };
            let unread = sess.unread_counts.get(&ch.id).copied().unwrap_or(0);

            let (row_rect, resp) = ui.allocate_exact_size(Vec2::new(224.0, 32.0), Sense::click());
            let row_rect = row_rect.translate(Vec2::new(8.0, 0.0));
            let hovered = resp.hovered() || ui.rect_contains_pointer(row_rect);
            let can_del = hovered && sess.me.role.can_manage_channels();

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
                let right_reserve = if can_del { 28.0 } else { 8.0 };
                let text_clip = Rect::from_min_max(
                    Pos2::new(row_rect.left() + 26.0, row_rect.top()),
                    Pos2::new(row_rect.right() - right_reserve, row_rect.bottom()),
                );
                paint_clipped_text(
                    ui.painter(),
                    text_clip,
                    Pos2::new(row_rect.left() + 28.0, row_rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    &ch.name,
                    egui::FontId::proportional(14.0),
                    label_col,
                );
            }

            if can_del {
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
                    action_confirm_del = Some((ch.id, ch.name.clone()));
                    continue;
                }
            }

            if resp.clicked() {
                if is_voice {
                    if sess.me.voice_channel != Some(ch.id) {
                        action_join_voice = Some(ch.id);
                    } else {
                        action_show_voice = true;
                    }
                } else {
                    action_switch = Some((ch.id, false));
                }
            }

            if is_voice {
                for u in sess.users.iter().filter(|u| u.voice_channel == Some(ch.id)) {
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
                        let name_clip = Rect::from_min_max(
                            Pos2::new(u_rect.left() + 28.0, u_rect.top()),
                            Pos2::new(u_rect.right() - 24.0, u_rect.bottom()),
                        );
                        paint_clipped_text(
                            ui.painter(),
                            name_clip,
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
                        action_profile = Some(u.id);
                    }
                }
            }
        }
        ui.add_space(6.0);
    }

    if let Some((cid, is_dm)) = action_switch {
        switch_text_or_dm_channel(sess, cid, is_dm);
    }
    if let Some(cid) = action_join_voice {
        join_voice_channel(sess, cid);
    }
    if action_show_voice {
        sess.ui.show_voice_stage = true;
    }
    if let Some((del_id, del_name)) = action_confirm_del {
        sess.ui.confirm_delete_channel = Some((del_id, del_name));
    }
    if let Some(uid) = action_profile {
        sess.ui.selected_profile_popover = Some(uid);
    }
}

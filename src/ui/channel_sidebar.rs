use crate::protocol::{ChannelKind, ClientFrame, PresenceStatus, SoundEffect, VoicePayloadKind};
use crate::ui::icons::{
    draw_chevron_icon, draw_gear_icon, draw_hash_icon, draw_headphone_icon, draw_mic_icon,
    draw_music_note_icon, draw_phone_hangup_icon, draw_search_icon, draw_signal_bars,
    draw_speaker_icon, draw_trash_icon, icon_button,
};
use crate::ui::mascot::{draw_duck_avatar_with_status, draw_presence_dot};
use crate::ui::theme::{
    ACCENT_DUCK_GOLD, BG_DOCK, BG_FLOATING, BG_MODIFIER_HOVER, BG_MODIFIER_SELECTED, BG_SECONDARY,
    BORDER_HEADER, STATUS_DND, STATUS_ONLINE, TEXT_CHANNEL, TEXT_MUTED, TEXT_PRIMARY,
};
use crate::ui::{ActiveSession, SettingsTab, ViewMode};
use egui::{
    Align, Button, Color32, Frame, Layout, Panel, Pos2, Rect, RichText, ScrollArea, Sense, Vec2,
};
use std::collections::BTreeMap;

pub(crate) fn render_channel_sidebar(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    Panel::left("channel_sidebar")
        .exact_size(240.0)
        .resizable(false)
        .frame(Frame::NONE.fill(BG_SECONDARY))
        .show(ui, |ui| {
            // 1. Top 48px Context Header (Server Header or DM Search Trigger)
            Panel::top("sidebar_header")
                .exact_size(48.0)
                .frame(Frame::NONE.fill(BG_SECONDARY).inner_margin(egui::Margin::symmetric(12, 8)))
                .show(ui, |ui| {
                    match sess.view_mode {
                        ViewMode::Home => {
                            let resp = ui.add_sized(
                                [ui.available_width(), 28.0],
                                Button::new(
                                    RichText::new("Find or start a conversation")
                                        .size(12.5)
                                        .color(TEXT_MUTED),
                                )
                                .fill(Color32::from_rgb(30, 31, 34)),
                            );
                            if resp.clicked() {
                                sess.show_quick_switcher = true;
                            }
                        }
                        ViewMode::Guild(guild_id) => {
                            let guild_name = sess
                                .guilds
                                .iter()
                                .find(|g| g.id == guild_id)
                                .map(|g| g.name.clone())
                                .unwrap_or_else(|| sess.server_name.clone());
                            ui.horizontal_centered(|ui| {
                                ui.label(
                                    RichText::new(&guild_name)
                                        .strong()
                                        .size(15.0)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if sess.me.role.can_manage_channels()
                                        && ui
                                            .small_button("+")
                                            .on_hover_text("Create Channel")
                                            .clicked()
                                    {
                                        sess.show_create_channel = true;
                                    }
                                });
                            });
                        }
                    }
                });

            // Subtle header bottom hairline
            let (sep_r, _) = ui.allocate_exact_size(Vec2::new(240.0, 1.0), Sense::hover());
            ui.painter().rect_filled(sep_r, 0.0, BORDER_HEADER);

            // 2. Bottom 2-Tier Voice + User Dock (#232428)
            render_bottom_dock(sess, ui);

            // 3. Scrollable Channel List or Direct Messages List
            ScrollArea::vertical()
                .id_salt("sidebar_list_scroll")
                .show(ui, |ui| {
                    ui.add_space(6.0);
                    match sess.view_mode {
                        ViewMode::Home => render_dm_list(sess, ui),
                        ViewMode::Guild(guild_id) => render_guild_channels(sess, ui, guild_id),
                    }
                });
        });
}

fn render_dm_list(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.add_space(12.0);
        ui.label(
            RichText::new("DIRECT MESSAGES")
                .size(11.0)
                .strong()
                .color(TEXT_MUTED),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_space(8.0);
            let r = icon_button(
                ui,
                Vec2::splat(20.0),
                None,
                "Quick Switcher (Ctrl+K)",
                draw_search_icon,
                TEXT_MUTED,
                TEXT_PRIMARY,
            );
            if r.clicked() {
                sess.show_quick_switcher = true;
            }
        });
    });
    ui.add_space(4.0);

    // Existing DM channels
    let dm_channels: Vec<_> = sess
        .channels
        .iter()
        .filter(|c| c.kind == ChannelKind::DirectMessage)
        .cloned()
        .collect();

    for ch in &dm_channels {
        let peer_id = ch
            .dm_participants
            .map(|(a, b)| if a == sess.me.id { b } else { a })
            .unwrap_or(0);
        let peer = sess.users.iter().find(|u| u.id == peer_id).cloned();
        let peer_name = peer
            .as_ref()
            .map(|u| u.display_name.clone())
            .unwrap_or_else(|| ch.name.clone());
        let active = sess.selected_channel == ch.id && !sess.show_voice_stage;
        let unread = sess.unread_counts.get(&ch.id).copied().unwrap_or(0);

        let (row_rect, resp) = ui.allocate_exact_size(Vec2::new(224.0, 42.0), Sense::click());
        let row_rect = row_rect.translate(Vec2::new(8.0, 0.0));
        if ui.is_rect_visible(row_rect) {
            let bg = if active {
                BG_MODIFIER_SELECTED
            } else if resp.hovered() {
                BG_MODIFIER_HOVER
            } else {
                Color32::TRANSPARENT
            };
            if bg != Color32::TRANSPARENT {
                ui.painter().rect_filled(row_rect, 6.0, bg);
            }
            let av_center = Pos2::new(row_rect.left() + 20.0, row_rect.center().y);
            if let Some(ref u) = peer {
                draw_duck_avatar_with_status(
                    ui.painter(),
                    av_center,
                    14.0,
                    u.duck_color,
                    0.0,
                    false,
                    false,
                    Some((u.visible_presence(), BG_SECONDARY)),
                );
            }
            let text_col = if active || unread > 0 || resp.hovered() {
                TEXT_PRIMARY
            } else {
                TEXT_MUTED
            };
            ui.painter().text(
                Pos2::new(row_rect.left() + 42.0, row_rect.center().y - 6.0),
                egui::Align2::LEFT_CENTER,
                &peer_name,
                egui::FontId::proportional(13.5),
                text_col,
            );
            if let Some(ref u) = peer
                && !u.status_line.is_empty()
            {
                ui.painter().text(
                    Pos2::new(row_rect.left() + 42.0, row_rect.center().y + 8.0),
                    egui::Align2::LEFT_CENTER,
                    &u.status_line,
                    egui::FontId::proportional(11.0),
                    TEXT_MUTED,
                );
            }
            if unread > 0 {
                let badge_c = Pos2::new(row_rect.right() - 14.0, row_rect.center().y);
                ui.painter().circle_filled(badge_c, 8.0, STATUS_DND);
                ui.painter().text(
                    badge_c,
                    egui::Align2::CENTER_CENTER,
                    unread.min(99).to_string(),
                    egui::FontId::proportional(10.0),
                    Color32::WHITE,
                );
            }
        }
        if resp.clicked() {
            sess.selected_channel = ch.id;
            sess.show_voice_stage = false;
            sess.unread_counts.remove(&ch.id);
        }
    }

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.add_space(12.0);
        ui.label(
            RichText::new("START NEW DM")
                .size(11.0)
                .strong()
                .color(TEXT_MUTED),
        );
    });
    ui.add_space(4.0);

    let others: Vec<_> = sess
        .users
        .iter()
        .filter(|u| u.id != sess.me.id)
        .cloned()
        .collect();
    for u in others {
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            let resp = ui.add_sized(
                [218.0, 28.0],
                Button::new(format!("@ {}", u.display_name)).fill(Color32::TRANSPARENT),
            );
            if resp.clicked() {
                sess.conn.send(ClientFrame::OpenDm { peer_user_id: u.id });
            }
        });
    }
}

fn render_guild_channels(sess: &mut ActiveSession, ui: &mut egui::Ui, guild_id: u64) {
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

        // Collapsible category header
        let (cat_rect, cat_resp) = ui.allocate_exact_size(Vec2::new(232.0, 24.0), Sense::click());
        if ui.is_rect_visible(cat_rect) {
            let col = if cat_resp.hovered() { TEXT_PRIMARY } else { TEXT_MUTED };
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
            let hovered = resp.hovered()
                || ui.rect_contains_pointer(row_rect);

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

                // Unread left dot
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

            // Hover-only delete button for Owner/Moderator
            if hovered && sess.me.role.can_manage_channels() {
                let del_rect = Rect::from_center_size(
                    Pos2::new(row_rect.right() - 14.0, row_rect.center().y),
                    Vec2::splat(20.0),
                );
                let del_resp = ui.interact(del_rect, ui.scope_id().with(("del_ch", ch.id)), Sense::click());
                draw_trash_icon(
                    ui.painter(),
                    del_rect.center(),
                    5.5,
                    if del_resp.hovered() { STATUS_DND } else { TEXT_MUTED },
                );
                if del_resp.on_hover_text("Delete Channel").clicked() {
                    sess.conn.send(ClientFrame::DeleteChannel { channel_id: ch.id });
                    continue;
                }
            }

            if resp.clicked() {
                if is_voice {
                    if sess.me.voice_channel != Some(ch.id) {
                        sess.conn.send(ClientFrame::JoinVoice { channel_id: ch.id });
                    }
                    sess.show_voice_stage = true;
                } else {
                    sess.selected_channel = ch.id;
                    sess.show_voice_stage = false;
                    sess.unread_counts.remove(&ch.id);
                }
            }

            // Render participants inside Voice channel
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
                        sess.voice.as_ref().is_some_and(|v| v.is_user_speaking(u.id))
                    };
                    let (u_rect, u_resp) = ui.allocate_exact_size(Vec2::new(204.0, 26.0), Sense::click());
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

fn render_bottom_dock(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    Panel::bottom("user_voice_dock")
        .frame(Frame::NONE.fill(BG_DOCK))
        .show(ui, |ui| {
            // Tier 1: Voice Connected Status Strip
            if let Some(voice_ch_id) = sess.me.voice_channel {
                let ch_name = sess
                    .channels
                    .iter()
                    .find(|c| c.id == voice_ch_id)
                    .map(|c| c.name.clone())
                    .unwrap_or_else(|| "Voice".into());

                Frame::NONE
                    .fill(BG_DOCK)
                    .inner_margin(egui::Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (sig_r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                            draw_signal_bars(ui.painter(), sig_r.center(), 7.5, sess.latency_ms);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.label(
                                    RichText::new("Voice Connected")
                                        .strong()
                                        .size(12.5)
                                        .color(STATUS_ONLINE),
                                );
                                let clickable_name = ui.add(
                                    Button::new(
                                        RichText::new(format!("{ch_name} / {} ms", sess.latency_ms))
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    )
                                    .frame(false),
                                );
                                if clickable_name.clicked() {
                                    sess.show_voice_stage = !sess.show_voice_stage;
                                }
                            });

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let hangup = icon_button(
                                    ui,
                                    Vec2::splat(28.0),
                                    None,
                                    "Disconnect Voice",
                                    draw_phone_hangup_icon,
                                    TEXT_MUTED,
                                    STATUS_DND,
                                );
                                if hangup.clicked() {
                                    sess.conn.send(ClientFrame::LeaveVoice);
                                    sess.show_voice_stage = false;
                                }

                                let sb = icon_button(
                                    ui,
                                    Vec2::splat(28.0),
                                    if sess.show_soundboard_bar { Some(BG_MODIFIER_SELECTED) } else { None },
                                    "Soundboard",
                                    draw_music_note_icon,
                                    TEXT_MUTED,
                                    ACCENT_DUCK_GOLD,
                                );
                                if sb.clicked() {
                                    sess.show_soundboard_bar = !sess.show_soundboard_bar;
                                }
                            });
                        });

                        if sess.show_soundboard_bar {
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                for eff in SoundEffect::ALL {
                                    if ui.small_button(eff.label()).clicked() {
                                        if let Some(ref voice) = sess.voice {
                                            voice.play_local_soundboard(eff);
                                        }
                                        sess.conn.send_voice(VoicePayloadKind::Soundboard(eff));
                                    }
                                }
                            });
                        }
                    });

                let (hr, _) = ui.allocate_exact_size(Vec2::new(240.0, 1.0), Sense::hover());
                ui.painter().rect_filled(hr, 0.0, Color32::from_rgb(45, 47, 52));
            }

            // Tier 2: User Dock (54px)
            Frame::NONE
                .fill(BG_DOCK)
                .inner_margin(egui::Margin::symmetric(8, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        // Clickable profile area (opens Presence & Status picker)
                        let (prof_rect, prof_resp) =
                            ui.allocate_exact_size(Vec2::new(124.0, 38.0), Sense::click());
                        if ui.is_rect_visible(prof_rect) {
                            if prof_resp.hovered() {
                                ui.painter().rect_filled(prof_rect, 5.0, BG_MODIFIER_HOVER);
                            }
                            let talk = sess
                                .voice
                                .as_ref()
                                .map(|v| v.local_mic_level() * 6.0)
                                .unwrap_or(0.0);
                            let spk = sess.voice.as_ref().is_some_and(|v| v.is_local_speaking());
                            draw_duck_avatar_with_status(
                                ui.painter(),
                                Pos2::new(prof_rect.left() + 18.0, prof_rect.center().y),
                                15.0,
                                sess.me.duck_color,
                                talk,
                                spk,
                                false,
                                Some((sess.me.presence, BG_DOCK)),
                            );
                            ui.painter().text(
                                Pos2::new(prof_rect.left() + 40.0, prof_rect.center().y - 7.0),
                                egui::Align2::LEFT_CENTER,
                                &sess.me.display_name,
                                egui::FontId::proportional(13.0),
                                TEXT_PRIMARY,
                            );
                            let sub = if sess.me.status_line.is_empty() {
                                sess.me.presence.label()
                            } else {
                                sess.me.status_line.as_str()
                            };
                            ui.painter().text(
                                Pos2::new(prof_rect.left() + 40.0, prof_rect.center().y + 7.0),
                                egui::Align2::LEFT_CENTER,
                                sub,
                                egui::FontId::proportional(10.5),
                                TEXT_MUTED,
                            );
                        }
                        if prof_resp.clicked() {
                            sess.show_self_status_menu = !sess.show_self_status_menu;
                        }

                        // Right 3 Icon Controls: Mute, Deafen, Settings
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let gear = icon_button(
                                ui,
                                Vec2::splat(30.0),
                                None,
                                "User Settings",
                                draw_gear_icon,
                                TEXT_MUTED,
                                TEXT_PRIMARY,
                            );
                            if gear.clicked() {
                                sess.settings_tab = Some(SettingsTab::Account);
                            }

                            let deaf = icon_button(
                                ui,
                                Vec2::splat(30.0),
                                None,
                                if sess.me.deafened { "Undeafen (Ctrl+Shift+D)" } else { "Deafen (Ctrl+Shift+D)" },
                                |p, c, r, col| draw_headphone_icon(p, c, r, col, sess.me.deafened),
                                if sess.me.deafened { STATUS_DND } else { TEXT_MUTED },
                                TEXT_PRIMARY,
                            );
                            if deaf.clicked() {
                                let next_deaf = !sess.me.deafened;
                                if let Some(ref voice) = sess.voice {
                                    voice.set_deafened(next_deaf);
                                }
                                sess.conn.send(ClientFrame::SetVoiceFlags {
                                    muted: sess.me.muted,
                                    deafened: next_deaf,
                                });
                            }

                            let mute = icon_button(
                                ui,
                                Vec2::splat(30.0),
                                None,
                                if sess.me.muted { "Unmute (Ctrl+Shift+M)" } else { "Mute (Ctrl+Shift+M)" },
                                |p, c, r, col| draw_mic_icon(p, c, r, col, sess.me.muted),
                                if sess.me.muted { STATUS_DND } else { TEXT_MUTED },
                                TEXT_PRIMARY,
                            );
                            if mute.clicked() {
                                let next_mute = !sess.me.muted;
                                if let Some(ref voice) = sess.voice {
                                    voice.set_muted(next_mute);
                                }
                                sess.conn.send(ClientFrame::SetVoiceFlags {
                                    muted: next_mute,
                                    deafened: sess.me.deafened,
                                });
                            }
                        });
                    });
                });
        });

    // Self Presence Picker Popup
    if sess.show_self_status_menu {
        let mut open = sess.show_self_status_menu;
        egui::Window::new("Set Presence & Status")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .frame(Frame::NONE.fill(BG_FLOATING).corner_radius(8.0).inner_margin(12.0))
            .show(ui.ctx(), |ui| {
                ui.label(RichText::new("Online Status").size(11.5).strong().color(TEXT_MUTED));
                for st in PresenceStatus::ALL {
                    ui.horizontal(|ui| {
                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                        draw_presence_dot(ui.painter(), dr.center(), 5.5, st, BG_FLOATING);
                        if ui
                            .selectable_label(sess.me.presence == st, st.label())
                            .clicked()
                        {
                            sess.conn.send(ClientFrame::SetPresenceStatus { status: st });
                        }
                    });
                }
                ui.separator();
                ui.label(RichText::new("Custom Status").size(11.5).strong().color(TEXT_MUTED));
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut sess.status_draft);
                    if ui.button("Save").clicked() {
                        sess.conn.send(ClientFrame::UpdateStatus {
                            status_line: sess.status_draft.clone(),
                        });
                        sess.show_self_status_menu = false;
                    }
                });
            });
        sess.show_self_status_menu = open;
    }
}

use crate::ui::icons::{
    draw_gear_icon, draw_headphone_icon, draw_mic_icon, draw_music_note_icon,
    draw_phone_hangup_icon, draw_signal_bars, icon_button,
};
use crate::ui::mascot::{draw_duck_avatar_with_status, draw_presence_dot};
use crate::ui::theme::{
    ACCENT_DUCK_GOLD, BG_DOCK, BG_FLOATING, BG_MODIFIER_HOVER, BG_MODIFIER_SELECTED, STATUS_DND,
    STATUS_ONLINE, TEXT_MUTED, TEXT_PRIMARY, paint_clipped_text,
};
use cescord_client_core::core::leave_voice_channel;
use cescord_client_core::core::state::{ActiveSession, SettingsTab};
use cescord_proto::{ControlClientFrame, PresenceStatus, SoundEffect, VoicePayloadKind};
use egui::{Align, Button, Color32, Frame, Layout, Panel, Pos2, Rect, RichText, Sense, Vec2};

pub fn render_bottom_dock(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    let mut do_hangup = false;

    Panel::bottom("user_voice_dock")
        .frame(Frame::NONE.fill(BG_DOCK))
        .show(ui, |ui| {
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
                            let (sig_r, _) =
                                ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                            draw_signal_bars(ui.painter(), sig_r.center(), 7.5, sess.latency_ms);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.label(
                                    RichText::new("Voice E2EE Connected")
                                        .strong()
                                        .size(12.0)
                                        .color(STATUS_ONLINE),
                                );
                                let clickable_name = ui.add(
                                    Button::new(
                                        RichText::new(format!(
                                            "{ch_name} / {} ms",
                                            sess.latency_ms
                                        ))
                                        .size(11.0)
                                        .color(TEXT_MUTED),
                                    )
                                    .frame(false),
                                );
                                if clickable_name.clicked() {
                                    sess.ui.show_voice_stage = !sess.ui.show_voice_stage;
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
                                    do_hangup = true;
                                }

                                let sb = icon_button(
                                    ui,
                                    Vec2::splat(28.0),
                                    if sess.ui.show_soundboard_bar {
                                        Some(BG_MODIFIER_SELECTED)
                                    } else {
                                        None
                                    },
                                    "Soundboard",
                                    draw_music_note_icon,
                                    TEXT_MUTED,
                                    ACCENT_DUCK_GOLD,
                                );
                                if sb.clicked() {
                                    sess.ui.show_soundboard_bar = !sess.ui.show_soundboard_bar;
                                }
                            });
                        });

                        if sess.ui.show_soundboard_bar {
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                for eff in SoundEffect::ALL {
                                    if ui
                                        .add_enabled(
                                            !sess.me.muted,
                                            egui::Button::new(
                                                RichText::new(eff.label()).size(11.0),
                                            ),
                                        )
                                        .on_disabled_hover_text("Unmute to use soundboard")
                                        .clicked()
                                    {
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
                ui.painter()
                    .rect_filled(hr, 0.0, Color32::from_rgb(45, 47, 52));
            }

            Frame::NONE
                .fill(BG_DOCK)
                .inner_margin(egui::Margin::symmetric(8, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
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
                            let name_clip = Rect::from_min_max(
                                Pos2::new(prof_rect.left() + 38.0, prof_rect.top()),
                                Pos2::new(prof_rect.right() - 2.0, prof_rect.bottom()),
                            );
                            paint_clipped_text(
                                ui.painter(),
                                name_clip,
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
                            paint_clipped_text(
                                ui.painter(),
                                name_clip,
                                Pos2::new(prof_rect.left() + 40.0, prof_rect.center().y + 7.0),
                                egui::Align2::LEFT_CENTER,
                                sub,
                                egui::FontId::proportional(10.5),
                                TEXT_MUTED,
                            );
                        }
                        if prof_resp.clicked() {
                            sess.ui.show_self_status_menu = !sess.ui.show_self_status_menu;
                        }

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
                                sess.ui.settings_tab = Some(SettingsTab::Account);
                            }

                            let deaf = icon_button(
                                ui,
                                Vec2::splat(30.0),
                                None,
                                if sess.me.deafened {
                                    "Undeafen (Ctrl+Shift+D)"
                                } else {
                                    "Deafen (Ctrl+Shift+D)"
                                },
                                |p, c, r, col| draw_headphone_icon(p, c, r, col, sess.me.deafened),
                                if sess.me.deafened {
                                    STATUS_DND
                                } else {
                                    TEXT_MUTED
                                },
                                TEXT_PRIMARY,
                            );
                            if deaf.clicked() {
                                let next_deaf = !sess.me.deafened;
                                sess.me.deafened = next_deaf;
                                if let Some(ref voice) = sess.voice {
                                    voice.set_deafened(next_deaf);
                                }
                                sess.conn.send(ControlClientFrame::SetVoiceFlags {
                                    muted: sess.me.muted,
                                    deafened: next_deaf,
                                });
                            }

                            let mute = icon_button(
                                ui,
                                Vec2::splat(30.0),
                                None,
                                if sess.me.muted {
                                    "Unmute (Ctrl+Shift+M)"
                                } else {
                                    "Mute (Ctrl+Shift+M)"
                                },
                                |p, c, r, col| draw_mic_icon(p, c, r, col, sess.me.muted),
                                if sess.me.muted {
                                    STATUS_DND
                                } else {
                                    TEXT_MUTED
                                },
                                TEXT_PRIMARY,
                            );
                            if mute.clicked() {
                                let next_mute = !sess.me.muted;
                                sess.me.muted = next_mute;
                                if let Some(ref voice) = sess.voice {
                                    voice.set_muted(next_mute);
                                }
                                sess.conn.send(ControlClientFrame::SetVoiceFlags {
                                    muted: next_mute,
                                    deafened: sess.me.deafened,
                                });
                            }
                        });
                    });
                });
        });

    if do_hangup {
        leave_voice_channel(sess);
    }

    if sess.ui.show_self_status_menu {
        let mut open = sess.ui.show_self_status_menu;
        egui::Window::new("Set Presence & Status")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .frame(
                Frame::NONE
                    .fill(BG_FLOATING)
                    .corner_radius(8.0)
                    .inner_margin(12.0),
            )
            .show(ui.ctx(), |ui| {
                ui.label(
                    RichText::new("Online Status")
                        .size(11.5)
                        .strong()
                        .color(TEXT_MUTED),
                );
                for st in PresenceStatus::ALL {
                    ui.horizontal(|ui| {
                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                        draw_presence_dot(ui.painter(), dr.center(), 5.5, st, BG_FLOATING);
                        if ui
                            .selectable_label(sess.me.presence == st, st.label())
                            .clicked()
                        {
                            sess.conn
                                .send(ControlClientFrame::SetPresenceStatus { status: st });
                        }
                    });
                }
                ui.separator();
                ui.label(
                    RichText::new("Custom Status")
                        .size(11.5)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut sess.ui.status_draft);
                    if ui.button("Save").clicked() {
                        sess.conn.send(ControlClientFrame::UpdateStatus {
                            status_line: sess.ui.status_draft.clone(),
                        });
                        sess.ui.show_self_status_menu = false;
                    }
                });
            });
        sess.ui.show_self_status_menu = open;
    }
}

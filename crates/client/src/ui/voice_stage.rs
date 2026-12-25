use crate::ui::icons::{
    draw_headphone_icon, draw_mic_icon, draw_phone_hangup_icon, draw_shield_icon, draw_signal_bars,
    draw_speaker_icon, icon_button,
};
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_COMPOSER, BG_FLOATING, BG_SECONDARY, STATUS_DND,
    STATUS_ONLINE, TEXT_MUTED, TEXT_PRIMARY,
};
use cescord_client_core::core::leave_voice_channel;
use cescord_client_core::core::state::ActiveSession;
use cescord_proto::{ControlClientFrame, SoundEffect, VoicePayloadKind};
use egui::{
    Align, Button, CentralPanel, Color32, Frame, Layout, Panel, RichText, Sense, Stroke, Vec2,
};

pub(crate) fn render_voice_stage(
    sess: &mut ActiveSession,
    ui: &mut egui::Ui,
    banner: &mut Option<(String, bool)>,
) {
    let voice_ch_id = sess.me.voice_channel.unwrap_or(0);
    let ch_name = sess
        .channels
        .iter()
        .find(|c| c.id == voice_ch_id)
        .map(|c| c.name.as_str())
        .unwrap_or("Voice Channel")
        .to_string();

    CentralPanel::default_margins()
        .frame(Frame::NONE.fill(Color32::from_rgb(20, 21, 24)))
        .show(ui, |ui| {
            Panel::top("voice_stage_header")
                .exact_size(48.0)
                .frame(
                    Frame::NONE
                        .fill(Color32::from_rgb(20, 21, 24))
                        .inner_margin(egui::Margin::symmetric(16, 8)),
                )
                .show(ui, |ui| {
                    ui.horizontal_centered(|ui| {
                        let (sr, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                        draw_speaker_icon(ui.painter(), sr.center(), 8.0, STATUS_ONLINE);
                        ui.label(
                            RichText::new(&ch_name)
                                .strong()
                                .size(16.0)
                                .color(TEXT_PRIMARY),
                        );

                        let (sh, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                        draw_shield_icon(ui.painter(), sh.center(), 6.5, ACCENT_QUANTUM);
                        let ep = sess.e2ee.keyring.active_epoch(voice_ch_id);
                        ui.label(
                            RichText::new(format!("True E2EE Voice Epoch #{ep} (Blind UDP Relay)"))
                                .size(11.5)
                                .color(ACCENT_QUANTUM),
                        );

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Back to Text Chat").clicked() {
                                sess.ui.show_voice_stage = false;
                            }
                            let (sig, _) =
                                ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                            draw_signal_bars(ui.painter(), sig.center(), 7.5, sess.latency_ms);
                            ui.label(
                                RichText::new(format!("{} ms", sess.latency_ms))
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                            );
                        });
                    });
                });

            crate::ui::chat::render_security_and_status_banners(sess, ui, banner);

            let mut do_hangup = false;
            Panel::bottom("voice_stage_controls")
                .frame(
                    Frame::NONE
                        .fill(Color32::from_rgb(20, 21, 24))
                        .inner_margin(egui::Margin::symmetric(16, 14)),
                )
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        Frame::NONE
                            .fill(BG_FLOATING)
                            .corner_radius(28.0)
                            .inner_margin(egui::Margin::symmetric(18, 10))
                            .stroke(Stroke::new(1.0, Color32::from_rgb(52, 54, 62)))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 12.0;

                                    let mute = icon_button(
                                        ui,
                                        Vec2::splat(42.0),
                                        Some(if sess.me.muted {
                                            STATUS_DND
                                        } else {
                                            BG_COMPOSER
                                        }),
                                        if sess.me.muted { "Unmute" } else { "Mute" },
                                        |p, c, r, col| draw_mic_icon(p, c, r, col, sess.me.muted),
                                        Color32::WHITE,
                                        Color32::WHITE,
                                    );
                                    if mute.clicked() {
                                        let next = !sess.me.muted;
                                        sess.me.muted = next;
                                        if let Some(ref voice) = sess.voice {
                                            voice.set_muted(next);
                                        }
                                        sess.conn.send(ControlClientFrame::SetVoiceFlags {
                                            muted: next,
                                            deafened: sess.me.deafened,
                                        });
                                    }

                                    let deaf = icon_button(
                                        ui,
                                        Vec2::splat(42.0),
                                        Some(if sess.me.deafened {
                                            STATUS_DND
                                        } else {
                                            BG_COMPOSER
                                        }),
                                        if sess.me.deafened {
                                            "Undeafen"
                                        } else {
                                            "Deafen"
                                        },
                                        |p, c, r, col| {
                                            draw_headphone_icon(p, c, r, col, sess.me.deafened)
                                        },
                                        Color32::WHITE,
                                        Color32::WHITE,
                                    );
                                    if deaf.clicked() {
                                        let next = !sess.me.deafened;
                                        sess.me.deafened = next;
                                        if let Some(ref voice) = sess.voice {
                                            voice.set_deafened(next);
                                        }
                                        sess.conn.send(ControlClientFrame::SetVoiceFlags {
                                            muted: sess.me.muted,
                                            deafened: next,
                                        });
                                    }

                                    for eff in SoundEffect::ALL {
                                        if ui
                                            .add_enabled(
                                                !sess.me.muted,
                                                Button::new(eff.label())
                                                    .min_size(Vec2::new(92.0, 34.0))
                                                    .fill(BG_SECONDARY)
                                                    .corner_radius(17.0),
                                            )
                                            .on_disabled_hover_text(
                                                "Unmute to play soundboard in the room",
                                            )
                                            .clicked()
                                        {
                                            if let Some(ref voice) = sess.voice {
                                                voice.play_local_soundboard(eff);
                                            }
                                            sess.conn.send_voice(VoicePayloadKind::Soundboard(eff));
                                        }
                                    }

                                    let hangup = icon_button(
                                        ui,
                                        Vec2::splat(42.0),
                                        Some(STATUS_DND),
                                        "Disconnect",
                                        draw_phone_hangup_icon,
                                        Color32::WHITE,
                                        Color32::WHITE,
                                    );
                                    if hangup.clicked() {
                                        do_hangup = true;
                                    }
                                });
                            });
                    });
                });

            if do_hangup {
                leave_voice_channel(sess);
                return;
            }

            let has_participants = sess
                .users
                .iter()
                .any(|u| u.voice_channel == Some(voice_ch_id));

            ui.centered_and_justified(|ui| {
                if !has_participants {
                    ui.label(RichText::new("Waiting for voice connection...").color(TEXT_MUTED));
                    return;
                }
                ui.horizontal_wrapped(|ui| {
                    ui.add_space(24.0);
                    for u in sess
                        .users
                        .iter()
                        .filter(|u| u.voice_channel == Some(voice_ch_id))
                    {
                        let is_me = u.id == sess.me.id;
                        let speaking = if is_me {
                            sess.voice.as_ref().is_some_and(|v| v.is_local_speaking())
                        } else {
                            sess.voice
                                .as_ref()
                                .is_some_and(|v| v.is_user_speaking(u.id))
                        };
                        let talk = if is_me {
                            sess.voice
                                .as_ref()
                                .map(|v| v.local_mic_level() * 6.0)
                                .unwrap_or(0.0)
                        } else if speaking {
                            0.85
                        } else {
                            0.0
                        };

                        let card_bg = Color32::from_rgb(
                            (u.duck_color[0] as f32 * 0.20) as u8 + 22,
                            (u.duck_color[1] as f32 * 0.20) as u8 + 24,
                            (u.duck_color[2] as f32 * 0.20) as u8 + 28,
                        );

                        Frame::NONE
                            .fill(card_bg)
                            .corner_radius(12.0)
                            .inner_margin(16.0)
                            .stroke(Stroke::new(
                                if speaking { 2.5 } else { 1.0 },
                                if speaking {
                                    STATUS_ONLINE
                                } else {
                                    Color32::from_rgb(50, 52, 58)
                                },
                            ))
                            .show(ui, |ui| {
                                ui.set_min_size(Vec2::new(220.0, 170.0));
                                ui.vertical_centered(|ui| {
                                    ui.add_space(16.0);
                                    let (ar, _) =
                                        ui.allocate_exact_size(Vec2::splat(84.0), Sense::hover());
                                    draw_duck_avatar_with_status(
                                        ui.painter(),
                                        ar.center(),
                                        34.0,
                                        u.duck_color,
                                        talk,
                                        speaking,
                                        false,
                                        None,
                                    );
                                    ui.add_space(12.0);
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&u.display_name)
                                                .strong()
                                                .size(15.0)
                                                .color(TEXT_PRIMARY),
                                        );
                                        if u.deafened {
                                            let (dr, _) = ui.allocate_exact_size(
                                                Vec2::splat(18.0),
                                                Sense::hover(),
                                            );
                                            draw_headphone_icon(
                                                ui.painter(),
                                                dr.center(),
                                                7.0,
                                                STATUS_DND,
                                                true,
                                            );
                                        } else if u.muted {
                                            let (mr, _) = ui.allocate_exact_size(
                                                Vec2::splat(18.0),
                                                Sense::hover(),
                                            );
                                            draw_mic_icon(
                                                ui.painter(),
                                                mr.center(),
                                                7.0,
                                                STATUS_DND,
                                                true,
                                            );
                                        }
                                    });
                                    ui.label(
                                        RichText::new(u.role.label())
                                            .size(11.0)
                                            .color(ACCENT_DUCK_GOLD),
                                    );
                                });
                            });
                        ui.add_space(12.0);
                    }
                });
            });
        });
}

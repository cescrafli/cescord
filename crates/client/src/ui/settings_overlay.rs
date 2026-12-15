use crate::ui::icons::{draw_window_close, icon_button};
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_DOCK, BG_MODIFIER_HOVER,
    BG_MODIFIER_SELECTED, BG_PRIMARY, BG_SECONDARY, BG_TERTIARY, STATUS_DND, STATUS_IDLE,
    STATUS_ONLINE, TEXT_MUTED, TEXT_PRIMARY,
};
use cescord_client_core::audio::{VoiceEngine, list_audio_devices};
use cescord_client_core::core::ensure_channel_epoch;
use cescord_client_core::core::state::{ActiveSession, SettingsTab};
use cescord_crypto::identity::{format_fingerprint_hex, format_fingerprint_short};
use cescord_proto::ControlClientFrame;
use egui::{
    Align, Button, Color32, Frame, Layout, Panel, Rect, RichText, ScrollArea, Sense, Stroke, Vec2,
};

pub(crate) fn render_settings_overlay(
    sess: &mut ActiveSession,
    ui: &mut egui::Ui,
    ram_mb: f64,
    fps: f32,
) -> bool {
    let Some(mut active_tab) = sess.settings_tab else {
        return false;
    };
    let mut want_logout = false;
    let mut want_close = ui.input(|i| i.key_pressed(egui::Key::Escape));

    Panel::left("settings_nav_panel")
        .exact_size(240.0)
        .resizable(false)
        .frame(
            Frame::NONE
                .fill(BG_SECONDARY)
                .inner_margin(egui::Margin::symmetric(14, 32)),
        )
        .show(ui, |ui| {
            ui.label(
                RichText::new("USER SETTINGS")
                    .size(11.0)
                    .strong()
                    .color(TEXT_MUTED),
            );
            ui.add_space(6.0);

            for (tab, label) in [
                (SettingsTab::Account, "My Account"),
                (SettingsTab::VoiceAudio, "Voice & Audio"),
                (SettingsTab::QuantumSecurity, "Quantum Shield & Stats"),
            ] {
                let selected = active_tab == tab;
                let resp = ui.add_sized(
                    [ui.available_width(), 32.0],
                    Button::new(RichText::new(label).size(14.0).color(if selected {
                        TEXT_PRIMARY
                    } else {
                        TEXT_MUTED
                    }))
                    .fill(if selected {
                        BG_MODIFIER_SELECTED
                    } else {
                        Color32::TRANSPARENT
                    }),
                );
                if resp.clicked() {
                    active_tab = tab;
                }
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);
            if ui
                .add_sized(
                    [ui.available_width(), 32.0],
                    Button::new(RichText::new("Log Out (Forget Session)").color(STATUS_DND))
                        .fill(Color32::TRANSPARENT),
                )
                .clicked()
            {
                want_logout = true;
            }
        });

    egui::CentralPanel::default_margins()
        .frame(
            Frame::NONE
                .fill(BG_PRIMARY)
                .inner_margin(egui::Margin::symmetric(36, 32)),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(match active_tab {
                        SettingsTab::Account => "My Account",
                        SettingsTab::VoiceAudio => "Voice & Audio",
                        SettingsTab::QuantumSecurity => "Quantum Shield & Performance",
                    })
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let close = icon_button(
                        ui,
                        Vec2::splat(34.0),
                        Some(BG_MODIFIER_HOVER),
                        "Close (ESC)",
                        draw_window_close,
                        TEXT_MUTED,
                        TEXT_PRIMARY,
                    );
                    if close.clicked() {
                        want_close = true;
                    }
                });
            });
            ui.add_space(14.0);

            ScrollArea::vertical().show(ui, |ui| match active_tab {
                SettingsTab::Account => render_account_tab(sess, ui),
                SettingsTab::VoiceAudio => render_audio_tab(sess, ui),
                SettingsTab::QuantumSecurity => render_quantum_tab(sess, ui, ram_mb, fps),
            });
        });

    sess.settings_tab = if want_close { None } else { Some(active_tab) };
    want_logout
}

fn render_account_tab(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    Frame::NONE
        .fill(BG_DOCK)
        .corner_radius(10.0)
        .inner_margin(18.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (ar, _) = ui.allocate_exact_size(Vec2::splat(68.0), Sense::hover());
                draw_duck_avatar_with_status(
                    ui.painter(),
                    ar.center(),
                    28.0,
                    sess.me.duck_color,
                    0.0,
                    false,
                    true,
                    Some((sess.me.presence, BG_DOCK)),
                );
                ui.add_space(12.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(&sess.me.display_name)
                            .size(20.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!("@{} • {}", sess.me.username, sess.me.role.label()))
                            .size(13.0)
                            .color(ACCENT_DUCK_GOLD),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Connected to {} ({})",
                            sess.server_name, sess.server_addr
                        ))
                        .size(12.0)
                        .color(TEXT_MUTED),
                    );
                });
            });
            ui.add_space(14.0);
            ui.separator();
            ui.add_space(10.0);
            ui.label(
                RichText::new("CUSTOM STATUS")
                    .size(11.0)
                    .strong()
                    .color(TEXT_MUTED),
            );
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut sess.status_draft).desired_width(280.0));
                if ui
                    .add(Button::new("Save Status").fill(ACCENT_BLURPLE))
                    .clicked()
                {
                    sess.conn.send(ControlClientFrame::UpdateStatus {
                        status_line: sess.status_draft.clone(),
                    });
                }
            });
        });
}

fn render_audio_tab(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    if sess.audio_inputs_cache.is_empty() && sess.audio_outputs_cache.is_empty() {
        let (ins, outs) = list_audio_devices();
        sess.audio_inputs_cache = ins;
        sess.audio_outputs_cache = outs;
    }

    Frame::NONE
        .fill(BG_DOCK)
        .corner_radius(10.0)
        .inner_margin(18.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("AUDIO DEVICES (WASAPI)")
                        .size(12.0)
                        .strong()
                        .color(TEXT_MUTED),
                );
                if ui.small_button("Refresh Devices").clicked() {
                    let (ins, outs) = list_audio_devices();
                    sess.audio_inputs_cache = ins;
                    sess.audio_outputs_cache = outs;
                }
            });
            ui.add_space(8.0);

            let mut dev_changed = false;
            ui.horizontal(|ui| {
                ui.label("Input (Microphone):");
                let cur = sess
                    .selected_input_device
                    .clone()
                    .unwrap_or_else(|| "System Default".into());
                egui::ComboBox::from_id_salt("mic_dev_combo")
                    .selected_text(cur)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                sess.selected_input_device.is_none(),
                                "System Default",
                            )
                            .clicked()
                        {
                            sess.selected_input_device = None;
                            dev_changed = true;
                        }
                        for name in &sess.audio_inputs_cache {
                            if ui
                                .selectable_label(
                                    sess.selected_input_device.as_deref() == Some(name),
                                    name,
                                )
                                .clicked()
                            {
                                sess.selected_input_device = Some(name.clone());
                                dev_changed = true;
                            }
                        }
                    });
            });

            ui.horizontal(|ui| {
                ui.label("Output (Speaker):   ");
                let cur = sess
                    .selected_output_device
                    .clone()
                    .unwrap_or_else(|| "System Default".into());
                egui::ComboBox::from_id_salt("spk_dev_combo")
                    .selected_text(cur)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                sess.selected_output_device.is_none(),
                                "System Default",
                            )
                            .clicked()
                        {
                            sess.selected_output_device = None;
                            dev_changed = true;
                        }
                        for name in &sess.audio_outputs_cache {
                            if ui
                                .selectable_label(
                                    sess.selected_output_device.as_deref() == Some(name),
                                    name,
                                )
                                .clicked()
                            {
                                sess.selected_output_device = Some(name.clone());
                                dev_changed = true;
                            }
                        }
                    });
            });

            if dev_changed {
                let engine = VoiceEngine::start_with_devices(
                    sess.conn.voice_tx.clone(),
                    sess.selected_input_device.as_deref(),
                    sess.selected_output_device.as_deref(),
                );
                engine.set_muted(sess.me.muted);
                engine.set_deafened(sess.me.deafened);
                engine.set_mic_gain(sess.mic_gain);
                engine.set_vad_threshold(sess.vad_threshold);
                engine.set_push_to_talk(sess.push_to_talk);
                engine.set_mic_test(sess.mic_test_active);
                sess.voice = Some(engine);
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);

            ui.label(
                RichText::new("MIC TEST & VOICE ACTIVITY")
                    .size(12.0)
                    .strong()
                    .color(TEXT_MUTED),
            );
            ui.horizontal(|ui| {
                let label = if sess.mic_test_active {
                    "Stop Mic Test"
                } else {
                    "Let's Check (Mic Loopback)"
                };
                if ui
                    .add(Button::new(label).fill(if sess.mic_test_active {
                        STATUS_DND
                    } else {
                        ACCENT_BLURPLE
                    }))
                    .clicked()
                {
                    sess.mic_test_active = !sess.mic_test_active;
                    if let Some(ref voice) = sess.voice {
                        voice.set_mic_test(sess.mic_test_active);
                    }
                }
                let level = sess
                    .voice
                    .as_ref()
                    .map(|v| v.local_mic_level())
                    .unwrap_or(0.0);
                let (bar_r, _) = ui.allocate_exact_size(Vec2::new(280.0, 14.0), Sense::hover());
                ui.painter().rect_filled(bar_r, 4.0, BG_TERTIARY);
                let fill_w = (level * 5.0).clamp(0.0, 1.0) * bar_r.width();
                let active_col = if level >= sess.vad_threshold {
                    STATUS_ONLINE
                } else {
                    STATUS_IDLE
                };
                ui.painter().rect_filled(
                    Rect::from_min_size(bar_r.min, Vec2::new(fill_w, bar_r.height())),
                    4.0,
                    active_col,
                );
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Mic Gain:");
                if ui
                    .add(egui::Slider::new(&mut sess.mic_gain, 0.3..=2.5))
                    .changed()
                    && let Some(ref voice) = sess.voice
                {
                    voice.set_mic_gain(sess.mic_gain);
                }
            });
            ui.horizontal(|ui| {
                ui.label("VAD Sensitivity:");
                if ui
                    .add(egui::Slider::new(&mut sess.vad_threshold, 0.002..=0.10))
                    .changed()
                    && let Some(ref voice) = sess.voice
                {
                    voice.set_vad_threshold(sess.vad_threshold);
                }
            });
            if ui
                .checkbox(
                    &mut sess.push_to_talk,
                    "Enable Push-to-Talk (Hold V key while talking)",
                )
                .changed()
                && let Some(ref voice) = sess.voice
            {
                voice.set_push_to_talk(sess.push_to_talk);
            }
        });
}

fn render_quantum_tab(sess: &mut ActiveSession, ui: &mut egui::Ui, ram_mb: f64, fps: f32) {
    let short_fp = format_fingerprint_short(&sess.conn.server_fingerprint);
    let hex_fp = format_fingerprint_hex(&sess.conn.server_fingerprint);
    let my_fp = format_fingerprint_short(&sess.user_identity.fingerprint());
    let group_epoch = sess.keyring.active_epoch(sess.selected_channel);

    Frame::NONE
        .fill(BG_DOCK)
        .corner_radius(10.0)
        .inner_margin(18.0)
        .stroke(Stroke::new(1.0, ACCENT_QUANTUM.linear_multiply(0.4)))
        .show(ui, |ui| {
            ui.label(
                RichText::new("TRUE E2EE + HYBRID CLASSICAL + POST-QUANTUM CRYPTOGRAPHY")
                    .size(13.0)
                    .strong()
                    .color(ACCENT_QUANTUM),
            );
            ui.add_space(8.0);
            ui.label("Key Exchange (KEM)   : X25519 + NIST FIPS 203 ML-KEM-768 (Transport & Group Wrap)");
            ui.label("Signatures & Auth     : Ed25519 + NIST FIPS 204 ML-DSA-65 (Transcript-Bound AuthProof)");
            ui.label("E2EE Text & Voice     : Per-Channel Epoch Key + Sender KDF (ChaCha20-Poly1305)");
            ui.label("Dual-Level TOFU       : Server Pinning + Per-User Bundle Pinning + Password Key Vault");
            ui.add_space(10.0);
            ui.label(RichText::new(format!("My User TOFU FP      : {my_fp}")).strong());
            ui.label(RichText::new(format!("Server TOFU FP       : {short_fp}")).strong());
            ui.label(RichText::new(hex_fp).monospace().size(11.0).color(TEXT_MUTED));
            ui.add_space(10.0);
            ui.label(format!("Transport Ratchet Epoch : #{}", sess.rekey_epoch));
            ui.label(format!("Channel Group Epoch     : #{group_epoch}"));
            ui.horizontal(|ui| {
                if ui.add(Button::new("Rotate Transport Keys").fill(ACCENT_BLURPLE)).clicked() {
                    sess.conn.send(ControlClientFrame::RekeyNotice);
                }
                if ui.add(Button::new("Rotate Group E2EE Epoch").fill(ACCENT_BLURPLE)).clicked() {
                    ensure_channel_epoch(sess, sess.selected_channel, true);
                }
            });

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(8.0);
            ui.label(RichText::new("HONEST REAL-TIME TELEMETRY").size(12.0).strong().color(ACCENT_DUCK_GOLD));
            ui.label(format!("Windows Process Working Set : {:.1} MB", ram_mb));
            ui.label(format!("UI Frame Rate               : {:.0} FPS", fps));
            ui.label(format!("Server TCP Round-Trip Ping  : {} ms", sess.latency_ms));
        });
}

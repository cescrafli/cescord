use crate::ui::icons::{draw_window_close, icon_button};
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_DOCK, BG_MODIFIER_HOVER,
    BG_MODIFIER_SELECTED, BG_PRIMARY, BG_SECONDARY, BG_TERTIARY, STATUS_DND, STATUS_IDLE,
    STATUS_ONLINE, TEXT_MUTED, TEXT_PRIMARY,
};
use cescord_client_core::core::state::{ActiveSession, SettingsTab};
use cescord_client_core::core::{
    apply_voice_devices, ensure_channel_epoch, purge_local_epoch_cache_now,
    rotate_my_signed_prekey_now, set_mic_test_enabled, set_strict_ephemeral_fs_mode,
};
use cescord_crypto::identity::{format_fingerprint_hex, format_fingerprint_short};
use cescord_proto::{ControlClientFrame, Role};
use egui::{
    Align, Button, Color32, Frame, Layout, Panel, Rect, RichText, ScrollArea, Sense, Stroke, Vec2,
};

pub(crate) fn render_settings_overlay(
    sess: &mut ActiveSession,
    ui: &mut egui::Ui,
    ram_mb: f64,
    fps: f32,
    hosted_info: Option<&(String, u16, bool)>,
    banner: &mut Option<(String, bool)>,
) -> bool {
    let Some(mut active_tab) = sess.ui.settings_tab else {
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
            ui.add_space(10.0);
            if let Some((msg, is_err)) = banner.clone() {
                let col = if is_err { STATUS_DND } else { STATUS_ONLINE };
                Frame::NONE
                    .fill(col.linear_multiply(0.18))
                    .corner_radius(6.0)
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.colored_label(col, msg);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Dismiss").clicked() {
                                    *banner = None;
                                }
                            });
                        });
                    });
                ui.add_space(10.0);
            }

            ScrollArea::vertical().show(ui, |ui| match active_tab {
                SettingsTab::Account => render_account_tab(sess, ui, hosted_info),
                SettingsTab::VoiceAudio => render_audio_tab(sess, ui),
                SettingsTab::QuantumSecurity => {
                    render_quantum_tab(sess, ui, ram_mb, fps, hosted_info)
                }
            });
        });

    if want_close {
        sess.ui.clear_backup_export_pw();
    }
    sess.ui.settings_tab = if want_close { None } else { Some(active_tab) };
    want_logout
}

fn render_account_tab(
    sess: &mut ActiveSession,
    ui: &mut egui::Ui,
    hosted_info: Option<&(String, u16, bool)>,
) {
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
                    if let Some((tcp_bind, udp_port, allow_lan)) = hosted_info {
                        let scope_label = if *allow_lan { "LAN" } else { "Localhost" };
                        ui.label(
                            RichText::new(format!(
                                "Local Host ({scope_label}): TCP {tcp_bind} | UDP {udp_port}"
                            ))
                            .size(11.5)
                            .color(ACCENT_QUANTUM),
                        );
                    }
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
                ui.add(egui::TextEdit::singleline(&mut sess.ui.status_draft).desired_width(280.0));
                if ui
                    .add(Button::new("Save Status").fill(ACCENT_BLURPLE))
                    .clicked()
                {
                    sess.conn.send(ControlClientFrame::UpdateStatus {
                        status_line: sess.ui.status_draft.clone(),
                    });
                }
            });

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(10.0);
            ui.label(
                RichText::new("ENCRYPTED IDENTITY BACKUP (.CESCORD-ID)")
                    .size(11.0)
                    .strong()
                    .color(ACCENT_QUANTUM),
            );
            ui.label(
                RichText::new(
                    "Export your identity and active signed prekey encrypted with Argon2id to move this account to another PC.",
                )
                .size(11.5)
                .color(TEXT_MUTED),
            );
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut sess.ui.backup_export_pw)
                        .password(true)
                        .hint_text("Account password")
                        .desired_width(220.0),
                );
                let can_export = !sess.ui.backup_export_pw.is_empty() && sess.trust_store.is_some();
                if ui
                    .add_enabled(
                        can_export,
                        Button::new("Export Encrypted Identity Backup (.cescord-id)")
                            .fill(ACCENT_BLURPLE),
                    )
                    .clicked()
                    && let Some(ref st) = sess.trust_store
                {
                    let pw = sess.ui.take_backup_export_pw_zeroizing();
                    let store = std::sync::Arc::clone(st);
                    let addr = sess.server_addr.clone();
                    let fp = sess.conn.server_fingerprint;
                    let uname = sess.me.username.clone();
                    let tx = sess.bg_tx.clone();
                    let wakeup = std::sync::Arc::clone(&sess.wakeup);
                    sess.rt_handle.spawn(async move {
                        let export_uname = uname.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            store.export_identity_backup_from_store(
                                &addr,
                                Some(&fp),
                                &export_uname,
                                &pw,
                            )
                        })
                        .await
                        .map_err(|e| format!("Backup export worker error: {e}"))
                        .and_then(|r| r);

                        let blob = match res {
                            Ok(b) => b,
                            Err(e) => {
                                let _ = tx
                                    .send_worker_async(cescord_client_core::core::BgOpResult::Error(e))
                                    .await;
                                cescord_client_core::notify_wakeup_slot(&wakeup);
                                return;
                            }
                        };
                        if let Some(handle) = rfd::AsyncFileDialog::new()
                            .add_filter("CesCord Identity Backup", &["cescord-id"])
                            .set_file_name(format!("{uname}.cescord-id"))
                            .save_file()
                            .await
                        {
                            match handle.write(blob.as_slice()).await {
                                Ok(()) => {
                                    let _ = tx
                                        .send_worker_async(
                                            cescord_client_core::core::BgOpResult::Notice(format!(
                                            "Encrypted identity backup saved to {}",
                                            handle.path().display()
                                        )),
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    let _ = tx
                                        .send_worker_async(
                                            cescord_client_core::core::BgOpResult::Error(format!(
                                                "Failed to save backup file: {e}"
                                            )),
                                        )
                                        .await;
                                }
                            }
                            cescord_client_core::notify_wakeup_slot(&wakeup);
                        }
                    });
                }
            });

            if sess.me.role == Role::Owner {
                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);
                ui.label(
                    RichText::new("SERVER INVITE CODE (128-BIT)")
                        .size(11.0)
                        .strong()
                        .color(ACCENT_QUANTUM),
                );
                ui.horizontal(|ui| {
                    if let Some(ref code) = sess.moderation.invite_code {
                        ui.label(RichText::new(code).monospace().strong().color(TEXT_PRIMARY));
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(code.clone());
                        }
                    } else if ui
                        .add(Button::new("Load Invite Code").fill(ACCENT_BLURPLE))
                        .clicked()
                    {
                        sess.conn.send(ControlClientFrame::GetInviteCode);
                    }
                    if ui.small_button("Rotate Invite Code").clicked() {
                        sess.conn.send(ControlClientFrame::RotateInviteCode);
                    }
                });
            }

            if sess.can_moderate() {
                ui.add_space(12.0);
                ui.label(
                    RichText::new(if sess.me.role == Role::Owner {
                        "BANNED USERS MANAGEMENT"
                    } else {
                        "BANNED USERS (READ-ONLY)"
                    })
                    .size(11.0)
                    .strong()
                    .color(TEXT_MUTED),
                );
                if sess.moderation.banned_users.is_empty() {
                    ui.label(
                        RichText::new("No banned accounts.")
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                } else {
                    let mut unban_uid = None;
                    for b in &sess.moderation.banned_users {
                        ui.horizontal(|ui| {
                            ui.label(format!(
                                "@{} ({}) - {}",
                                b.username, b.display_name, b.reason
                            ));
                            if sess.me.role == Role::Owner && ui.small_button("Unban").clicked() {
                                unban_uid = Some(b.user_id);
                            }
                        });
                    }
                    if let Some(uid) = unban_uid {
                        sess.conn
                            .send(ControlClientFrame::UnbanUser { user_id: uid });
                    }
                }
            }
        });
}

fn render_audio_tab(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    if !sess.audio_devices_probed && !sess.audio_devices_loading {
        sess.request_audio_devices_refresh();
    }

    Frame::NONE
        .fill(BG_DOCK)
        .corner_radius(10.0)
        .inner_margin(18.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("AUDIO DEVICES (CPAL)")
                        .size(12.0)
                        .strong()
                        .color(TEXT_MUTED),
                );
                if sess.audio_devices_loading {
                    ui.spinner();
                } else if ui.small_button("Refresh Devices").clicked() {
                    sess.request_audio_devices_refresh();
                }
            });
            if let Some(ref v) = sess.voice {
                let is_err =
                    !v.has_input_stream() || !v.has_output_stream() || v.has_stream_error();
                let color = if is_err { STATUS_DND } else { STATUS_ONLINE };
                ui.label(RichText::new(&v.status_message).size(11.5).color(color));
                if let Some(err) = v.last_stream_error() {
                    ui.label(RichText::new(err).size(11.5).color(STATUS_DND));
                }
            }
            ui.add_space(8.0);

            let mut dev_changed = false;
            let mut next_input = sess.selected_input_device.clone();
            let mut next_output = sess.selected_output_device.clone();

            ui.horizontal(|ui| {
                ui.label("Input (Microphone):");
                let cur = sess
                    .selected_input_device
                    .as_deref()
                    .unwrap_or("System Default");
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
                            next_input = None;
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
                                next_input = Some(name.clone());
                                dev_changed = true;
                            }
                        }
                    });
            });

            ui.horizontal(|ui| {
                ui.label("Output (Speaker):   ");
                let cur = sess
                    .selected_output_device
                    .as_deref()
                    .unwrap_or("System Default");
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
                            next_output = None;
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
                                next_output = Some(name.clone());
                                dev_changed = true;
                            }
                        }
                    });
            });

            if dev_changed {
                apply_voice_devices(sess, next_input, next_output);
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
                    let next = !sess.mic_test_active;
                    set_mic_test_enabled(sess, next);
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

fn render_quantum_tab(
    sess: &mut ActiveSession,
    ui: &mut egui::Ui,
    ram_mb: f64,
    fps: f32,
    hosted_info: Option<&(String, u16, bool)>,
) {
    let short_fp = format_fingerprint_short(&sess.conn.server_fingerprint);
    let hex_fp = format_fingerprint_hex(&sess.conn.server_fingerprint);
    let my_fp = format_fingerprint_short(&sess.user_identity.fingerprint());
    let group_epoch = sess.e2ee.keyring.active_epoch(sess.selected_channel);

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
            ui.label(
                "Key Exchange (KEM)   : X25519 + NIST FIPS 203 ML-KEM-768 via Rotating SignedPrekey",
            );
            ui.label(
                "Signatures & Auth     : Ed25519 + NIST FIPS 204 ML-DSA-65 (Auth, Epoch & EditRev Bind v9)",
            );
            ui.label(
                "E2EE Text & Voice     : True RAM FS Ratchet + 128B Padding (ChaCha20-Poly1305)",
            );
            ui.label(
                "Dual-Level TOFU       : Server & Peer Bundles + DPAPI Prekey Ring & Dual-Mode FS",
            );
            if let Some((tcp_bind, udp_port, allow_lan)) = hosted_info {
                let scope_label = if *allow_lan { "LAN" } else { "Localhost" };
                ui.label(format!(
                    "Hosted Server ({scope_label}) : TCP {tcp_bind} | UDP {udp_port}"
                ));
            }
            ui.add_space(10.0);
            ui.label(RichText::new(format!("My User TOFU FP      : {my_fp}")).strong());
            ui.label(RichText::new(format!("Server TOFU FP       : {short_fp}")).strong());
            ui.label(RichText::new(hex_fp).monospace().size(11.0).color(TEXT_MUTED));
            ui.add_space(10.0);
            let active_pk_id = sess
                .e2ee
                .active_prekey
                .as_ref()
                .map(|p| format!("#{}", p.prekey_id))
                .unwrap_or_else(|| "-".into());
            ui.label(format!(
                "Signed Prekey Status    : {active_pk_id} ({} grace key active)",
                sess.e2ee.prekey_grace_count
            ));
            ui.label(format!("Transport Ratchet Epoch : #{}", sess.rekey_epoch));
            ui.label(format!("Channel Group Epoch     : #{group_epoch}"));
            let mut strict_fs = sess.e2ee.strict_ephemeral_fs;
            if ui
                .checkbox(
                    &mut strict_fs,
                    "Strict Ephemeral FS Mode (No Disk Epoch Cache)",
                )
                .changed()
            {
                set_strict_ephemeral_fs_mode(sess, strict_fs);
            }
            ui.horizontal(|ui| {
                if ui
                    .add(Button::new("Rotate Transport Keys").fill(ACCENT_BLURPLE))
                    .clicked()
                {
                    sess.conn.send(ControlClientFrame::RekeyNotice);
                }
                if ui
                    .add(Button::new("Rotate Group E2EE Epoch").fill(ACCENT_BLURPLE))
                    .clicked()
                {
                    ensure_channel_epoch(sess, sess.selected_channel, true);
                }
                if ui
                    .add(Button::new("Rotate Signed Prekey").fill(ACCENT_BLURPLE))
                    .clicked()
                {
                    rotate_my_signed_prekey_now(sess);
                }
                if ui
                    .add(Button::new("Purge Local Epoch Cache").fill(STATUS_DND))
                    .clicked()
                {
                    purge_local_epoch_cache_now(sess);
                }
            });

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(8.0);
            ui.label(
                RichText::new("HONEST REAL-TIME TELEMETRY")
                    .size(12.0)
                    .strong()
                    .color(ACCENT_DUCK_GOLD),
            );
            ui.label(format!("Process Memory (RSS / WS)  : {:.1} MB", ram_mb));
            ui.label(format!("UI Frame Rate              : {:.0} FPS", fps));
            ui.label(format!(
                "Server TCP Round-Trip Ping : {} ms",
                sess.latency_ms
            ));
        });
}

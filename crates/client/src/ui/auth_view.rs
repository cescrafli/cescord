use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_QUANTUM, BG_COMPOSER, BG_PRIMARY, BG_SECONDARY, BG_TERTIARY, STATUS_DND,
    STATUS_ONLINE, TEXT_MUTED, TEXT_PRIMARY,
};
use cescord_client_core::core::state::{AppController, AuthTab, SessionMode};
use cescord_crypto::identity::format_fingerprint_short;
use egui::{Align, Button, CentralPanel, Color32, Frame, Layout, RichText, Sense, Stroke, Vec2};

pub(crate) fn render_auth_screen(
    ctrl: &mut AppController,
    ui: &mut egui::Ui,
    ram_mb: f64,
    fps: f32,
) {
    CentralPanel::default_margins()
        .frame(Frame::NONE.fill(BG_TERTIARY))
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(22.0);
                let (logo_rect, logo_resp) =
                    ui.allocate_exact_size(Vec2::splat(88.0), Sense::hover());
                let connecting = matches!(ctrl.session, SessionMode::Connecting(_));
                let bob = if connecting || logo_resp.hovered() {
                    let t = ui.ctx().input(|i| i.time) as f32;
                    ((t * 2.5).sin() * 0.5 + 0.5) * 0.35
                } else {
                    0.0
                };
                draw_duck_avatar_with_status(
                    ui.painter(),
                    logo_rect.center(),
                    34.0,
                    ctrl.duck_color_rgb,
                    bob,
                    false,
                    true,
                    None,
                );

                ui.label(
                    RichText::new("Welcome to CesCord")
                        .size(24.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new(
                        "100% Pure Rust • True E2EE Group Keys • Hybrid Post-Quantum Security",
                    )
                    .size(12.5)
                    .color(ACCENT_QUANTUM),
                );
                ui.add_space(14.0);

                Frame::NONE
                    .fill(BG_PRIMARY)
                    .corner_radius(10.0)
                    .inner_margin(20.0)
                    .stroke(Stroke::new(1.0, Color32::from_rgb(56, 58, 64)))
                    .show(ui, |ui| {
                        ui.set_max_width(440.0);

                        if let Some((msg, is_err)) = ctrl.banner_message.clone() {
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
                                                ctrl.banner_message = None;
                                                ctrl.next_reconnect_at = None;
                                            }
                                        });
                                    });
                                });
                            ui.add_space(8.0);
                        }

                        let mut cancel_tofu = false;
                        let mut trust_new_key = false;
                        if let Some(ref conflict) = ctrl.tofu_conflict {
                            Frame::NONE
                                .fill(STATUS_DND.linear_multiply(0.22))
                                .corner_radius(8.0)
                                .inner_margin(10.0)
                                .stroke(Stroke::new(1.5, STATUS_DND))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new("SECURITY WARNING (TOFU MISMATCH)")
                                            .strong()
                                            .color(STATUS_DND),
                                    );
                                    ui.label(format!(
                                        "Server Ed25519 + ML-DSA-65 identity for {} changed!\nExpected: {}\nReceived: {}",
                                        conflict.addr,
                                        format_fingerprint_short(&conflict.expected),
                                        format_fingerprint_short(&conflict.received)
                                    ));
                                    ui.horizontal(|ui| {
                                        if ui.button("Cancel").clicked() {
                                            cancel_tofu = true;
                                        }
                                        if ui.button("Trust New Key").clicked() {
                                            trust_new_key = true;
                                        }
                                    });
                                });
                            ui.add_space(8.0);
                        }
                        if cancel_tofu {
                            ctrl.tofu_conflict = None;
                            ctrl.pending_auth = None;
                        } else if trust_new_key
                            && let Some(conflict) = ctrl.tofu_conflict.take()
                        {
                            ctrl.begin_connect(conflict.pending_auth, true);
                        }

                        if let Some((ref saved, _)) = ctrl.saved_session {
                            let uname = saved.username.clone();
                            let saddr = saved.server_addr.clone();
                            Frame::NONE
                                .fill(BG_SECONDARY)
                                .corner_radius(8.0)
                                .inner_margin(10.0)
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            ui.label(
                                                RichText::new(format!("Saved Session: @{uname}"))
                                                    .strong(),
                                            );
                                            ui.label(
                                                RichText::new(saddr)
                                                    .size(11.0)
                                                    .color(TEXT_MUTED),
                                            );
                                        });
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui
                                                .add(
                                                    Button::new("Quick Resume")
                                                        .fill(STATUS_ONLINE),
                                                )
                                                .clicked()
                                            {
                                                ctrl.quick_resume_saved_session(true);
                                            }
                                        });
                                    });
                                });
                            ui.add_space(10.0);
                        }

                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut ctrl.auth_tab,
                                AuthTab::Register,
                                "Create Account",
                            );
                            ui.selectable_value(&mut ctrl.auth_tab, AuthTab::Login, "Log In");
                        });
                        ui.separator();

                        ui.label(
                            RichText::new("SERVER ADDRESS (IP:PORT)")
                                .size(11.0)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut ctrl.server_addr_input)
                                .desired_width(f32::INFINITY),
                        );

                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("USERNAME")
                                .size(11.0)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut ctrl.username_input)
                                .desired_width(f32::INFINITY),
                        );

                        if ctrl.auth_tab == AuthTab::Register {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new("DISPLAY NAME")
                                    .size(11.0)
                                    .strong()
                                    .color(TEXT_MUTED),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut ctrl.display_name_input)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("DUCK COLOR:")
                                        .size(11.0)
                                        .strong()
                                        .color(TEXT_MUTED),
                                );
                                for (name, col) in [
                                    ("Gold", [245, 195, 65]),
                                    ("Quantum", [61, 214, 208]),
                                    ("Berry", [242, 105, 145]),
                                    ("Mint", [95, 205, 115]),
                                ] {
                                    if ui
                                        .add(
                                            Button::new(name)
                                                .fill(Color32::from_rgb(col[0], col[1], col[2])),
                                        )
                                        .clicked()
                                    {
                                        ctrl.duck_color_rgb = col;
                                    }
                                }
                            });
                        }

                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("PASSWORD (ARGON2ID + VAULT)")
                                .size(11.0)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        let pw_resp = ui.add(
                            egui::TextEdit::singleline(&mut ctrl.password_input)
                                .password(true)
                                .desired_width(f32::INFINITY),
                        );
                        let mut submit_enter =
                            pw_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                        if ctrl.auth_tab == AuthTab::Register {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new("CONFIRM PASSWORD")
                                    .size(11.0)
                                    .strong()
                                    .color(TEXT_MUTED),
                            );
                            let cpw_resp = ui.add(
                                egui::TextEdit::singleline(&mut ctrl.password_confirm_input)
                                    .password(true)
                                    .desired_width(f32::INFINITY),
                            );
                            if cpw_resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                submit_enter = true;
                            }
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new("INVITE CODE (LEAVE BLANK FOR FIRST OWNER)")
                                    .size(11.0)
                                    .strong()
                                    .color(TEXT_MUTED),
                            );
                            let inv_resp = ui.add(
                                egui::TextEdit::singleline(&mut ctrl.invite_code_input)
                                    .desired_width(f32::INFINITY),
                            );
                            if inv_resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                submit_enter = true;
                            }
                        }

                        ui.add_space(10.0);
                        ui.checkbox(
                            &mut ctrl.host_allow_lan,
                            "Allow LAN Connections (TCP 0.0.0.0:4242 / UDP 4243)",
                        );
                        if ctrl.auth_tab == AuthTab::Login {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "Enter your backup password in the PASSWORD field above to unlock a .cescord-id file.",
                                )
                                .size(10.5)
                                .color(TEXT_MUTED),
                            );
                            ui.horizontal(|ui| {
                                let label = if ctrl.backup_import_busy {
                                    "Importing Identity Backup..."
                                } else {
                                    "Import Identity Backup (.cescord-id)"
                                };
                                if ui
                                    .add_enabled(
                                        !ctrl.backup_import_busy,
                                        Button::new(label)
                                            .min_size(Vec2::new(
                                                (ui.available_width()
                                                    - if ctrl.backup_import_busy {
                                                        24.0
                                                    } else {
                                                        0.0
                                                    })
                                                .max(180.0),
                                                26.0,
                                            ))
                                            .fill(BG_SECONDARY),
                                    )
                                    .clicked()
                                {
                                    let addr = ctrl.server_addr_input.trim().to_string();
                                    let uname = ctrl.username_input.trim().to_string();
                                    if addr.is_empty()
                                        || uname.is_empty()
                                        || ctrl.password_input.is_empty()
                                    {
                                        ctrl.banner_message = Some((
                                            "Enter Server Address, Username, and backup Password before importing.".into(),
                                            true,
                                        ));
                                    } else {
                                        let pw = zeroize::Zeroizing::new(ctrl.password_input.clone());
                                        let data_root = ctrl.data_root.clone();
                                        let store_opt = ctrl.trust_store.clone();
                                        let tx = ctrl.event_tx.clone();
                                        let wakeup = std::sync::Arc::clone(&ctrl.wakeup);
                                        ctrl.backup_import_busy = true;
                                        ctrl.rt.spawn(async move {
                                            let Some(handle) = rfd::AsyncFileDialog::new()
                                                .add_filter("CesCord Identity Backup", &["cescord-id"])
                                                .pick_file()
                                                .await
                                            else {
                                                let _ = tx.send(
                                                    cescord_client_core::net::ClientEvent::AuthNotice {
                                                        message: String::new(),
                                                        is_err: false,
                                                    },
                                                );
                                                cescord_client_core::notify_wakeup_slot(&wakeup);
                                                return;
                                            };
                                            let path = handle.path().to_path_buf();
                                            let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
                                                let store = match store_opt {
                                                    Some(s) => s,
                                                    None => std::sync::Arc::new(
                                                        cescord_client_core::store::TofuTrustStore::open(
                                                            &data_root.join("client"),
                                                        )?,
                                                    ),
                                                };
                                                let bytes = cescord_client_core::core::read_bounded_attachment_file(&path, 4096)?;
                                                let fp = store.get_pinned(&addr).ok().flatten();
                                                store.import_identity_backup_into_store(&addr, fp.as_ref(), &uname, &pw, &bytes)?;
                                                Ok(format!("Identity backup imported for @{uname}. You can now log in."))
                                            })
                                            .await
                                            .map_err(|e| format!("Identity import worker error: {e}"))
                                            .and_then(|r| r);
                                            let (message, is_err) = match res {
                                                Ok(ok_msg) => (ok_msg, false),
                                                Err(err_msg) => (err_msg, true),
                                            };
                                            let _ = tx.send(
                                                cescord_client_core::net::ClientEvent::AuthNotice {
                                                    message,
                                                    is_err,
                                                },
                                            );
                                            cescord_client_core::notify_wakeup_slot(&wakeup);
                                        });
                                    }
                                }
                                if ctrl.backup_import_busy {
                                    ui.spinner();
                                }
                            });
                        }

                        ui.add_space(10.0);
                        ui.add_enabled_ui(!connecting, |ui| {
                            if ui
                                .add_sized(
                                    [ui.available_width(), 34.0],
                                    Button::new(
                                        RichText::new("Host Local Server & Enter")
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(ACCENT_BLURPLE),
                                )
                                .clicked()
                            {
                                ctrl.start_local_server_and_connect();
                            }
                            ui.add_space(6.0);
                            if ui
                                .add_sized(
                                    [ui.available_width(), 30.0],
                                    Button::new("Connect to Running Local/LAN Server")
                                        .fill(BG_COMPOSER),
                                )
                                .clicked()
                                || submit_enter
                            {
                                match ctrl.build_auth_request() {
                                    Ok(auth) => ctrl.begin_connect(auth, false),
                                    Err(e) => ctrl.banner_message = Some((e, true)),
                                }
                            }
                        });

                        if let SessionMode::Connecting(addr) = &ctrl.session {
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(format!(
                                    "Hybrid Handshake X25519 + ML-KEM-768 -> {addr}..."
                                ));
                            });
                        }
                    });

                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!("RAM: {:.1} MB | FPS: {:.0}", ram_mb, fps))
                        .size(11.5)
                        .color(TEXT_MUTED),
                );
            });
        });
}

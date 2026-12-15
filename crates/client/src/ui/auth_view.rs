use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_QUANTUM, BG_COMPOSER, BG_PRIMARY, BG_SECONDARY, BG_TERTIARY, STATUS_DND,
    STATUS_ONLINE, TEXT_MUTED, TEXT_PRIMARY,
};
use cescord_client_core::core::state::{AppController, AuthTab, SessionMode};
use cescord_crypto::identity::format_fingerprint_short;
use egui::{Button, CentralPanel, Color32, Frame, RichText, Sense, Stroke, Vec2};
use std::time::Duration;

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
                let (logo_rect, _) = ui.allocate_exact_size(Vec2::splat(88.0), Sense::hover());
                let t = ui.ctx().input(|i| i.time) as f32;
                let bob = ((t * 2.5).sin() * 0.5 + 0.5) * 0.35;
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
                ui.ctx().request_repaint_after(Duration::from_millis(60));

                ui.label(
                    RichText::new("Welcome to CesCord")
                        .size(24.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new("100% Pure Rust • True E2EE Group Keys • Hybrid Post-Quantum Security")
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

                        if let Some((msg, is_err)) = &ctrl.banner_message {
                            let col = if *is_err { STATUS_DND } else { STATUS_ONLINE };
                            Frame::NONE
                                .fill(col.linear_multiply(0.18))
                                .corner_radius(6.0)
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.colored_label(col, msg);
                                });
                            ui.add_space(8.0);
                        }

                        if let Some(conflict) = ctrl.tofu_conflict.clone() {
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
                                        "Identitas Ed25519 + ML-DSA-65 server {} berubah!\nLama: {}\nBaru: {}",
                                        conflict.addr,
                                        format_fingerprint_short(&conflict.expected),
                                        format_fingerprint_short(&conflict.received)
                                    ));
                                    ui.horizontal(|ui| {
                                        if ui.button("Cancel").clicked() {
                                            ctrl.tofu_conflict = None;
                                        }
                                        if ui.button("Trust New Key").clicked() {
                                            ctrl.begin_connect(conflict.pending_auth, true);
                                        }
                                    });
                                });
                            ui.add_space(8.0);
                        }

                        if let Some(saved) = ctrl.saved_session.clone() {
                            Frame::NONE
                                .fill(BG_SECONDARY)
                                .corner_radius(8.0)
                                .inner_margin(10.0)
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            ui.label(RichText::new(format!("Saved Session: @{}", saved.username)).strong());
                                            ui.label(RichText::new(saved.server_addr).size(11.0).color(TEXT_MUTED));
                                        });
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.add(Button::new("Quick Resume").fill(STATUS_ONLINE)).clicked() {
                                                ctrl.quick_resume_saved_session(true);
                                            }
                                        });
                                    });
                                });
                            ui.add_space(10.0);
                        }

                        ui.horizontal(|ui| {
                            ui.selectable_value(&mut ctrl.auth_tab, AuthTab::Register, "Create Account");
                            ui.selectable_value(&mut ctrl.auth_tab, AuthTab::Login, "Log In");
                        });
                        ui.separator();

                        ui.label(RichText::new("SERVER ADDRESS (IP:PORT)").size(11.0).strong().color(TEXT_MUTED));
                        ui.add(egui::TextEdit::singleline(&mut ctrl.server_addr_input).desired_width(f32::INFINITY));

                        ui.add_space(6.0);
                        ui.label(RichText::new("USERNAME").size(11.0).strong().color(TEXT_MUTED));
                        ui.add(egui::TextEdit::singleline(&mut ctrl.username_input).desired_width(f32::INFINITY));

                        if ctrl.auth_tab == AuthTab::Register {
                            ui.add_space(6.0);
                            ui.label(RichText::new("DISPLAY NAME").size(11.0).strong().color(TEXT_MUTED));
                            ui.add(egui::TextEdit::singleline(&mut ctrl.display_name_input).desired_width(f32::INFINITY));
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("DUCK COLOR:").size(11.0).strong().color(TEXT_MUTED));
                                for (name, col) in [
                                    ("Gold", [245, 195, 65]),
                                    ("Quantum", [61, 214, 208]),
                                    ("Berry", [242, 105, 145]),
                                    ("Mint", [95, 205, 115]),
                                ] {
                                    if ui
                                        .add(Button::new(name).fill(Color32::from_rgb(col[0], col[1], col[2])))
                                        .clicked()
                                    {
                                        ctrl.duck_color_rgb = col;
                                    }
                                }
                            });
                        }

                        ui.add_space(6.0);
                        ui.label(RichText::new("PASSWORD (ARGON2ID + VAULT)").size(11.0).strong().color(TEXT_MUTED));
                        ui.add(egui::TextEdit::singleline(&mut ctrl.password_input).password(true).desired_width(f32::INFINITY));

                        ui.add_space(12.0);
                        let connecting = matches!(ctrl.session, SessionMode::Connecting(_));
                        ui.add_enabled_ui(!connecting, |ui| {
                            if ui
                                .add_sized(
                                    [ui.available_width(), 34.0],
                                    Button::new(RichText::new("Host Local Server & Enter").strong().color(Color32::WHITE))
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
                                    Button::new("Connect to Running Local/LAN Server").fill(BG_COMPOSER),
                                )
                                .clicked()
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
                                ui.label(format!("Hybrid Handshake X25519 + ML-KEM-768 -> {addr}..."));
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

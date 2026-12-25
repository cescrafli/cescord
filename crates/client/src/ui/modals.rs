use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_FLOATING, BG_SECONDARY, STATUS_DND,
    STATUS_ONLINE, TEXT_MUTED,
};
use cescord_client_core::core::state::ActiveSession;
use cescord_client_core::core::{
    accept_peer_tofu_conflict, ensure_channel_epoch, join_voice_channel, peer_safety_number,
    purge_local_epoch_cache_now, rotate_my_signed_prekey_now, set_strict_ephemeral_fs_mode,
    switch_text_or_dm_channel, verify_peer_safety_number,
};
use cescord_crypto::identity::{format_fingerprint_hex, format_fingerprint_short};
use cescord_proto::{ChannelKind, ControlClientFrame};
use egui::{Button, Frame, RichText};
use std::path::Path;

pub(crate) fn render_workspace_modals(
    sess: &mut ActiveSession,
    ctx: &egui::Context,
    data_root: &Path,
    hosted_info: Option<&(String, u16, bool)>,
) {
    if sess.ui.show_quick_switcher {
        let mut open = sess.ui.show_quick_switcher;
        egui::Window::new("Quick Switcher (Ctrl+K)")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(380.0)
            .frame(
                Frame::NONE
                    .fill(BG_FLOATING)
                    .corner_radius(10.0)
                    .inner_margin(14.0),
            )
            .show(ctx, |ui| {
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut sess.ui.quick_switcher_query)
                        .hint_text("Where would you like to go?")
                        .desired_width(f32::INFINITY),
                );
                edit.request_focus();
                let pressed_enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(6.0);
                let q = sess.ui.quick_switcher_query.trim().to_ascii_lowercase();

                let my_id = sess.me.id;
                let matches: Vec<(cescord_proto::ChannelInfo, String)> = sess
                    .channels
                    .iter()
                    .filter_map(|c| {
                        let label = match c.kind {
                            ChannelKind::Text => format!("# {}", c.name),
                            ChannelKind::Voice => format!("Voice: {}", c.name),
                            ChannelKind::DirectMessage => {
                                let peer = c.dm_participants.and_then(|(a, b)| {
                                    let pid = if a == my_id { b } else { a };
                                    sess.users.iter().find(|u| u.id == pid)
                                });
                                if let Some(u) = peer {
                                    format!("DM: {} (@{})", u.display_name, u.username)
                                } else {
                                    format!("DM: {}", c.name)
                                }
                            }
                        };
                        if q.is_empty() || label.to_ascii_lowercase().contains(&q) {
                            Some((c.clone(), label))
                        } else {
                            None
                        }
                    })
                    .take(8)
                    .collect();

                let mut chosen = None;
                for (idx, (ch, label)) in matches.into_iter().enumerate() {
                    let clicked = ui
                        .add_sized(
                            [ui.available_width(), 28.0],
                            Button::new(label).fill(BG_SECONDARY),
                        )
                        .clicked();
                    if clicked || (pressed_enter && idx == 0) {
                        chosen = Some(ch);
                        break;
                    }
                }
                if let Some(ch) = chosen {
                    match ch.kind {
                        ChannelKind::Voice => join_voice_channel(sess, ch.id),
                        ChannelKind::DirectMessage => switch_text_or_dm_channel(sess, ch.id, true),
                        ChannelKind::Text => {
                            sess.selected_guild = ch.guild_id;
                            sess.view_mode =
                                cescord_client_core::core::state::ViewMode::Guild(ch.guild_id);
                            switch_text_or_dm_channel(sess, ch.id, false);
                        }
                    }
                    sess.ui.quick_switcher_query.clear();
                    sess.ui.show_quick_switcher = false;
                }
            });
        if !open {
            sess.ui.quick_switcher_query.clear();
            sess.ui.show_quick_switcher = false;
        }
    }

    if sess.ui.show_dm_safety_modal {
        let dm_peer = sess
            .channels
            .iter()
            .find(|c| c.id == sess.selected_channel && c.kind == ChannelKind::DirectMessage)
            .and_then(|c| c.dm_participants)
            .and_then(|(a, b)| {
                let pid = if a == sess.me.id { b } else { a };
                sess.users.iter().find(|u| u.id == pid).cloned()
            });

        if let Some(peer) = dm_peer {
            let mut open = sess.ui.show_dm_safety_modal;
            egui::Window::new(format!("Verify Safety Number — {}", peer.display_name))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .default_width(360.0)
                .frame(
                    Frame::NONE
                        .fill(BG_FLOATING)
                        .corner_radius(10.0)
                        .inner_margin(14.0),
                )
                .show(ctx, |ui| {
                    if let Some((digits, verified)) = peer_safety_number(sess, peer.id) {
                        ui.label(
                            RichText::new(if verified {
                                "STATUS: VERIFIED (Out-of-Band)"
                            } else {
                                "COMPARE THESE DIGITS IN PERSON OR OVER A CALL:"
                            })
                            .strong()
                            .color(if verified {
                                STATUS_ONLINE
                            } else {
                                ACCENT_DUCK_GOLD
                            }),
                        );
                        ui.add_space(6.0);
                        ui.label(RichText::new(digits).monospace().size(13.5));
                        ui.add_space(8.0);
                        if !verified
                            && ui
                                .add(Button::new("Mark Safety Number Verified").fill(STATUS_ONLINE))
                                .clicked()
                            && let Err(err) = verify_peer_safety_number(sess, data_root, peer.id)
                        {
                            let _ = sess
                                .bg_tx
                                .send(cescord_client_core::core::BgOpResult::Error(err));
                            sess.notify_wakeup();
                        }
                    } else if sess.e2ee.peer_trust.has_conflict(peer.id) {
                        ui.colored_label(
                            STATUS_DND,
                            "WARNING: Peer identity key changed (TOFU conflict)!",
                        );
                        if ui.button("Trust New Peer Key").clicked() {
                            accept_peer_tofu_conflict(sess, data_root, peer.id);
                        }
                    } else {
                        ui.colored_label(TEXT_MUTED, "Peer public key is not available yet.");
                    }
                });
            sess.ui.show_dm_safety_modal = open;
        } else {
            sess.ui.show_dm_safety_modal = false;
        }
    }

    if let Some((del_id, del_name)) = sess.ui.confirm_delete_channel.clone() {
        let mut open = true;
        egui::Window::new("Delete Channel Confirmation")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .frame(
                Frame::NONE
                    .fill(BG_FLOATING)
                    .corner_radius(10.0)
                    .inner_margin(14.0),
            )
            .show(ctx, |ui| {
                ui.label(format!(
                    "Permanently delete channel '#{del_name}' and all its message history?"
                ));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(Button::new("Delete Permanently").fill(STATUS_DND))
                        .clicked()
                    {
                        sess.conn
                            .send(ControlClientFrame::DeleteChannel { channel_id: del_id });
                        sess.ui.confirm_delete_channel = None;
                    }
                    if ui.button("Cancel").clicked() {
                        sess.ui.confirm_delete_channel = None;
                    }
                });
            });
        if !open {
            sess.ui.confirm_delete_channel = None;
        }
    }

    if sess.ui.show_quantum_modal {
        let mut open = sess.ui.show_quantum_modal;
        let short_fp = format_fingerprint_short(&sess.conn.server_fingerprint);
        let hex_fp = format_fingerprint_hex(&sess.conn.server_fingerprint);
        let user_fp = format_fingerprint_short(&sess.user_identity.fingerprint());
        let active_group_epoch = sess.e2ee.keyring.active_epoch(sess.selected_channel);
        let peer_conflicts = sess.e2ee.peer_trust.active_conflicts();

        egui::Window::new("Quantum Shield & True E2EE Inspector")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .frame(
                Frame::NONE
                    .fill(BG_FLOATING)
                    .corner_radius(10.0)
                    .inner_margin(14.0),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("TRUE E2EE + HYBRID CLASSICAL + POST-QUANTUM")
                        .strong()
                        .color(ACCENT_QUANTUM),
                );
                ui.separator();
                ui.label(format!("Server: {}", sess.server_addr));
                if let Some((tcp_bind, udp_port, allow_lan)) = hosted_info {
                    let scope_label = if *allow_lan { "LAN" } else { "Localhost" };
                    ui.label(format!(
                        "Hosted ({scope_label}): TCP {tcp_bind} | UDP {udp_port}"
                    ));
                }
                ui.label("Transport KEM : X25519 + NIST FIPS 203 ML-KEM-768");
                ui.label(
                    "Signatures    : Ed25519 + NIST FIPS 204 ML-DSA-65 (Auth, Epoch & EditRev Bind v9)",
                );
                ui.label("Group E2EE    : Rotating SignedPrekey + True RAM FS Ratchet + 128B Pad");
                ui.label(format!("My Identity FP: {user_fp}"));
                let pk_id = sess
                    .e2ee
                    .active_prekey
                    .as_ref()
                    .map(|p| format!("#{}", p.prekey_id))
                    .unwrap_or_else(|| "-".into());
                ui.label(format!(
                    "Signed Prekey : {pk_id} ({} grace key active)",
                    sess.e2ee.prekey_grace_count
                ));
                ui.label(format!("Transport Ratchet Epoch: #{}", sess.rekey_epoch));
                ui.label(format!("Channel Group Key Epoch: #{active_group_epoch}"));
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
                ui.add_space(4.0);
                ui.label(RichText::new(format!("Server TOFU FP: {short_fp}")).strong());
                ui.label(
                    RichText::new(hex_fp)
                        .monospace()
                        .size(10.5)
                        .color(TEXT_MUTED),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(Button::new("Rotate Transport Key").fill(ACCENT_BLURPLE))
                        .clicked()
                    {
                        sess.conn.send(ControlClientFrame::RekeyNotice);
                    }
                    if ui
                        .add(Button::new("Rotate Channel Epoch").fill(ACCENT_BLURPLE))
                        .clicked()
                    {
                        ensure_channel_epoch(sess, sess.selected_channel, true);
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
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

                if !sess.moderation.equivocation_alerts.is_empty() {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(
                        RichText::new("SERVER EQUIVOCATION / SPLIT-BRAIN ALERTS")
                            .strong()
                            .color(STATUS_DND),
                    );
                    for alert in &sess.moderation.equivocation_alerts {
                        ui.colored_label(STATUS_DND, alert);
                    }
                }

                if !peer_conflicts.is_empty() {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(
                        RichText::new("PEER KEY CHANGE WARNINGS (TOFU)")
                            .strong()
                            .color(STATUS_DND),
                    );
                    for c in peer_conflicts {
                        ui.horizontal(|ui| {
                            ui.label(format!(
                                "UID {} ({} -> {})",
                                c.user_id,
                                format_fingerprint_short(&c.expected_fp),
                                format_fingerprint_short(&c.received_fp)
                            ));
                            if ui.small_button("Trust Peer Key").clicked() {
                                accept_peer_tofu_conflict(sess, data_root, c.user_id);
                            }
                        });
                    }
                }
            });
        sess.ui.show_quantum_modal = open;
    }

    if sess.ui.show_create_guild {
        let mut open = sess.ui.show_create_guild;
        egui::Window::new("Create a Server")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .frame(
                Frame::NONE
                    .fill(BG_FLOATING)
                    .corner_radius(10.0)
                    .inner_margin(14.0),
            )
            .show(ctx, |ui| {
                ui.label("Server Name (min 2 characters):");
                ui.text_edit_singleline(&mut sess.ui.new_guild_name);
                ui.label("Motto / Description:");
                ui.text_edit_singleline(&mut sess.ui.new_guild_motto);
                let valid = sess.ui.new_guild_name.trim().chars().count() >= 2;
                if ui
                    .add_enabled(valid, Button::new("Create").fill(ACCENT_BLURPLE))
                    .clicked()
                {
                    sess.self_pending_create_guild = true;
                    sess.conn.send(ControlClientFrame::CreateGuild {
                        name: sess.ui.new_guild_name.clone(),
                        motto: sess.ui.new_guild_motto.clone(),
                    });
                    sess.ui.new_guild_name.clear();
                    sess.ui.new_guild_motto.clear();
                    sess.ui.show_create_guild = false;
                }
            });
        if !open {
            sess.ui.show_create_guild = false;
        }
    }

    if sess.ui.show_create_channel {
        let mut open = sess.ui.show_create_channel;
        egui::Window::new("Create Channel")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .frame(
                Frame::NONE
                    .fill(BG_FLOATING)
                    .corner_radius(10.0)
                    .inner_margin(14.0),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut sess.ui.new_channel_kind,
                        ChannelKind::Text,
                        "Text Channel",
                    );
                    ui.selectable_value(
                        &mut sess.ui.new_channel_kind,
                        ChannelKind::Voice,
                        "Voice Channel",
                    );
                });
                ui.label("Category:");
                ui.text_edit_singleline(&mut sess.ui.new_channel_category);
                ui.label("Channel Name (min 2 characters):");
                ui.text_edit_singleline(&mut sess.ui.new_channel_name);
                ui.label("Topic:");
                ui.text_edit_singleline(&mut sess.ui.new_channel_topic);
                let valid = sess.ui.new_channel_name.trim().chars().count() >= 2;
                if ui
                    .add_enabled(valid, Button::new("Create Channel").fill(ACCENT_BLURPLE))
                    .clicked()
                {
                    sess.self_pending_create_channel = true;
                    sess.conn.send(ControlClientFrame::CreateChannel {
                        guild_id: sess.selected_guild,
                        category: sess.ui.new_channel_category.clone(),
                        name: sess.ui.new_channel_name.clone(),
                        kind: sess.ui.new_channel_kind,
                        topic: sess.ui.new_channel_topic.clone(),
                    });
                    sess.ui.new_channel_name.clear();
                    sess.ui.new_channel_topic.clear();
                    sess.ui.show_create_channel = false;
                }
            });
        if !open {
            sess.ui.show_create_channel = false;
        }
    }
}

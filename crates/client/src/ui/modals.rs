use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_QUANTUM, BG_FLOATING, BG_SECONDARY, STATUS_DND, TEXT_MUTED,
};
use cescord_client_core::core::state::ActiveSession;
use cescord_client_core::core::{
    accept_peer_tofu_conflict, ensure_channel_epoch, join_voice_channel, switch_text_or_dm_channel,
};
use cescord_crypto::identity::{format_fingerprint_hex, format_fingerprint_short};
use cescord_proto::{ChannelKind, ControlClientFrame};
use egui::{Button, Frame, RichText};
use std::path::Path;

pub(crate) fn render_workspace_modals(
    sess: &mut ActiveSession,
    ctx: &egui::Context,
    data_root: &Path,
) {
    if sess.show_quick_switcher {
        let mut open = sess.show_quick_switcher;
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
                    egui::TextEdit::singleline(&mut sess.quick_switcher_query)
                        .hint_text("Where would you like to go?")
                        .desired_width(f32::INFINITY),
                );
                edit.request_focus();
                ui.add_space(6.0);
                let q = sess.quick_switcher_query.trim().to_ascii_lowercase();
                let chs = sess.channels.clone();
                for ch in chs
                    .into_iter()
                    .filter(|c| q.is_empty() || c.name.to_ascii_lowercase().contains(&q))
                    .take(8)
                {
                    let label = match ch.kind {
                        ChannelKind::WarungTeks => format!("# {}", ch.name),
                        ChannelKind::WarungSuara => format!("Voice: {}", ch.name),
                        ChannelKind::DirectMessage => format!("DM: {}", ch.name),
                    };
                    if ui
                        .add_sized(
                            [ui.available_width(), 28.0],
                            Button::new(label).fill(BG_SECONDARY),
                        )
                        .clicked()
                    {
                        match ch.kind {
                            ChannelKind::WarungSuara => join_voice_channel(sess, ch.id),
                            ChannelKind::DirectMessage => {
                                switch_text_or_dm_channel(sess, ch.id, true)
                            }
                            ChannelKind::WarungTeks => {
                                sess.selected_guild = ch.guild_id;
                                switch_text_or_dm_channel(sess, ch.id, false);
                            }
                        }
                        sess.quick_switcher_query.clear();
                        sess.show_quick_switcher = false;
                    }
                }
            });
        sess.show_quick_switcher = open;
    }

    if sess.show_quantum_modal {
        let mut open = sess.show_quantum_modal;
        let short_fp = format_fingerprint_short(&sess.conn.server_fingerprint);
        let hex_fp = format_fingerprint_hex(&sess.conn.server_fingerprint);
        let user_fp = format_fingerprint_short(&sess.user_identity.fingerprint());
        let active_group_epoch = sess.keyring.active_epoch(sess.selected_channel);
        let peer_conflicts = sess.peer_trust.active_conflicts();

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
                ui.label("Transport KEM : X25519 + NIST FIPS 203 ML-KEM-768");
                ui.label("Signatures    : Ed25519 + NIST FIPS 204 ML-DSA-65");
                ui.label("Group E2EE    : Per-Channel Epoch Wrapped KEM (Text & UDP Voice)");
                ui.label(format!("My Identity FP: {user_fp}"));
                ui.label(format!("Transport Ratchet Epoch: #{}", sess.rekey_epoch));
                ui.label(format!("Channel Group Key Epoch: #{active_group_epoch}"));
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

                if !sess.equivocation_alerts.is_empty() {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(
                        RichText::new("SERVER EQUIVOCATION / SPLIT-BRAIN ALERTS")
                            .strong()
                            .color(STATUS_DND),
                    );
                    for alert in &sess.equivocation_alerts {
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
        sess.show_quantum_modal = open;
    }

    if sess.show_create_guild {
        let mut open = sess.show_create_guild;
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
                ui.label("Server Name:");
                ui.text_edit_singleline(&mut sess.new_guild_name);
                ui.label("Motto / Description:");
                ui.text_edit_singleline(&mut sess.new_guild_motto);
                if ui.add(Button::new("Create").fill(ACCENT_BLURPLE)).clicked() {
                    sess.conn.send(ControlClientFrame::CreateGuild {
                        name: sess.new_guild_name.clone(),
                        motto: sess.new_guild_motto.clone(),
                    });
                    sess.new_guild_name.clear();
                    sess.new_guild_motto.clear();
                    sess.show_create_guild = false;
                }
            });
        sess.show_create_guild = open;
    }

    if sess.show_create_channel {
        let mut open = sess.show_create_channel;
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
                        &mut sess.new_channel_kind,
                        ChannelKind::WarungTeks,
                        "Text Channel",
                    );
                    ui.selectable_value(
                        &mut sess.new_channel_kind,
                        ChannelKind::WarungSuara,
                        "Voice Channel",
                    );
                });
                ui.label("Category:");
                ui.text_edit_singleline(&mut sess.new_channel_category);
                ui.label("Channel Name:");
                ui.text_edit_singleline(&mut sess.new_channel_name);
                ui.label("Topic:");
                ui.text_edit_singleline(&mut sess.new_channel_topic);
                if ui
                    .add(Button::new("Create Channel").fill(ACCENT_BLURPLE))
                    .clicked()
                {
                    sess.conn.send(ControlClientFrame::CreateChannel {
                        guild_id: sess.selected_guild,
                        category: sess.new_channel_category.clone(),
                        name: sess.new_channel_name.clone(),
                        kind: sess.new_channel_kind,
                        topic: sess.new_channel_topic.clone(),
                    });
                    sess.new_channel_name.clear();
                    sess.new_channel_topic.clear();
                    sess.show_create_channel = false;
                }
            });
        sess.show_create_channel = open;
    }
}

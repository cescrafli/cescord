use crate::ui::icons::{
    draw_hash_icon, draw_members_icon, draw_pin_icon, draw_search_icon, draw_shield_icon,
    icon_button,
};
use crate::ui::theme::{
    ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_MODIFIER_SELECTED, BG_PRIMARY, STATUS_IDLE, STATUS_ONLINE,
    TEXT_MUTED, TEXT_PRIMARY,
};
use cescord_client_core::core::peer_safety_number;
use cescord_client_core::core::state::ActiveSession;
use cescord_proto::{ChannelInfo, ChannelKind};
use egui::{Align, Button, Color32, Frame, Layout, Panel, RichText, Sense, Vec2};

pub fn render_chat_header(
    sess: &mut ActiveSession,
    ui: &mut egui::Ui,
    ch_info: Option<&ChannelInfo>,
) {
    Panel::top("chat_header")
        .exact_size(48.0)
        .frame(
            Frame::NONE
                .fill(BG_PRIMARY)
                .inner_margin(egui::Margin::symmetric(14, 8)),
        )
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                if let Some(ch) = ch_info {
                    if ch.kind == ChannelKind::DirectMessage {
                        let peer_opt = ch.dm_participants.and_then(|(a, b)| {
                            let pid = if a == sess.me.id { b } else { a };
                            sess.users.iter().find(|u| u.id == pid)
                        });
                        let peer_name = peer_opt
                            .map(|u| u.display_name.as_str())
                            .unwrap_or(ch.name.as_str());
                        ui.label(
                            RichText::new(format!("@ {peer_name}"))
                                .strong()
                                .size(16.0)
                                .color(TEXT_PRIMARY),
                        );

                        if let Some(peer) = peer_opt {
                            let verified = peer_safety_number(sess, peer.id)
                                .map(|(_, v)| v)
                                .unwrap_or(false);
                            let label = if verified {
                                "Safety Number Verified"
                            } else {
                                "Verify Safety Number"
                            };
                            let fill = if verified {
                                STATUS_ONLINE.linear_multiply(0.28)
                            } else {
                                ACCENT_DUCK_GOLD.linear_multiply(0.22)
                            };
                            if ui
                                .add(
                                    Button::new(RichText::new(label).size(11.0).color(
                                        if verified {
                                            STATUS_ONLINE
                                        } else {
                                            ACCENT_DUCK_GOLD
                                        },
                                    ))
                                    .fill(fill),
                                )
                                .clicked()
                            {
                                sess.ui.show_dm_safety_modal = true;
                            }
                        }
                    } else {
                        let (ir, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                        draw_hash_icon(ui.painter(), ir.center(), 8.0, TEXT_MUTED);
                        ui.label(
                            RichText::new(&ch.name)
                                .strong()
                                .size(15.5)
                                .color(TEXT_PRIMARY),
                        );
                    }
                    if !ch.topic.is_empty() && ch.kind != ChannelKind::DirectMessage {
                        ui.separator();
                        ui.add(
                            egui::Label::new(RichText::new(&ch.topic).size(12.5).color(TEXT_MUTED))
                                .truncate(),
                        )
                        .on_hover_text(&ch.topic);
                    }
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    Frame::NONE
                        .fill(Color32::from_rgb(30, 31, 34))
                        .corner_radius(4.0)
                        .inner_margin(egui::Margin::symmetric(6, 3))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut sess.ui.search_query)
                                        .hint_text("Search")
                                        .frame(Frame::NONE)
                                        .desired_width(120.0),
                                );
                                let (sr, _) =
                                    ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                draw_search_icon(ui.painter(), sr.center(), 6.5, TEXT_MUTED);
                            });
                        });

                    let has_alerts = !sess.e2ee.peer_trust.active_conflicts().is_empty()
                        || !sess.moderation.equivocation_alerts.is_empty();
                    let shield = icon_button(
                        ui,
                        Vec2::splat(28.0),
                        if sess.ui.show_quantum_modal {
                            Some(BG_MODIFIER_SELECTED)
                        } else {
                            None
                        },
                        "Quantum Shield & True E2EE Inspector",
                        draw_shield_icon,
                        if has_alerts {
                            STATUS_IDLE
                        } else {
                            ACCENT_QUANTUM
                        },
                        Color32::WHITE,
                    );
                    if shield.clicked() {
                        sess.ui.show_quantum_modal = !sess.ui.show_quantum_modal;
                    }

                    if ch_info.is_some_and(|c| c.kind != ChannelKind::DirectMessage) {
                        let members = icon_button(
                            ui,
                            Vec2::splat(28.0),
                            if sess.ui.show_member_list {
                                Some(BG_MODIFIER_SELECTED)
                            } else {
                                None
                            },
                            "Toggle Member List",
                            draw_members_icon,
                            if sess.ui.show_member_list {
                                TEXT_PRIMARY
                            } else {
                                TEXT_MUTED
                            },
                            TEXT_PRIMARY,
                        );
                        if members.clicked() {
                            sess.ui.show_member_list = !sess.ui.show_member_list;
                        }
                    }

                    let pin_btn = icon_button(
                        ui,
                        Vec2::splat(28.0),
                        if sess.ui.show_pinned_popover {
                            Some(BG_MODIFIER_SELECTED)
                        } else {
                            None
                        },
                        "Pinned Messages",
                        draw_pin_icon,
                        if sess.ui.show_pinned_popover {
                            TEXT_PRIMARY
                        } else {
                            TEXT_MUTED
                        },
                        TEXT_PRIMARY,
                    );
                    if pin_btn.clicked() {
                        sess.ui.show_pinned_popover = !sess.ui.show_pinned_popover;
                    }
                });
            });
        });
}

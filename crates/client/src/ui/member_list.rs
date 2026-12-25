use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_FLOATING, BG_MODIFIER_HOVER, BG_SECONDARY,
    STATUS_DND, TEXT_MUTED, TEXT_PRIMARY, paint_clipped_text,
};
use cescord_client_core::core::state::ActiveSession;
use cescord_client_core::core::{
    accept_peer_tofu_conflict, peer_safety_number, verify_peer_safety_number,
};
use cescord_crypto::identity::format_fingerprint_short;
use cescord_proto::{ControlClientFrame, Role, UserId, UserProfile};
use egui::{Button, Color32, Frame, Panel, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, Vec2};
use std::path::Path;

pub(crate) fn render_member_list(sess: &mut ActiveSession, ui: &mut egui::Ui, data_root: &Path) {
    let mut clicked_uid: Option<UserId> = None;

    Panel::right("member_list_panel")
        .exact_size(240.0)
        .resizable(false)
        .frame(Frame::NONE.fill(BG_SECONDARY))
        .show(ui, |ui| {
            ScrollArea::vertical()
                .id_salt("members_scroll")
                .show(ui, |ui| {
                    ui.add_space(12.0);
                    let owners: Vec<&UserProfile> = sess
                        .users
                        .iter()
                        .filter(|u| u.online && u.role == Role::Owner)
                        .collect();
                    let mods: Vec<&UserProfile> = sess
                        .users
                        .iter()
                        .filter(|u| u.online && u.role == Role::Moderator)
                        .collect();
                    let members: Vec<&UserProfile> = sess
                        .users
                        .iter()
                        .filter(|u| u.online && u.role == Role::Member)
                        .collect();
                    let offline: Vec<&UserProfile> =
                        sess.users.iter().filter(|u| !u.online).collect();

                    for (title, group, online) in [
                        ("OWNER", owners, true),
                        ("MODERATOR", mods, true),
                        ("ONLINE", members, true),
                        ("OFFLINE", offline, false),
                    ] {
                        if let Some(uid) = render_role_group(ui, title, &group, online) {
                            clicked_uid = Some(uid);
                        }
                    }
                });
        });

    if let Some(uid) = clicked_uid {
        sess.ui.selected_profile_popover = Some(uid);
    }

    render_profile_popover(sess, ui, data_root);
}

pub(crate) fn render_profile_popover(
    sess: &mut ActiveSession,
    ui: &mut egui::Ui,
    data_root: &Path,
) {
    let Some(uid) = sess.ui.selected_profile_popover else {
        return;
    };
    let Some(user) = sess.users.iter().find(|u| u.id == uid).cloned() else {
        sess.ui.selected_profile_popover = None;
        return;
    };

    let mut open = true;
    let peer_fp = sess.e2ee.peer_trust.get_verified_fp(uid);
    let peer_conflict = sess.e2ee.peer_trust.has_conflict(uid);

    egui::Window::new(format!("Profile — {}", user.display_name))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .default_width(290.0)
        .frame(
            Frame::NONE
                .fill(BG_FLOATING)
                .corner_radius(10.0)
                .inner_margin(0.0)
                .stroke(Stroke::new(1.0, Color32::from_rgb(56, 58, 64))),
        )
        .show(ui.ctx(), |ui| {
            let banner_col =
                Color32::from_rgb(user.duck_color[0], user.duck_color[1], user.duck_color[2])
                    .linear_multiply(0.6);
            let (banner_r, _) = ui.allocate_exact_size(Vec2::new(290.0, 58.0), Sense::hover());
            ui.painter().rect_filled(banner_r, 8.0, banner_col);
            draw_duck_avatar_with_status(
                ui.painter(),
                Pos2::new(banner_r.left() + 46.0, banner_r.bottom()),
                28.0,
                user.duck_color,
                0.0,
                false,
                user.online,
                Some((user.visible_presence(), BG_FLOATING)),
            );

            Frame::NONE
                .inner_margin(egui::Margin {
                    left: 16,
                    right: 16,
                    top: 34,
                    bottom: 14,
                })
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(&user.display_name)
                            .size(18.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!("@{} • {}", user.username, user.role.label()))
                            .size(12.0)
                            .color(ACCENT_DUCK_GOLD),
                    );
                    if let Some(fp) = peer_fp {
                        ui.label(
                            RichText::new(format!(
                                "Peer TOFU FP: {}",
                                format_fingerprint_short(&fp)
                            ))
                            .size(10.5)
                            .color(ACCENT_QUANTUM),
                        );
                        if let Some((digits, verified)) = peer_safety_number(sess, uid) {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(if verified {
                                    "Safety Number Verified (Out-of-Band)"
                                } else {
                                    "Safety Number (Verify via Call/In-Person):"
                                })
                                .size(10.5)
                                .strong()
                                .color(if verified {
                                    crate::ui::theme::STATUS_ONLINE
                                } else {
                                    ACCENT_DUCK_GOLD
                                }),
                            );
                            ui.label(
                                RichText::new(digits)
                                    .monospace()
                                    .size(10.0)
                                    .color(TEXT_MUTED),
                            );
                            if !verified
                                && ui.small_button("Mark Safety Number Verified").clicked()
                                && let Err(err) = verify_peer_safety_number(sess, data_root, uid)
                            {
                                let _ = sess
                                    .bg_tx
                                    .send(cescord_client_core::core::BgOpResult::Error(err));
                                sess.notify_wakeup();
                            }
                        }
                    } else if peer_conflict {
                        ui.label(
                            RichText::new("WARNING: Peer Key Changed!")
                                .size(11.0)
                                .strong()
                                .color(STATUS_DND),
                        );
                        if ui.small_button("Trust New Peer Key").clicked() {
                            accept_peer_tofu_conflict(sess, data_root, uid);
                        }
                    }
                    if !user.status_line.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(&user.status_line)
                                .size(12.5)
                                .color(TEXT_MUTED),
                        );
                    }
                    ui.add_space(12.0);
                    if user.id != sess.me.id {
                        ui.horizontal(|ui| {
                            if ui
                                .add(Button::new("Send Direct Message").fill(ACCENT_BLURPLE))
                                .clicked()
                            {
                                sess.self_initiated_dm = Some(user.id);
                                sess.conn.send(ControlClientFrame::OpenDm {
                                    peer_user_id: user.id,
                                });
                                sess.ui.selected_profile_popover = None;
                            }
                            if sess.me.role.can_moderate_target(user.role)
                                && ui.add(Button::new("Kick & Ban").fill(STATUS_DND)).clicked()
                            {
                                sess.conn.send(ControlClientFrame::KickUser {
                                    user_id: user.id,
                                    reason: "Removed by moderator".into(),
                                });
                                sess.ui.selected_profile_popover = None;
                            }
                        });
                        if sess.me.role == Role::Owner {
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if user.role == Role::Member
                                    && ui.small_button("Promote Moderator").clicked()
                                {
                                    sess.conn.send(ControlClientFrame::SetUserRole {
                                        user_id: user.id,
                                        role: Role::Moderator,
                                    });
                                    sess.ui.selected_profile_popover = None;
                                } else if user.role == Role::Moderator
                                    && ui.small_button("Demote to Member").clicked()
                                {
                                    sess.conn.send(ControlClientFrame::SetUserRole {
                                        user_id: user.id,
                                        role: Role::Member,
                                    });
                                    sess.ui.selected_profile_popover = None;
                                }
                            });
                        }
                    }
                });
        });
    if !open {
        sess.ui.selected_profile_popover = None;
    }
}

fn render_role_group(
    ui: &mut egui::Ui,
    title: &str,
    users: &[&UserProfile],
    online: bool,
) -> Option<UserId> {
    if users.is_empty() {
        return None;
    }
    let mut clicked = None;
    ui.horizontal(|ui| {
        ui.add_space(14.0);
        ui.label(
            RichText::new(format!("{title} — {}", users.len()))
                .size(11.0)
                .strong()
                .color(TEXT_MUTED),
        );
    });
    ui.add_space(4.0);

    for u in users {
        let (row_rect, resp) = ui.allocate_exact_size(Vec2::new(224.0, 40.0), Sense::click());
        let row_rect = row_rect.translate(Vec2::new(8.0, 0.0));
        if ui.is_rect_visible(row_rect) {
            if resp.hovered() {
                ui.painter().rect_filled(row_rect, 5.0, BG_MODIFIER_HOVER);
            }
            let av_c = Pos2::new(row_rect.left() + 20.0, row_rect.center().y);
            let col = if online {
                u.duck_color
            } else {
                [
                    (u.duck_color[0] as f32 * 0.45) as u8,
                    (u.duck_color[1] as f32 * 0.45) as u8,
                    (u.duck_color[2] as f32 * 0.45) as u8,
                ]
            };
            draw_duck_avatar_with_status(
                ui.painter(),
                av_c,
                14.0,
                col,
                0.0,
                false,
                false,
                Some((u.visible_presence(), BG_SECONDARY)),
            );
            let name_col = if online {
                if u.role == Role::Owner {
                    ACCENT_DUCK_GOLD
                } else {
                    TEXT_PRIMARY
                }
            } else {
                TEXT_MUTED
            };
            let text_clip = Rect::from_min_max(
                Pos2::new(row_rect.left() + 40.0, row_rect.top()),
                Pos2::new(row_rect.right() - 8.0, row_rect.bottom()),
            );
            paint_clipped_text(
                ui.painter(),
                text_clip,
                Pos2::new(
                    row_rect.left() + 42.0,
                    row_rect.center().y - if u.status_line.is_empty() { 0.0 } else { 6.0 },
                ),
                egui::Align2::LEFT_CENTER,
                &u.display_name,
                egui::FontId::proportional(13.5),
                name_col,
            );
            if !u.status_line.is_empty() {
                paint_clipped_text(
                    ui.painter(),
                    text_clip,
                    Pos2::new(row_rect.left() + 42.0, row_rect.center().y + 8.0),
                    egui::Align2::LEFT_CENTER,
                    &u.status_line,
                    egui::FontId::proportional(10.5),
                    TEXT_MUTED,
                );
            }
        }
        if resp.clicked() {
            clicked = Some(u.id);
        }
    }
    ui.add_space(10.0);
    clicked
}

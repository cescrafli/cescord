use crate::ui::icons::draw_shield_icon;
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_PRIMARY, BG_SECONDARY, BG_TERTIARY,
    BORDER_SUBTLE, STATUS_DND, STATUS_IDLE, STATUS_ONLINE, TEXT_PRIMARY,
};
use cescord_client_core::core::state::{ActiveSession, ViewMode};
use cescord_client_core::core::switch_text_or_dm_channel;
use cescord_proto::ChannelKind;
use egui::{Color32, CornerRadius, Frame, Id, Panel, Pos2, Rect, ScrollArea, Sense, Vec2};

pub(crate) fn render_server_rail(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    Panel::left("server_rail")
        .exact_size(72.0)
        .resizable(false)
        .frame(
            Frame::NONE
                .fill(BG_TERTIARY)
                .inner_margin(egui::Margin::symmetric(0, 8)),
        )
        .show(ui, |ui| {
            let ctx = ui.ctx().clone();

            ui.vertical_centered(|ui| {
                let dm_unread: u32 = sess
                    .channels
                    .iter()
                    .filter(|c| c.kind == ChannelKind::DirectMessage)
                    .map(|c| sess.unread_counts.get(&c.id).copied().unwrap_or(0))
                    .sum();
                let is_home = matches!(sess.view_mode, ViewMode::Home);
                let base_id = ui.scope_id();
                let resp = draw_rail_icon_slot(
                    ui,
                    &ctx,
                    base_id.with("rail_home"),
                    is_home,
                    dm_unread,
                    if is_home { ACCENT_BLURPLE } else { BG_PRIMARY },
                    |p, center, _col| {
                        let talk = sess
                            .voice
                            .as_ref()
                            .map(|v| v.local_mic_level() * 6.0)
                            .unwrap_or(0.0);
                        draw_duck_avatar_with_status(
                            p,
                            center,
                            16.0,
                            ACCENT_DUCK_GOLD.to_array()[..3].try_into().unwrap(),
                            talk,
                            false,
                            false,
                            None,
                        );
                    },
                )
                .on_hover_text("Direct Messages (Home)");
                if resp.clicked() {
                    sess.view_mode = ViewMode::Home;
                    sess.ui.show_voice_stage = false;
                    if let Some(dm) = sess
                        .channels
                        .iter()
                        .find(|c| c.kind == ChannelKind::DirectMessage)
                        .map(|c| c.id)
                    {
                        switch_text_or_dm_channel(sess, dm, true);
                    }
                }

                ui.add_space(6.0);
                let (div_r, _) = ui.allocate_exact_size(Vec2::new(32.0, 2.0), Sense::hover());
                ui.painter().rect_filled(div_r, 1.0, BORDER_SUBTLE);
                ui.add_space(8.0);

                ScrollArea::vertical()
                    .id_salt("guild_rail_scroll")
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            let mut switch_target = None;
                            for guild in &sess.guilds {
                                let active =
                                    matches!(sess.view_mode, ViewMode::Guild(id) if id == guild.id);
                                let guild_unread: u32 = sess
                                    .channels
                                    .iter()
                                    .filter(|c| c.guild_id == guild.id)
                                    .map(|c| sess.unread_counts.get(&c.id).copied().unwrap_or(0))
                                    .sum();

                                let badge = guild.badge_text.as_str();
                                let resp = draw_rail_icon_slot(
                                    ui,
                                    &ctx,
                                    base_id.with(("rail_guild", guild.id)),
                                    active,
                                    guild_unread,
                                    if active { ACCENT_BLURPLE } else { BG_PRIMARY },
                                    |p, center, _| {
                                        p.text(
                                            center,
                                            egui::Align2::CENTER_CENTER,
                                            badge,
                                            egui::FontId::proportional(16.0),
                                            TEXT_PRIMARY,
                                        );
                                    },
                                )
                                .on_hover_text(format!("{}\n{}", guild.name, guild.motto));

                                if resp.clicked() {
                                    switch_target = Some(guild.id);
                                }
                                ui.add_space(6.0);
                            }

                            if let Some(gid) = switch_target {
                                sess.view_mode = ViewMode::Guild(gid);
                                sess.selected_guild = gid;
                                if let Some(ch_id) = sess
                                    .channels
                                    .iter()
                                    .find(|c| {
                                        c.guild_id == gid && c.kind == ChannelKind::WarungTeks
                                    })
                                    .map(|c| c.id)
                                {
                                    switch_text_or_dm_channel(sess, ch_id, false);
                                }
                            }

                            if sess.me.role.can_manage_channels() {
                                let resp = draw_rail_icon_slot(
                                    ui,
                                    &ctx,
                                    base_id.with("rail_add_guild"),
                                    false,
                                    0,
                                    BG_PRIMARY,
                                    |p, center, hovered| {
                                        let col = if hovered {
                                            Color32::WHITE
                                        } else {
                                            STATUS_ONLINE
                                        };
                                        let s = egui::Stroke::new(2.2, col);
                                        p.line_segment(
                                            [
                                                center + Vec2::new(-7.0, 0.0),
                                                center + Vec2::new(7.0, 0.0),
                                            ],
                                            s,
                                        );
                                        p.line_segment(
                                            [
                                                center + Vec2::new(0.0, -7.0),
                                                center + Vec2::new(0.0, 7.0),
                                            ],
                                            s,
                                        );
                                    },
                                )
                                .on_hover_text("Create a New Server");
                                if resp.clicked() {
                                    sess.ui.show_create_guild = true;
                                }
                                ui.add_space(8.0);
                            }

                            let alerts_count = (sess.peer_trust.active_conflicts().len()
                                + sess.equivocation_alerts.len())
                                as u32;
                            let shield_col = if alerts_count > 0 {
                                STATUS_IDLE
                            } else {
                                ACCENT_QUANTUM
                            };
                            let resp = draw_rail_icon_slot(
                                ui,
                                &ctx,
                                base_id.with("rail_quantum_shield"),
                                sess.ui.show_quantum_modal,
                                alerts_count,
                                BG_SECONDARY,
                                move |p, center, _| {
                                    draw_shield_icon(p, center, 11.0, shield_col);
                                },
                            )
                            .on_hover_text("Quantum Shield & Peer TOFU Inspector");
                            if resp.clicked() {
                                sess.ui.show_quantum_modal = !sess.ui.show_quantum_modal;
                            }
                        });
                    });
            });
        });
}

fn draw_rail_icon_slot(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    id: Id,
    active: bool,
    unread_count: u32,
    fill: Color32,
    draw_inner: impl FnOnce(&egui::Painter, Pos2, bool),
) -> egui::Response {
    let (slot_rect, resp) = ui.allocate_exact_size(Vec2::new(72.0, 50.0), Sense::click());
    let hovered = resp.hovered();
    let icon_rect = Rect::from_center_size(slot_rect.center(), Vec2::splat(46.0));

    let rad_t = ctx.animate_bool_with_time(id.with("rad"), active || hovered, 0.14);
    let corner_radius = 23.0 - (23.0 - 15.0) * rad_t;
    let bar_h = if active {
        36.0
    } else if hovered {
        20.0
    } else if unread_count > 0 {
        8.0
    } else {
        0.0
    };
    let anim_bar = ctx.animate_value_with_time(id.with("bar"), bar_h, 0.14);

    if anim_bar > 0.5 {
        let bar_rect = Rect::from_min_size(
            Pos2::new(
                slot_rect.left() - 2.0,
                slot_rect.center().y - anim_bar * 0.5,
            ),
            Vec2::new(6.0, anim_bar),
        );
        ui.painter()
            .rect_filled(bar_rect, CornerRadius::same(4), TEXT_PRIMARY);
    }

    let bg = if active {
        ACCENT_BLURPLE
    } else if hovered {
        ACCENT_BLURPLE.linear_multiply(0.85)
    } else {
        fill
    };
    ui.painter()
        .rect_filled(icon_rect, CornerRadius::same(corner_radius as u8), bg);

    draw_inner(ui.painter(), icon_rect.center(), hovered);

    if unread_count > 0 {
        let badge_c = Pos2::new(icon_rect.right() - 4.0, icon_rect.bottom() - 4.0);
        ui.painter().circle_filled(badge_c, 10.0, BG_TERTIARY);
        ui.painter().circle_filled(badge_c, 8.0, STATUS_DND);
        ui.painter().text(
            badge_c,
            egui::Align2::CENTER_CENTER,
            unread_count.min(99).to_string(),
            egui::FontId::proportional(10.0),
            Color32::WHITE,
        );
    }

    resp
}

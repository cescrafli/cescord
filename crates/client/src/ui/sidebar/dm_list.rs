use crate::ui::icons::{draw_search_icon, icon_button};
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    BG_MODIFIER_HOVER, BG_MODIFIER_SELECTED, BG_SECONDARY, STATUS_DND, TEXT_MUTED, TEXT_PRIMARY,
};
use cescord_client_core::core::state::ActiveSession;
use cescord_client_core::core::switch_text_or_dm_channel;
use cescord_proto::{ChannelKind, ControlClientFrame};
use egui::{Align, Button, Color32, Layout, Pos2, RichText, Sense, Vec2};

pub fn render_dm_list(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.add_space(12.0);
        ui.label(
            RichText::new("DIRECT MESSAGES")
                .size(11.0)
                .strong()
                .color(TEXT_MUTED),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_space(8.0);
            let r = icon_button(
                ui,
                Vec2::splat(20.0),
                None,
                "Quick Switcher (Ctrl+K)",
                draw_search_icon,
                TEXT_MUTED,
                TEXT_PRIMARY,
            );
            if r.clicked() {
                sess.show_quick_switcher = true;
            }
        });
    });
    ui.add_space(4.0);

    let dm_channels: Vec<_> = sess
        .channels
        .iter()
        .filter(|c| c.kind == ChannelKind::DirectMessage)
        .cloned()
        .collect();

    for ch in &dm_channels {
        let peer_id = ch
            .dm_participants
            .map(|(a, b)| if a == sess.me.id { b } else { a })
            .unwrap_or(0);
        let peer = sess.users.iter().find(|u| u.id == peer_id).cloned();
        let peer_name = peer
            .as_ref()
            .map(|u| u.display_name.clone())
            .unwrap_or_else(|| ch.name.clone());
        let active = sess.selected_channel == ch.id && !sess.show_voice_stage;
        let unread = sess.unread_counts.get(&ch.id).copied().unwrap_or(0);

        let (row_rect, resp) = ui.allocate_exact_size(Vec2::new(224.0, 42.0), Sense::click());
        let row_rect = row_rect.translate(Vec2::new(8.0, 0.0));
        if ui.is_rect_visible(row_rect) {
            let bg = if active {
                BG_MODIFIER_SELECTED
            } else if resp.hovered() {
                BG_MODIFIER_HOVER
            } else {
                Color32::TRANSPARENT
            };
            if bg != Color32::TRANSPARENT {
                ui.painter().rect_filled(row_rect, 6.0, bg);
            }
            let av_center = Pos2::new(row_rect.left() + 20.0, row_rect.center().y);
            if let Some(ref u) = peer {
                draw_duck_avatar_with_status(
                    ui.painter(),
                    av_center,
                    14.0,
                    u.duck_color,
                    0.0,
                    false,
                    false,
                    Some((u.visible_presence(), BG_SECONDARY)),
                );
            }
            let text_col = if active || unread > 0 || resp.hovered() {
                TEXT_PRIMARY
            } else {
                TEXT_MUTED
            };
            ui.painter().text(
                Pos2::new(row_rect.left() + 42.0, row_rect.center().y - 6.0),
                egui::Align2::LEFT_CENTER,
                &peer_name,
                egui::FontId::proportional(13.5),
                text_col,
            );
            if let Some(ref u) = peer
                && !u.status_line.is_empty()
            {
                ui.painter().text(
                    Pos2::new(row_rect.left() + 42.0, row_rect.center().y + 8.0),
                    egui::Align2::LEFT_CENTER,
                    &u.status_line,
                    egui::FontId::proportional(11.0),
                    TEXT_MUTED,
                );
            }
            if unread > 0 {
                let badge_c = Pos2::new(row_rect.right() - 14.0, row_rect.center().y);
                ui.painter().circle_filled(badge_c, 8.0, STATUS_DND);
                ui.painter().text(
                    badge_c,
                    egui::Align2::CENTER_CENTER,
                    unread.min(99).to_string(),
                    egui::FontId::proportional(10.0),
                    Color32::WHITE,
                );
            }
        }
        if resp.clicked() {
            switch_text_or_dm_channel(sess, ch.id, true);
        }
    }

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.add_space(12.0);
        ui.label(
            RichText::new("START NEW DM")
                .size(11.0)
                .strong()
                .color(TEXT_MUTED),
        );
    });
    ui.add_space(4.0);

    let others: Vec<_> = sess
        .users
        .iter()
        .filter(|u| u.id != sess.me.id)
        .cloned()
        .collect();
    for u in others {
        ui.horizontal(|ui| {
            ui.add_space(10.0);
            let resp = ui.add_sized(
                [218.0, 28.0],
                Button::new(format!("@ {}", u.display_name)).fill(Color32::TRANSPARENT),
            );
            if resp.clicked() {
                sess.conn
                    .send(ControlClientFrame::OpenDm { peer_user_id: u.id });
            }
        });
    }
}

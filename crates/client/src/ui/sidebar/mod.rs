pub mod channel_tree;
pub mod dm_list;
pub mod user_dock;

use crate::ui::theme::{BG_SECONDARY, BORDER_HEADER, TEXT_MUTED, TEXT_PRIMARY};
use cescord_client_core::core::state::{ActiveSession, ViewMode};
use egui::{Align, Button, Color32, Frame, Layout, Panel, RichText, ScrollArea, Sense, Vec2};

pub(crate) fn render_channel_sidebar(sess: &mut ActiveSession, ui: &mut egui::Ui) {
    Panel::left("channel_sidebar")
        .exact_size(240.0)
        .resizable(false)
        .frame(Frame::NONE.fill(BG_SECONDARY))
        .show(ui, |ui| {
            Panel::top("sidebar_header")
                .exact_size(48.0)
                .frame(
                    Frame::NONE
                        .fill(BG_SECONDARY)
                        .inner_margin(egui::Margin::symmetric(12, 8)),
                )
                .show(ui, |ui| match sess.view_mode {
                    ViewMode::Home => {
                        let resp = ui.add_sized(
                            [ui.available_width(), 28.0],
                            Button::new(
                                RichText::new("Find or start a conversation")
                                    .size(12.5)
                                    .color(TEXT_MUTED),
                            )
                            .fill(Color32::from_rgb(30, 31, 34)),
                        );
                        if resp.clicked() {
                            sess.ui.show_quick_switcher = true;
                        }
                    }
                    ViewMode::Guild(guild_id) => {
                        let guild_name = sess
                            .guilds
                            .iter()
                            .find(|g| g.id == guild_id)
                            .map(|g| g.name.as_str())
                            .unwrap_or(sess.server_name.as_str());
                        ui.horizontal_centered(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(guild_name)
                                        .strong()
                                        .size(15.0)
                                        .color(TEXT_PRIMARY),
                                )
                                .truncate(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if sess.me.role.can_manage_channels()
                                    && ui
                                        .small_button("+")
                                        .on_hover_text("Create Channel")
                                        .clicked()
                                {
                                    sess.ui.show_create_channel = true;
                                }
                            });
                        });
                    }
                });

            let (sep_r, _) = ui.allocate_exact_size(Vec2::new(240.0, 1.0), Sense::hover());
            ui.painter().rect_filled(sep_r, 0.0, BORDER_HEADER);

            user_dock::render_bottom_dock(sess, ui);

            ScrollArea::vertical()
                .id_salt("sidebar_list_scroll")
                .show(ui, |ui| {
                    ui.add_space(6.0);
                    match sess.view_mode {
                        ViewMode::Home => dm_list::render_dm_list(sess, ui),
                        ViewMode::Guild(guild_id) => {
                            channel_tree::render_guild_channels(sess, ui, guild_id);
                        }
                    }
                });
        });
}

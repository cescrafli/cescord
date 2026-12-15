pub mod auth_view;
pub mod channel_sidebar;
pub mod chat_view;
pub mod icons;
pub mod markdown;
pub mod mascot;
pub mod member_list;
pub mod modals;
pub mod server_rail;
pub mod settings_overlay;
pub mod theme;
pub mod titlebar;
pub mod voice_stage;

use crate::core::state::{ActiveSession, AppController, SessionMode};
use crate::ui::theme::{apply_cescord_theme, current_process_ram_mb};
use cescord_crypto::identity::format_fingerprint_short;
use cescord_proto::{ChannelKind, ControlClientFrame};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;

/// Thin `eframe::App` shell: delegates all networking, E2EE, & state transitions to `AppController`.
pub struct CesCordApp {
    controller: AppController,
    image_cache: HashMap<[u8; 32], egui::TextureHandle>,
    last_ram_check: Instant,
    cached_ram_mb: f64,
    fps_smooth: f32,
}

impl CesCordApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: Arc<Runtime>, data_root: PathBuf) -> Self {
        apply_cescord_theme(&cc.egui_ctx);
        Self {
            controller: AppController::new(rt, data_root),
            image_cache: HashMap::new(),
            last_ram_check: Instant::now() - Duration::from_secs(5),
            cached_ram_mb: current_process_ram_mb(),
            fps_smooth: 60.0,
        }
    }
}

impl eframe::App for CesCordApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let (new_images, save_dialogs) = self.controller.process_events();

        for img in new_images {
            let color_img = egui::ColorImage::from_rgba_unmultiplied(
                [img.width as usize, img.height as usize],
                &img.rgba,
            );
            let tex = ctx.load_texture(
                format!("att_{}", format_fingerprint_short(&img.hash)),
                color_img,
                egui::TextureOptions::LINEAR,
            );
            self.image_cache.insert(img.hash, tex);
        }
        for (fname, data) in save_dialogs {
            if let Some(path) = rfd::FileDialog::new().set_file_name(&fname).save_file() {
                let _ = std::fs::write(path, data);
            }
        }

        let dt = ctx.input(|i| i.stable_dt).max(0.001);
        self.fps_smooth = self.fps_smooth * 0.9 + (1.0 / dt) * 0.1;
        if self.last_ram_check.elapsed() >= Duration::from_secs(1) {
            self.cached_ram_mb = current_process_ram_mb();
            self.last_ram_check = Instant::now();
        }

        let pqc_connected = matches!(self.controller.session, SessionMode::Connected(_));
        titlebar::render_dark_titlebar(ui, pqc_connected);
        if pqc_connected {
            ctx.request_repaint_after(Duration::from_millis(50));
        }

        let banner = self.controller.banner_message.clone();
        let data_root = self.controller.data_root.clone();
        let ram_mb = self.cached_ram_mb;
        let fps = self.fps_smooth;

        match &mut self.controller.session {
            SessionMode::Disconnected | SessionMode::Connecting(_) => {
                auth_view::render_auth_screen(&mut self.controller, ui, ram_mb, fps);
            }
            SessionMode::Connected(sess) => {
                handle_global_shortcuts(sess, &ctx);

                if sess.settings_tab.is_some() {
                    if settings_overlay::render_settings_overlay(sess, ui, ram_mb, fps) {
                        self.controller.logout();
                    }
                } else {
                    server_rail::render_server_rail(sess, ui);
                    channel_sidebar::render_channel_sidebar(sess, ui);

                    let is_dm = sess
                        .channels
                        .iter()
                        .find(|c| c.id == sess.selected_channel)
                        .is_some_and(|c| c.kind == ChannelKind::DirectMessage);

                    if !sess.show_voice_stage && sess.show_member_list && !is_dm {
                        member_list::render_member_list(sess, ui, &data_root);
                    }

                    if sess.show_voice_stage {
                        voice_stage::render_voice_stage(sess, ui);
                    } else {
                        chat_view::render_chat_stage(sess, &self.image_cache, ui, &banner);
                    }

                    modals::render_workspace_modals(sess, &ctx, &data_root);
                }
            }
        }
    }
}

fn handle_global_shortcuts(sess: &mut ActiveSession, ctx: &egui::Context) {
    if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::K)) {
        sess.show_quick_switcher = !sess.show_quick_switcher;
    }
    if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && i.key_pressed(egui::Key::M)) {
        let next = !sess.me.muted;
        if let Some(ref voice) = sess.voice {
            voice.set_muted(next);
        }
        sess.conn.send(ControlClientFrame::SetVoiceFlags {
            muted: next,
            deafened: sess.me.deafened,
        });
    }
    if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && i.key_pressed(egui::Key::D)) {
        let next = !sess.me.deafened;
        if let Some(ref voice) = sess.voice {
            voice.set_deafened(next);
        }
        sess.conn.send(ControlClientFrame::SetVoiceFlags {
            muted: sess.me.muted,
            deafened: next,
        });
    }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        sess.show_quick_switcher = false;
        sess.show_pinned_popover = false;
        sess.show_quantum_modal = false;
        sess.selected_profile_popover = None;
        sess.reply_to = None;
        sess.editing_message = None;
    }
    if sess.push_to_talk
        && !ctx.egui_wants_keyboard_input()
        && let Some(ref voice) = sess.voice
    {
        let held = ctx.input(|i| i.key_down(egui::Key::V));
        voice.set_ptt_pressed(held);
    }
}

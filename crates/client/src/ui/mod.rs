pub mod auth_view;
pub mod cache;
pub mod chat;
pub mod icons;
pub mod markdown;
pub mod mascot;
pub mod member_list;
pub mod modals;
pub mod server_rail;
pub mod settings_overlay;
pub mod sidebar;
pub mod theme;
pub mod titlebar;
pub mod voice_stage;

use crate::ui::cache::UiCaches;
use crate::ui::theme::{apply_cescord_theme, current_process_ram_mb};
use cescord_client_core::core::state::{ActiveSession, AppController, BgOpResult, SessionMode};
use cescord_crypto::identity::format_fingerprint_short;
use cescord_proto::{ChannelKind, ControlClientFrame};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;

/// Thin `eframe::App` shell: delegates all networking, E2EE, & state transitions to `cescord-client-core`.
pub struct CesCordApp {
    controller: AppController,
    caches: UiCaches,
    last_ram_check: Instant,
    cached_ram_mb: f64,
    fps_smooth: f32,
}

impl CesCordApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: Arc<Runtime>, data_root: PathBuf) -> Self {
        Self::new_headless(&cc.egui_ctx, rt, data_root)
    }

    pub fn new_headless(ctx: &egui::Context, rt: Arc<Runtime>, data_root: PathBuf) -> Self {
        apply_cescord_theme(ctx);
        let controller = AppController::new(rt, data_root);
        let wake_ctx = ctx.clone();
        controller.install_wakeup_callback(Arc::new(move || {
            wake_ctx.request_repaint();
        }));
        Self {
            controller,
            caches: UiCaches::default(),
            last_ram_check: Instant::now() - Duration::from_secs(5),
            cached_ram_mb: current_process_ram_mb(),
            fps_smooth: 60.0,
        }
    }

    pub fn controller(&self) -> &AppController {
        &self.controller
    }

    pub fn controller_mut(&mut self) -> &mut AppController {
        &mut self.controller
    }

    pub fn ui_caches_empty(&self) -> bool {
        self.caches.is_empty()
    }

    pub fn render_ui(&mut self, ui: &mut egui::Ui) {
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
            self.caches.insert_image(img.hash, tex);
        }

        if !save_dialogs.is_empty()
            && let SessionMode::Connected(ref sess) = self.controller.session
        {
            for (fname, data) in save_dialogs {
                spawn_save_file_dialog(sess, fname, data);
            }
        }

        let dt = ctx.input(|i| i.stable_dt).max(0.001);
        self.fps_smooth = self.fps_smooth * 0.9 + (1.0 / dt) * 0.1;
        if self.last_ram_check.elapsed() >= Duration::from_secs(1) {
            self.cached_ram_mb = current_process_ram_mb();
            self.last_ram_check = Instant::now();
        }

        let pqc_connected = matches!(self.controller.session, SessionMode::Connected(_));
        if !pqc_connected && !self.caches.is_empty() {
            self.caches.clear();
        }
        titlebar::render_dark_titlebar(ui, pqc_connected);

        let needs_anim_repaint = match &self.controller.session {
            SessionMode::Connecting(_) => true,
            SessionMode::Disconnected => self.controller.next_reconnect_at.is_some(),
            SessionMode::Connected(sess) => {
                sess.ui.show_voice_stage
                    || sess.mic_test_active
                    || !sess.typing_users.is_empty()
                    || matches!(
                        sess.ui.settings_tab,
                        Some(
                            cescord_client_core::core::state::SettingsTab::VoiceAudio
                                | cescord_client_core::core::state::SettingsTab::QuantumSecurity
                        )
                    )
                    || sess.voice.as_ref().is_some_and(|v| v.any_activity())
            }
        };
        if needs_anim_repaint {
            ctx.request_repaint_after(Duration::from_millis(80));
        }

        let mut banner = self.controller.banner_message.clone();
        let data_root = self.controller.data_root.clone();
        let hosted_info = self
            .controller
            .local_server
            .as_ref()
            .map(|p| (p.bind_tcp_addr.clone(), p.udp_port, p.allow_lan));
        let ram_mb = self.cached_ram_mb;
        let fps = self.fps_smooth;

        match &mut self.controller.session {
            SessionMode::Disconnected | SessionMode::Connecting(_) => {
                auth_view::render_auth_screen(&mut self.controller, ui, ram_mb, fps);
            }
            SessionMode::Connected(sess) => {
                handle_global_shortcuts(sess, &ctx);

                if sess.ui.settings_tab.is_some() {
                    let logout = settings_overlay::render_settings_overlay(
                        sess,
                        ui,
                        ram_mb,
                        fps,
                        hosted_info.as_ref(),
                        &mut banner,
                    );
                    if banner.is_none() {
                        self.controller.banner_message = None;
                    }
                    if logout {
                        self.controller.logout();
                        self.caches.clear();
                    }
                } else {
                    server_rail::render_server_rail(sess, ui);
                    sidebar::render_channel_sidebar(sess, ui);

                    let is_dm = sess
                        .channels
                        .iter()
                        .find(|c| c.id == sess.selected_channel)
                        .is_some_and(|c| c.kind == ChannelKind::DirectMessage);

                    if !sess.ui.show_voice_stage && sess.ui.show_member_list && !is_dm {
                        member_list::render_member_list(sess, ui, &data_root);
                    } else if sess.ui.selected_profile_popover.is_some() {
                        member_list::render_profile_popover(sess, ui, &data_root);
                    }

                    if sess.ui.show_voice_stage {
                        voice_stage::render_voice_stage(sess, ui, &mut banner);
                    } else {
                        chat::render_chat_stage(sess, &mut self.caches, ui, &mut banner);
                    }
                    if banner.is_none() {
                        self.controller.banner_message = None;
                    }

                    modals::render_workspace_modals(sess, &ctx, &data_root, hosted_info.as_ref());
                }
            }
        }
    }
}

impl eframe::App for CesCordApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }
}

pub(crate) fn spawn_save_file_dialog(
    sess: &ActiveSession,
    fname: String,
    data: cescord_client_core::Zeroizing<Vec<u8>>,
) {
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);
    sess.rt_handle.spawn(async move {
        if let Some(handle) = rfd::AsyncFileDialog::new()
            .set_file_name(&fname)
            .save_file()
            .await
            && let Err(e) = handle.write(&data).await
        {
            let _ = tx
                .send_worker_async(BgOpResult::Error(format!("Failed to save file: {e}")))
                .await;
            cescord_client_core::notify_wakeup_slot(&wakeup);
        }
    });
}

fn handle_global_shortcuts(sess: &mut ActiveSession, ctx: &egui::Context) {
    if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::K)) {
        sess.ui.show_quick_switcher = !sess.ui.show_quick_switcher;
    }
    if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && i.key_pressed(egui::Key::M)) {
        let next = !sess.me.muted;
        sess.me.muted = next;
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
        sess.me.deafened = next;
        if let Some(ref voice) = sess.voice {
            voice.set_deafened(next);
        }
        sess.conn.send(ControlClientFrame::SetVoiceFlags {
            muted: sess.me.muted,
            deafened: next,
        });
    }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        sess.ui.show_quick_switcher = false;
        sess.ui.show_pinned_popover = false;
        sess.ui.show_quantum_modal = false;
        sess.ui.show_dm_safety_modal = false;
        sess.ui.show_soundboard_bar = false;
        sess.ui.show_self_status_menu = false;
        sess.ui.show_create_guild = false;
        sess.ui.show_create_channel = false;
        sess.ui.confirm_delete_channel = None;
        sess.ui.selected_profile_popover = None;
        sess.ui.reply_to = None;
        sess.ui.editing_message = None;
    }
    if let Some(ref voice) = sess.voice {
        if sess.push_to_talk {
            let focused = ctx.input(|i| i.focused);
            let typing = ctx.egui_wants_keyboard_input();
            let held = focused && !typing && ctx.input(|i| i.key_down(egui::Key::V));
            voice.set_ptt_pressed(held);
        } else {
            voice.set_ptt_pressed(false);
        }
    }
}

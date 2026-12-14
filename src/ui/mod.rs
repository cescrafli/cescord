pub mod channel_sidebar;
pub mod chat_view;
pub mod icons;
pub mod markdown;
pub mod mascot;
pub mod member_list;
pub mod server_rail;
pub mod settings_overlay;
pub mod theme;
pub mod titlebar;
pub mod voice_stage;

use crate::audio::VoiceEngine;
use crate::client_net::{AuthRequest, ClientConnection, ClientEvent, connect_client};
use crate::crypto::hybrid_pqc::{format_fingerprint_hex, format_fingerprint_short};
use crate::protocol::{
    AttachmentMeta, ChannelId, ChannelInfo, ChannelKind, ChatMessage, ClientFrame, GuildId,
    GuildInfo, MessageId, ServerFrame, UserId, UserProfile,
};
use crate::server::{ServerConfig, ServerHandle, start_server};
use crate::storage::{SavedClientSession, TofuTrustStore};
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_QUANTUM, BG_COMPOSER, BG_FLOATING, BG_PRIMARY,
    BG_SECONDARY, BG_TERTIARY, STATUS_DND, STATUS_ONLINE, TEXT_MUTED, TEXT_PRIMARY,
    apply_cescord_theme, current_process_ram_mb,
};
use egui::{Button, CentralPanel, Color32, Frame, RichText, Sense, Stroke, Vec2};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

#[derive(PartialEq, Eq)]
pub(crate) enum AuthTab {
    Login,
    Register,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewMode {
    Home,
    Guild(GuildId),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsTab {
    Account,
    VoiceAudio,
    QuantumSecurity,
}

#[derive(Clone, Debug)]
pub(crate) struct TofuConflict {
    pub addr: String,
    pub expected: [u8; 32],
    pub received: [u8; 32],
    pub pending_auth: AuthRequest,
}

pub(crate) enum SessionMode {
    Disconnected,
    Connecting(String),
    Connected(Box<ActiveSession>),
}

pub(crate) struct ActiveSession {
    pub conn: ClientConnection,
    pub server_addr: String,
    pub server_name: String,
    pub me: UserProfile,
    pub guilds: Vec<GuildInfo>,
    pub channels: Vec<ChannelInfo>,
    pub users: Vec<UserProfile>,
    pub messages: HashMap<ChannelId, Vec<ChatMessage>>,
    pub unread_counts: HashMap<ChannelId, u32>,
    pub view_mode: ViewMode,
    pub selected_guild: GuildId,
    pub selected_channel: ChannelId,
    pub show_voice_stage: bool,
    pub show_member_list: bool,
    pub collapsed_categories: HashSet<String>,
    pub reply_to: Option<MessageId>,
    pub editing_message: Option<(ChannelId, MessageId)>,
    pub editing_draft: String,
    pub draft: String,
    pub status_draft: String,
    pub search_query: String,
    pub typing_users: HashMap<(UserId, ChannelId), (String, Instant)>,
    pub last_typing_sent: Instant,
    pub vad_threshold: f32,
    pub mic_gain: f32,
    pub push_to_talk: bool,
    pub mic_test_active: bool,
    pub audio_inputs_cache: Vec<String>,
    pub audio_outputs_cache: Vec<String>,
    pub selected_input_device: Option<String>,
    pub selected_output_device: Option<String>,
    pub latency_ms: u64,
    pub rekey_epoch: u32,
    pub voice: Option<VoiceEngine>,
    pub settings_tab: Option<SettingsTab>,
    pub show_quantum_modal: bool,
    pub show_pinned_popover: bool,
    pub show_soundboard_bar: bool,
    pub show_self_status_menu: bool,
    pub show_quick_switcher: bool,
    pub quick_switcher_query: String,
    pub selected_profile_popover: Option<UserId>,
    pub show_create_guild: bool,
    pub new_guild_name: String,
    pub new_guild_motto: String,
    pub show_create_channel: bool,
    pub new_channel_category: String,
    pub new_channel_name: String,
    pub new_channel_kind: ChannelKind,
    pub new_channel_topic: String,
    pub next_transfer_id: u64,
    pub pending_attachment_name: Option<String>,
    pub pending_attachment_meta: Option<AttachmentMeta>,
    pub image_cache: HashMap<[u8; 32], egui::TextureHandle>,
    pub requested_attachments: HashMap<[u8; 32], bool>,
    pub file_downloads: HashMap<[u8; 32], (String, Vec<u8>)>,
    pub pending_save_dialog_hash: Option<[u8; 32]>,
}

pub struct CesCordApp {
    pub(crate) rt: Arc<Runtime>,
    pub(crate) data_root: PathBuf,
    pub(crate) embedded_server: Option<ServerHandle>,
    pub(crate) event_tx: mpsc::UnboundedSender<ClientEvent>,
    pub(crate) event_rx: mpsc::UnboundedReceiver<ClientEvent>,

    // Auth / setup form state
    pub(crate) auth_tab: AuthTab,
    pub(crate) server_addr_input: String,
    pub(crate) username_input: String,
    pub(crate) display_name_input: String,
    pub(crate) password_input: String,
    pub(crate) duck_color_rgb: [u8; 3],
    pub(crate) saved_session: Option<SavedClientSession>,
    pub(crate) banner_message: Option<(String, bool)>,
    pub(crate) tofu_conflict: Option<TofuConflict>,
    pub(crate) pending_conn: Option<ClientConnection>,
    pub(crate) pending_auth: Option<AuthRequest>,
    pub(crate) session: SessionMode,

    // Telemetry
    pub(crate) last_ram_check: Instant,
    pub(crate) cached_ram_mb: f64,
    pub(crate) fps_smooth: f32,
}

impl CesCordApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: Arc<Runtime>, data_root: PathBuf) -> Self {
        apply_cescord_theme(&cc.egui_ctx);
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let saved_session = TofuTrustStore::open(&data_root.join("client"))
            .ok()
            .and_then(|s| s.load_last_session().ok().flatten());

        let (auth_tab, server_addr_input, username_input) = if let Some(ref saved) = saved_session {
            (
                AuthTab::Login,
                saved.server_addr.clone(),
                saved.username.clone(),
            )
        } else {
            (AuthTab::Register, "127.0.0.1:4242".into(), "cescr".into())
        };

        Self {
            rt,
            data_root,
            embedded_server: None,
            event_tx,
            event_rx,
            auth_tab,
            server_addr_input,
            username_input,
            display_name_input: "Bos Bebek".into(),
            password_input: String::new(),
            duck_color_rgb: [245, 195, 65],
            saved_session,
            banner_message: None,
            tofu_conflict: None,
            pending_conn: None,
            pending_auth: None,
            session: SessionMode::Disconnected,
            last_ram_check: Instant::now() - Duration::from_secs(5),
            cached_ram_mb: current_process_ram_mb(),
            fps_smooth: 60.0,
        }
    }

    pub(crate) fn build_auth_request(&self) -> Result<AuthRequest, String> {
        if self.username_input.trim().is_empty() || self.password_input.is_empty() {
            return Err("Username dan password wajib diisi.".into());
        }
        match self.auth_tab {
            AuthTab::Login => Ok(AuthRequest::Login {
                username: self.username_input.trim().to_string(),
                password: self.password_input.clone(),
            }),
            AuthTab::Register => Ok(AuthRequest::Register {
                username: self.username_input.trim().to_string(),
                display_name: self.display_name_input.trim().to_string(),
                password: self.password_input.clone(),
                duck_color: self.duck_color_rgb,
            }),
        }
    }

    pub(crate) fn ensure_local_server(&mut self) -> Result<(), String> {
        if self.embedded_server.is_some() {
            return Ok(());
        }
        let server_dir = self.data_root.join("server");
        let handle = self.rt.block_on(async {
            let primary = ServerConfig {
                tcp_bind: "127.0.0.1:4242".parse().unwrap(),
                udp_bind: "127.0.0.1:0".parse().unwrap(),
                data_dir: server_dir.clone(),
                server_name: "CesCord HQ".into(),
            };
            match start_server(primary).await {
                Ok(h) => Ok(h),
                Err(_) => {
                    let fallback = ServerConfig {
                        tcp_bind: "127.0.0.1:0".parse().unwrap(),
                        udp_bind: "127.0.0.1:0".parse().unwrap(),
                        data_dir: server_dir,
                        server_name: "CesCord HQ".into(),
                    };
                    start_server(fallback).await
                }
            }
        })?;
        self.server_addr_input = handle.tcp_addr.to_string();
        self.embedded_server = Some(handle);
        Ok(())
    }

    pub(crate) fn start_local_server_and_connect(&mut self) {
        let auth = match self.build_auth_request() {
            Ok(a) => a,
            Err(e) => {
                self.banner_message = Some((e, true));
                return;
            }
        };
        if let Err(e) = self.ensure_local_server() {
            self.banner_message = Some((format!("Gagal menyalakan server lokal: {e}"), true));
            return;
        }
        self.begin_connect(auth, false);
    }

    pub(crate) fn quick_resume_saved_session(&mut self, host_local_first: bool) {
        let Some(saved) = self.saved_session.clone() else {
            return;
        };
        if host_local_first && saved.server_addr.starts_with("127.0.0.1:") {
            let _ = self.ensure_local_server();
        } else {
            self.server_addr_input = saved.server_addr;
        }
        self.begin_connect(AuthRequest::LoginWithToken { token: saved.token }, false);
    }

    pub(crate) fn begin_connect(&mut self, auth: AuthRequest, accept_changed_tofu: bool) {
        let addr = self.server_addr_input.trim().to_string();
        if addr.is_empty() {
            self.banner_message = Some(("Alamat server tidak boleh kosong.".into(), true));
            return;
        }
        self.banner_message = None;
        self.tofu_conflict = None;
        self.pending_conn = None;
        self.pending_auth = Some(auth.clone());
        self.session = SessionMode::Connecting(addr.clone());

        let tx = self.event_tx.clone();
        let client_dir = self.data_root.join("client");
        self.rt.spawn(async move {
            let store = TofuTrustStore::open(&client_dir).ok();
            match connect_client(&addr, auth, store.as_ref(), accept_changed_tofu, tx.clone()).await {
                Ok(conn) => {
                    let _ = tx.send(ClientEvent::Connected(conn));
                }
                Err(err) => {
                    let _ = tx.send(ClientEvent::Disconnected(err));
                }
            }
        });
    }

    fn process_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                ClientEvent::Connected(conn) => {
                    if let SessionMode::Connected(ref mut sess) = self.session {
                        sess.conn = conn;
                    } else {
                        self.pending_conn = Some(conn);
                    }
                }
                ClientEvent::HandshakeInfo { .. } => {}
                ClientEvent::TofuMismatch { expected, received } => {
                    if let Some(auth) = self.pending_auth.clone() {
                        self.tofu_conflict = Some(TofuConflict {
                            addr: self.server_addr_input.clone(),
                            expected,
                            received,
                            pending_auth: auth,
                        });
                    }
                    self.session = SessionMode::Disconnected;
                }
                ClientEvent::LatencyMs(ms) => {
                    if let SessionMode::Connected(ref mut sess) = self.session {
                        sess.latency_ms = ms;
                    }
                }
                ClientEvent::RekeyEpoch(epoch) => {
                    if let SessionMode::Connected(ref mut sess) = self.session {
                        sess.rekey_epoch = epoch;
                    }
                }
                ClientEvent::Voice(payload) => {
                    if let SessionMode::Connected(ref mut sess) = self.session
                        && let Some(ref voice) = sess.voice
                    {
                        voice.push_remote_payload(payload);
                    }
                }
                ClientEvent::Disconnected(reason) => {
                    if self.tofu_conflict.is_none() {
                        self.banner_message = Some((reason, true));
                    }
                    self.pending_conn = None;
                    self.session = SessionMode::Disconnected;
                }
                ClientEvent::Server(frame) => {
                    self.handle_server_frame(ctx, frame);
                }
            }
        }
    }

    fn handle_server_frame(&mut self, ctx: &egui::Context, frame: ServerFrame) {
        match frame {
            ServerFrame::AuthOk { user, snapshot, .. } => {
                let Some(conn) = self.pending_conn.take() else {
                    self.banner_message = Some(("Koneksi terputus saat init sesi.".into(), true));
                    self.session = SessionMode::Disconnected;
                    return;
                };
                self.saved_session = TofuTrustStore::open(&self.data_root.join("client"))
                    .ok()
                    .and_then(|s| s.load_last_session().ok().flatten());

                let mut messages: HashMap<ChannelId, Vec<ChatMessage>> = HashMap::new();
                for m in snapshot.recent_messages {
                    messages.entry(m.channel_id).or_default().push(m);
                }
                let selected_guild = snapshot.guilds.first().map(|g| g.id).unwrap_or(1);
                let selected_channel = snapshot
                    .channels
                    .iter()
                    .find(|c| {
                        c.guild_id == selected_guild
                            && c.kind == ChannelKind::WarungTeks
                            && c.name == "general"
                    })
                    .or_else(|| {
                        snapshot
                            .channels
                            .iter()
                            .find(|c| c.guild_id == selected_guild && c.kind == ChannelKind::WarungTeks)
                    })
                    .map(|c| c.id)
                    .unwrap_or(1);

                let status_draft = user.status_line.clone();
                let voice = VoiceEngine::start(conn.voice_tx.clone());

                self.banner_message = None;
                self.session = SessionMode::Connected(Box::new(ActiveSession {
                    conn,
                    server_addr: self.server_addr_input.clone(),
                    server_name: snapshot.server_name,
                    me: user,
                    guilds: snapshot.guilds,
                    channels: snapshot.channels,
                    users: snapshot.users,
                    messages,
                    unread_counts: HashMap::new(),
                    view_mode: ViewMode::Guild(selected_guild),
                    selected_guild,
                    selected_channel,
                    show_voice_stage: false,
                    show_member_list: true,
                    collapsed_categories: HashSet::new(),
                    reply_to: None,
                    editing_message: None,
                    editing_draft: String::new(),
                    draft: String::new(),
                    status_draft,
                    search_query: String::new(),
                    typing_users: HashMap::new(),
                    last_typing_sent: Instant::now() - Duration::from_secs(5),
                    vad_threshold: 0.015,
                    mic_gain: 1.0,
                    push_to_talk: false,
                    mic_test_active: false,
                    audio_inputs_cache: Vec::new(),
                    audio_outputs_cache: Vec::new(),
                    selected_input_device: None,
                    selected_output_device: None,
                    latency_ms: 0,
                    rekey_epoch: 0,
                    voice: Some(voice),
                    settings_tab: None,
                    show_quantum_modal: false,
                    show_pinned_popover: false,
                    show_soundboard_bar: false,
                    show_self_status_menu: false,
                    show_quick_switcher: false,
                    quick_switcher_query: String::new(),
                    selected_profile_popover: None,
                    show_create_guild: false,
                    new_guild_name: String::new(),
                    new_guild_motto: String::new(),
                    show_create_channel: false,
                    new_channel_category: "TEXT CHANNELS".into(),
                    new_channel_name: String::new(),
                    new_channel_kind: ChannelKind::WarungTeks,
                    new_channel_topic: String::new(),
                    next_transfer_id: 1,
                    pending_attachment_name: None,
                    pending_attachment_meta: None,
                    image_cache: HashMap::new(),
                    requested_attachments: HashMap::new(),
                    file_downloads: HashMap::new(),
                    pending_save_dialog_hash: None,
                }));
            }
            ServerFrame::AuthError(err) | ServerFrame::ActionError(err) => {
                self.banner_message = Some((err, true));
                if !matches!(self.session, SessionMode::Connected(_)) {
                    self.session = SessionMode::Disconnected;
                }
            }
            ServerFrame::Kicked(reason) => {
                self.banner_message = Some((reason, true));
                self.session = SessionMode::Disconnected;
            }
            ServerFrame::MessageAdded(msg) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let is_current = sess.selected_channel == msg.channel_id && !sess.show_voice_stage;
                    if !is_current && msg.sender_id != sess.me.id {
                        *sess.unread_counts.entry(msg.channel_id).or_insert(0) += 1;
                    }
                    sess.typing_users.remove(&(msg.sender_id, msg.channel_id));
                    sess.messages.entry(msg.channel_id).or_default().push(msg);
                }
            }
            ServerFrame::MessageEdited {
                channel_id,
                message_id,
                new_body,
                edited_at_ms,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session
                    && let Some(list) = sess.messages.get_mut(&channel_id)
                    && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
                {
                    msg.body = new_body;
                    msg.edited_at_ms = Some(edited_at_ms);
                }
            }
            ServerFrame::MessagePinned {
                channel_id,
                message_id,
                pinned,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session
                    && let Some(list) = sess.messages.get_mut(&channel_id)
                    && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
                {
                    msg.pinned = pinned;
                }
            }
            ServerFrame::MessageDeleted {
                channel_id,
                message_id,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session
                    && let Some(list) = sess.messages.get_mut(&channel_id)
                {
                    list.retain(|m| m.id != message_id);
                }
            }
            ServerFrame::ReactionUpdated {
                channel_id,
                message_id,
                reactions,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session
                    && let Some(list) = sess.messages.get_mut(&channel_id)
                    && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
                {
                    msg.reactions = reactions;
                }
            }
            ServerFrame::UserTyping {
                channel_id,
                user_id,
                display_name,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session
                    && user_id != sess.me.id
                {
                    sess.typing_users
                        .insert((user_id, channel_id), (display_name, Instant::now()));
                }
            }
            ServerFrame::DmOpened { channel, messages } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let cid = channel.id;
                    if !sess.channels.iter().any(|c| c.id == cid) {
                        sess.channels.push(channel);
                    }
                    sess.messages.insert(cid, messages);
                    sess.view_mode = ViewMode::Home;
                    sess.selected_channel = cid;
                    sess.show_voice_stage = false;
                    sess.unread_counts.remove(&cid);
                }
            }
            ServerFrame::GuildCreated(g) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    sess.selected_guild = g.id;
                    sess.view_mode = ViewMode::Guild(g.id);
                    sess.guilds.push(g);
                }
            }
            ServerFrame::ChannelCreated(ch) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    if ch.kind == ChannelKind::WarungTeks && ch.guild_id == sess.selected_guild {
                        sess.selected_channel = ch.id;
                        sess.show_voice_stage = false;
                    }
                    sess.channels.push(ch);
                }
            }
            ServerFrame::ChannelDeleted(cid) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    sess.channels.retain(|c| c.id != cid);
                    if sess.selected_channel == cid {
                        sess.selected_channel = sess
                            .channels
                            .iter()
                            .find(|c| {
                                c.guild_id == sess.selected_guild && c.kind == ChannelKind::WarungTeks
                            })
                            .map(|c| c.id)
                            .unwrap_or(0);
                    }
                }
            }
            ServerFrame::PresenceUpdated(users) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    if let Some(updated_me) = users.iter().find(|u| u.id == sess.me.id) {
                        sess.me = updated_me.clone();
                    }
                    sess.users = users;
                }
            }
            ServerFrame::OlderMessages {
                channel_id,
                mut messages,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let list = sess.messages.entry(channel_id).or_default();
                    let existing_min = list.first().map(|m| m.id).unwrap_or(u64::MAX);
                    messages.retain(|m| m.id < existing_min);
                    messages.append(list);
                    *list = messages;
                }
            }
            ServerFrame::AttachmentUploaded {
                transfer_id: _,
                meta,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    sess.pending_attachment_name = Some(meta.filename.clone());
                    sess.pending_attachment_meta = Some(meta);
                }
            }
            ServerFrame::AttachmentData {
                hash,
                filename,
                mime,
                bytes,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    if mime.starts_with("image/")
                        && let Ok(img) = image::load_from_memory(&bytes)
                    {
                        let rgba = img.to_rgba8();
                        let size = [rgba.width() as usize, rgba.height() as usize];
                        let color_img = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                        let tex = ctx.load_texture(
                            format!("att_{}", format_fingerprint_short(&hash)),
                            color_img,
                            egui::TextureOptions::LINEAR,
                        );
                        sess.image_cache.insert(hash, tex);
                    }
                    sess.file_downloads.insert(hash, (filename, bytes));
                    if sess.pending_save_dialog_hash == Some(hash) {
                        sess.pending_save_dialog_hash = None;
                        if let Some((fname, data)) = sess.file_downloads.get(&hash)
                            && let Some(path) = rfd::FileDialog::new().set_file_name(fname).save_file()
                        {
                            let _ = std::fs::write(path, data);
                        }
                    }
                }
            }
            ServerFrame::Snapshot(snap) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    sess.guilds = snap.guilds;
                    sess.channels = snap.channels;
                    sess.users = snap.users;
                }
            }
            ServerFrame::AttachmentUploadReady { .. } | ServerFrame::Pong(_) | ServerFrame::RekeyAck => {}
        }
    }
}

impl eframe::App for CesCordApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.process_events(&ctx);

        let dt = ctx.input(|i| i.stable_dt).max(0.001);
        self.fps_smooth = self.fps_smooth * 0.9 + (1.0 / dt) * 0.1;
        if self.last_ram_check.elapsed() >= Duration::from_secs(1) {
            self.cached_ram_mb = current_process_ram_mb();
            self.last_ram_check = Instant::now();
        }

        let pqc_connected = matches!(self.session, SessionMode::Connected(_));
        titlebar::render_dark_titlebar(ui, pqc_connected);

        if pqc_connected {
            ctx.request_repaint_after(Duration::from_millis(50));
        }

        let banner = self.banner_message.clone();
        let ram_mb = self.cached_ram_mb;
        let fps = self.fps_smooth;

        match &mut self.session {
            SessionMode::Disconnected | SessionMode::Connecting(_) => {
                render_auth_screen(self, ui);
            }
            SessionMode::Connected(sess) => {
                handle_global_shortcuts(sess, &ctx);

                if sess.settings_tab.is_some() {
                    let logout = settings_overlay::render_settings_overlay(sess, ui, ram_mb, fps);
                    if logout {
                        if let Ok(store) = TofuTrustStore::open(&self.data_root.join("client")) {
                            let _ = store.clear_last_session();
                        }
                        self.saved_session = None;
                        self.session = SessionMode::Disconnected;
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
                        member_list::render_member_list(sess, ui);
                    }

                    if sess.show_voice_stage {
                        voice_stage::render_voice_stage(sess, ui);
                    } else {
                        chat_view::render_chat_stage(sess, ui, &banner);
                    }

                    render_workspace_modals(sess, &ctx);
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
        sess.conn.send(ClientFrame::SetVoiceFlags {
            muted: next,
            deafened: sess.me.deafened,
        });
    }
    if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && i.key_pressed(egui::Key::D)) {
        let next = !sess.me.deafened;
        if let Some(ref voice) = sess.voice {
            voice.set_deafened(next);
        }
        sess.conn.send(ClientFrame::SetVoiceFlags {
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

fn render_workspace_modals(sess: &mut ActiveSession, ctx: &egui::Context) {
    if sess.show_quick_switcher {
        let mut open = sess.show_quick_switcher;
        egui::Window::new("Quick Switcher (Ctrl+K)")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(380.0)
            .frame(Frame::NONE.fill(BG_FLOATING).corner_radius(10.0).inner_margin(14.0))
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
                        .add_sized([ui.available_width(), 28.0], Button::new(label).fill(BG_SECONDARY))
                        .clicked()
                    {
                        if ch.kind == ChannelKind::WarungSuara {
                            sess.conn.send(ClientFrame::JoinVoice { channel_id: ch.id });
                            sess.show_voice_stage = true;
                        } else if ch.kind == ChannelKind::DirectMessage {
                            sess.view_mode = ViewMode::Home;
                            sess.selected_channel = ch.id;
                            sess.show_voice_stage = false;
                        } else {
                            sess.view_mode = ViewMode::Guild(ch.guild_id);
                            sess.selected_guild = ch.guild_id;
                            sess.selected_channel = ch.id;
                            sess.show_voice_stage = false;
                        }
                        sess.unread_counts.remove(&ch.id);
                        sess.quick_switcher_query.clear();
                        sess.show_quick_switcher = false;
                    }
                }
            });
        sess.show_quick_switcher = open;
    }

    if sess.show_quantum_modal {
        let mut open = sess.show_quantum_modal;
        let (short_fp, hex_fp) = format_fp_details(&sess.conn.server_fingerprint);
        egui::Window::new("Quantum Shield Inspector")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .frame(Frame::NONE.fill(BG_FLOATING).corner_radius(10.0).inner_margin(14.0))
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("HYBRID CLASSICAL + POST-QUANTUM ACTIVE")
                        .strong()
                        .color(ACCENT_QUANTUM),
                );
                ui.separator();
                ui.label(format!("Server: {}", sess.server_addr));
                ui.label("KEM: X25519 + NIST FIPS 203 ML-KEM-768");
                ui.label("Signatures: Ed25519 + NIST FIPS 204 ML-DSA-65");
                ui.label("Cipher: ChaCha20-Poly1305 256-bit (BLAKE3 KDF)");
                ui.label(format!("Key Ratchet Epoch: #{}", sess.rekey_epoch));
                ui.add_space(4.0);
                ui.label(RichText::new(format!("TOFU Fingerprint: {short_fp}")).strong());
                ui.label(RichText::new(hex_fp).monospace().size(10.5).color(TEXT_MUTED));
                ui.add_space(6.0);
                if ui.add(Button::new("Rotate Session Keys Now").fill(ACCENT_BLURPLE)).clicked() {
                    sess.conn.send(ClientFrame::RekeyNotice);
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
            .frame(Frame::NONE.fill(BG_FLOATING).corner_radius(10.0).inner_margin(14.0))
            .show(ctx, |ui| {
                ui.label("Server Name:");
                ui.text_edit_singleline(&mut sess.new_guild_name);
                ui.label("Motto / Description:");
                ui.text_edit_singleline(&mut sess.new_guild_motto);
                if ui.add(Button::new("Create").fill(ACCENT_BLURPLE)).clicked() {
                    sess.conn.send(ClientFrame::CreateGuild {
                        name: sess.new_guild_name.clone(),
                        motto: sess.new_guild_motto.clone(),
                    });
                    sess.new_guild_name.clear();
                    sess.new_guild_motto.clear();
                    sess.show_create_guild = false;
                    return;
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
            .frame(Frame::NONE.fill(BG_FLOATING).corner_radius(10.0).inner_margin(14.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut sess.new_channel_kind, ChannelKind::WarungTeks, "Text Channel");
                    ui.selectable_value(&mut sess.new_channel_kind, ChannelKind::WarungSuara, "Voice Channel");
                });
                ui.label("Category:");
                ui.text_edit_singleline(&mut sess.new_channel_category);
                ui.label("Channel Name:");
                ui.text_edit_singleline(&mut sess.new_channel_name);
                ui.label("Topic:");
                ui.text_edit_singleline(&mut sess.new_channel_topic);
                if ui.add(Button::new("Create Channel").fill(ACCENT_BLURPLE)).clicked() {
                    sess.conn.send(ClientFrame::CreateChannel {
                        guild_id: sess.selected_guild,
                        category: sess.new_channel_category.clone(),
                        name: sess.new_channel_name.clone(),
                        kind: sess.new_channel_kind,
                        topic: sess.new_channel_topic.clone(),
                    });
                    sess.new_channel_name.clear();
                    sess.new_channel_topic.clear();
                    sess.show_create_channel = false;
                    return;
                }
            });
        sess.show_create_channel = open;
    }
}

fn render_auth_screen(app: &mut CesCordApp, ui: &mut egui::Ui) {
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
                    app.duck_color_rgb,
                    bob,
                    false,
                    true,
                    None,
                );
                ui.ctx().request_repaint_after(Duration::from_millis(60));

                ui.label(RichText::new("Welcome to CesCord").size(24.0).strong().color(TEXT_PRIMARY));
                ui.label(
                    RichText::new("100% Pure Rust • Local Server & Storage • Hybrid Post-Quantum Security")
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

                        if let Some((msg, is_err)) = &app.banner_message {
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

                        if let Some(conflict) = app.tofu_conflict.clone() {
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
                                            app.tofu_conflict = None;
                                        }
                                        if ui.button("Trust New Key").clicked() {
                                            app.begin_connect(conflict.pending_auth, true);
                                        }
                                    });
                                });
                            ui.add_space(8.0);
                        }

                        if let Some(saved) = app.saved_session.clone() {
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
                                                app.quick_resume_saved_session(true);
                                            }
                                        });
                                    });
                                });
                            ui.add_space(10.0);
                        }

                        ui.horizontal(|ui| {
                            ui.selectable_value(&mut app.auth_tab, AuthTab::Register, "Create Account");
                            ui.selectable_value(&mut app.auth_tab, AuthTab::Login, "Log In");
                        });
                        ui.separator();

                        ui.label(RichText::new("SERVER ADDRESS (IP:PORT)").size(11.0).strong().color(TEXT_MUTED));
                        ui.add(egui::TextEdit::singleline(&mut app.server_addr_input).desired_width(f32::INFINITY));

                        ui.add_space(6.0);
                        ui.label(RichText::new("USERNAME").size(11.0).strong().color(TEXT_MUTED));
                        ui.add(egui::TextEdit::singleline(&mut app.username_input).desired_width(f32::INFINITY));

                        if app.auth_tab == AuthTab::Register {
                            ui.add_space(6.0);
                            ui.label(RichText::new("DISPLAY NAME").size(11.0).strong().color(TEXT_MUTED));
                            ui.add(egui::TextEdit::singleline(&mut app.display_name_input).desired_width(f32::INFINITY));
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("DUCK COLOR:").size(11.0).strong().color(TEXT_MUTED));
                                for (name, col) in [
                                    ("Gold", [245, 195, 65]),
                                    ("Quantum", [61, 214, 208]),
                                    ("Berry", [242, 105, 145]),
                                    ("Mint", [95, 205, 115]),
                                ] {
                                    if ui.add(Button::new(name).fill(Color32::from_rgb(col[0], col[1], col[2]))).clicked() {
                                        app.duck_color_rgb = col;
                                    }
                                }
                            });
                        }

                        ui.add_space(6.0);
                        ui.label(RichText::new("PASSWORD (ARGON2ID)").size(11.0).strong().color(TEXT_MUTED));
                        ui.add(egui::TextEdit::singleline(&mut app.password_input).password(true).desired_width(f32::INFINITY));

                        ui.add_space(12.0);
                        let connecting = matches!(app.session, SessionMode::Connecting(_));
                        ui.add_enabled_ui(!connecting, |ui| {
                            if ui
                                .add_sized(
                                    [ui.available_width(), 34.0],
                                    Button::new(RichText::new("Host Local Server & Enter").strong().color(Color32::WHITE))
                                        .fill(ACCENT_BLURPLE),
                                )
                                .clicked()
                            {
                                app.start_local_server_and_connect();
                            }
                            ui.add_space(6.0);
                            if ui
                                .add_sized(
                                    [ui.available_width(), 30.0],
                                    Button::new("Connect to Running Local/LAN Server").fill(BG_COMPOSER),
                                )
                                .clicked()
                            {
                                match app.build_auth_request() {
                                    Ok(auth) => app.begin_connect(auth, false),
                                    Err(e) => app.banner_message = Some((e, true)),
                                }
                            }
                        });

                        if let SessionMode::Connecting(addr) = &app.session {
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(format!("Hybrid Handshake X25519 + ML-KEM-768 -> {addr}..."));
                            });
                        }
                    });

                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!("RAM: {:.1} MB | FPS: {:.0}", app.cached_ram_mb, app.fps_smooth))
                        .size(11.5)
                        .color(TEXT_MUTED),
                );
            });
        });
}

pub(crate) fn send_active_message(sess: &mut ActiveSession) {
    let body = sess.draft.trim().to_string();
    let attachment = sess.pending_attachment_meta.take();
    sess.pending_attachment_name = None;
    if body.is_empty() && attachment.is_none() {
        return;
    }
    sess.conn.send(ClientFrame::SendMessage {
        channel_id: sess.selected_channel,
        body,
        reply_to: sess.reply_to.take(),
        attachment,
    });
    sess.draft.clear();
}

pub(crate) fn format_fp_details(fp: &[u8; 32]) -> (String, String) {
    (format_fingerprint_short(fp), format_fingerprint_hex(fp))
}

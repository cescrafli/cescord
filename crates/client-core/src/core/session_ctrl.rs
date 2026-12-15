use crate::audio::VoiceEngine;
use crate::core::chat_ctrl::{
    decrypt_edit_into_message, decrypt_snapshot_msg, flush_pending_messages,
    handle_attachment_data, handle_attachment_uploaded, insert_or_buffer_message,
    retry_pending_decrypts, update_reactions,
};
use crate::core::e2ee_ctrl::{
    apply_signed_epoch, ensure_channel_epoch, ingest_bundles_into_directory,
    rotate_channels_excluding_user,
};
use crate::core::state::{
    ActiveSession, AppController, AuthTab, DecodedImageReady, SessionMode, TofuConflict, ViewMode,
};
use crate::net::{AuthRequest, ClientEvent, connect_client, spawn_local_server};
use cescord_crypto::group_keys::ChannelKeyring;
use cescord_crypto::tofu::PeerTrustDirectory;
use cescord_proto::{ChannelKind, ControlServerFrame};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

impl AppController {
    pub fn new(rt: Arc<Runtime>, data_root: PathBuf) -> Self {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let saved_session = crate::store::TofuTrustStore::open(&data_root.join("client"))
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
            local_server: None,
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
            pending_identity: None,
            pending_pinned_peers: Vec::new(),
            pending_verified_safety: HashSet::new(),
            pending_conn: None,
            pending_auth: None,
            pending_connect_task: None,
            session: SessionMode::Disconnected,
        }
    }

    pub fn build_auth_request(&self) -> Result<AuthRequest, String> {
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

    pub fn ensure_local_server(&mut self) -> Result<(), String> {
        if self.local_server.is_some() {
            return Ok(());
        }
        let server_dir = self.data_root.join("server");
        let proc = spawn_local_server(&server_dir, "CesCord HQ")?;
        self.server_addr_input = proc.tcp_addr.clone();
        self.local_server = Some(proc);
        Ok(())
    }

    pub fn start_local_server_and_connect(&mut self) {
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

    pub fn quick_resume_saved_session(&mut self, host_local_first: bool) {
        let Some(saved) = self.saved_session.clone() else {
            return;
        };
        if host_local_first && saved.server_addr.starts_with("127.0.0.1:") {
            if let Err(e) = self.ensure_local_server() {
                self.banner_message = Some((format!("Gagal menyalakan server lokal: {e}"), true));
                return;
            }
        } else {
            self.server_addr_input = saved.server_addr;
        }
        self.begin_connect(
            AuthRequest::LoginWithToken {
                username: saved.username,
                token: saved.token,
            },
            false,
        );
    }

    pub fn begin_connect(&mut self, auth: AuthRequest, accept_changed_tofu: bool) {
        let addr = self.server_addr_input.trim().to_string();
        if addr.is_empty() {
            self.banner_message = Some(("Alamat server tidak boleh kosong.".into(), true));
            return;
        }
        if let Some(prev) = self.pending_connect_task.take() {
            prev.abort();
        }
        self.banner_message = None;
        self.tofu_conflict = None;
        self.pending_conn = None;
        self.pending_identity = None;
        self.pending_pinned_peers.clear();
        self.pending_verified_safety.clear();
        self.pending_auth = Some(auth.clone());
        self.session = SessionMode::Connecting(addr.clone());

        let tx = self.event_tx.clone();
        let client_dir = self.data_root.join("client");
        let handle = self.rt.spawn(async move {
            let store = crate::store::TofuTrustStore::open(&client_dir).ok();
            match connect_client(&addr, auth, store.as_ref(), accept_changed_tofu, tx.clone()).await
            {
                Ok(_conn) => {}
                Err(err) => {
                    let _ = tx.send(ClientEvent::Disconnected(err));
                }
            }
        });
        self.pending_connect_task = Some(handle);
    }

    pub fn logout(&mut self) {
        if let Some(prev) = self.pending_connect_task.take() {
            prev.abort();
        }
        if let Ok(store) = crate::store::TofuTrustStore::open(&self.data_root.join("client")) {
            let _ = store.clear_last_session();
        }
        self.saved_session = None;
        self.pending_conn = None;
        self.session = SessionMode::Disconnected;
    }

    pub fn process_events(&mut self) -> (Vec<DecodedImageReady>, Vec<(String, Vec<u8>)>) {
        let mut images = Vec::new();
        let mut save_dialogs = Vec::new();

        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                ClientEvent::SessionContext {
                    identity,
                    pinned_peers,
                    verified_safety_peers,
                    ..
                } => {
                    self.pending_identity = Some(identity);
                    self.pending_pinned_peers = pinned_peers;
                    self.pending_verified_safety = verified_safety_peers;
                }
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
                    self.pending_connect_task = None;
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
                    self.pending_connect_task = None;
                    self.pending_conn = None;
                    self.session = SessionMode::Disconnected;
                }
                ClientEvent::Server(frame) => {
                    self.handle_server_frame(frame, &mut images, &mut save_dialogs);
                }
            }
        }

        (images, save_dialogs)
    }

    fn handle_server_frame(
        &mut self,
        frame: ControlServerFrame,
        images: &mut Vec<DecodedImageReady>,
        save_dialogs: &mut Vec<(String, Vec<u8>)>,
    ) {
        match frame {
            ControlServerFrame::AuthOk { user, snapshot, .. } => {
                let (Some(conn), Some(user_identity)) =
                    (self.pending_conn.take(), self.pending_identity.take())
                else {
                    self.banner_message =
                        Some(("Koneksi terputus saat init sesi E2EE.".into(), true));
                    self.session = SessionMode::Disconnected;
                    return;
                };
                self.pending_connect_task = None;
                self.saved_session =
                    crate::store::TofuTrustStore::open(&self.data_root.join("client"))
                        .ok()
                        .and_then(|s| s.load_last_session().ok().flatten());

                let mut peer_trust = PeerTrustDirectory::default();
                let pins = std::mem::take(&mut self.pending_pinned_peers);
                peer_trust.seed_pinned(pins);
                let mut verified_safety_peers = std::mem::take(&mut self.pending_verified_safety);
                let store = crate::store::TofuTrustStore::open(&self.data_root.join("client")).ok();
                ingest_bundles_into_directory(
                    &snapshot.peer_bundles,
                    &mut peer_trust,
                    &mut verified_safety_peers,
                    &self.server_addr_input,
                    store.as_ref(),
                );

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
                        snapshot.channels.iter().find(|c| {
                            c.guild_id == selected_guild && c.kind == ChannelKind::WarungTeks
                        })
                    })
                    .map(|c| c.id)
                    .unwrap_or(1);

                let status_draft = user.status_line.clone();
                let voice = VoiceEngine::start(conn.voice_tx.clone());

                let mut sess = Box::new(ActiveSession {
                    conn,
                    server_addr: self.server_addr_input.clone(),
                    server_name: snapshot.server_name,
                    me: user,
                    user_identity,
                    keyring: ChannelKeyring::default(),
                    peer_trust,
                    verified_safety_peers,
                    epoch_hashes: HashMap::new(),
                    epoch_rosters: HashMap::new(),
                    equivocation_alerts: Vec::new(),
                    kicked_users: HashSet::new(),
                    epoch_proposal_inflight: HashSet::new(),
                    pending_outgoing: HashMap::new(),
                    pending_decrypt_raw: Vec::new(),
                    pending_uploads: HashMap::new(),
                    attachment_keys: HashMap::new(),
                    guilds: snapshot.guilds,
                    channels: snapshot.channels,
                    users: snapshot.users,
                    messages: HashMap::new(),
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
                    pending_attachment_ref: None,
                    requested_attachments: HashMap::new(),
                    file_downloads: HashMap::new(),
                    pending_save_dialog_hash: None,
                });

                for epoch in &snapshot.channel_epochs {
                    apply_signed_epoch(&mut sess, epoch);
                }
                for raw_msg in snapshot.recent_messages {
                    insert_or_buffer_message(&mut sess, raw_msg, false);
                }
                ensure_channel_epoch(&mut sess, selected_channel, false);

                self.banner_message = None;
                self.session = SessionMode::Connected(sess);
            }
            ControlServerFrame::AuthError(err) | ControlServerFrame::ActionError(err) => {
                self.banner_message = Some((err, true));
                if !matches!(self.session, SessionMode::Connected(_)) {
                    self.pending_connect_task = None;
                    self.session = SessionMode::Disconnected;
                }
            }
            ControlServerFrame::Kicked(reason) => {
                self.banner_message = Some((reason, true));
                self.pending_connect_task = None;
                self.session = SessionMode::Disconnected;
            }
            ControlServerFrame::PeerBundleUpdated(bundle) => {
                let store = crate::store::TofuTrustStore::open(&self.data_root.join("client")).ok();
                if let SessionMode::Connected(ref mut sess) = self.session {
                    ingest_bundles_into_directory(
                        &[bundle],
                        &mut sess.peer_trust,
                        &mut sess.verified_safety_peers,
                        &sess.server_addr,
                        store.as_ref(),
                    );
                }
            }
            ControlServerFrame::GroupEpochConfirmed(epoch) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let cid = epoch.proposal.channel_id;
                    sess.epoch_proposal_inflight.remove(&cid);
                    apply_signed_epoch(sess, &epoch);
                    flush_pending_messages(sess, cid);
                    retry_pending_decrypts(sess, cid);
                }
            }
            ControlServerFrame::EpochCollision {
                channel_id,
                active_epoch,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    sess.epoch_proposal_inflight.remove(&channel_id);
                    apply_signed_epoch(sess, &active_epoch);
                    retry_pending_decrypts(sess, channel_id);
                    if ensure_channel_epoch(sess, channel_id, false) {
                        flush_pending_messages(sess, channel_id);
                    }
                }
            }
            ControlServerFrame::ChannelEpochs { channel_id, epochs } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    for ep in epochs {
                        apply_signed_epoch(sess, &ep);
                    }
                    retry_pending_decrypts(sess, channel_id);
                }
            }
            ControlServerFrame::MemberKicked { user_id, .. } => {
                if let SessionMode::Connected(ref mut sess) = self.session
                    && user_id != sess.me.id
                {
                    sess.kicked_users.insert(user_id);
                    rotate_channels_excluding_user(sess, user_id);
                }
            }
            ControlServerFrame::MessageAdded(raw_msg) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let cid = raw_msg.channel_id;
                    let sender_id = raw_msg.sender_id;
                    let is_current = sess.selected_channel == cid && !sess.show_voice_stage;
                    if !is_current && sender_id != sess.me.id {
                        *sess.unread_counts.entry(cid).or_insert(0) += 1;
                    }
                    sess.typing_users.remove(&(sender_id, cid));
                    insert_or_buffer_message(sess, raw_msg, true);
                }
            }
            ControlServerFrame::MessageEdited {
                channel_id,
                message_id,
                edited_at_ms,
                envelope,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    decrypt_edit_into_message(sess, channel_id, message_id, edited_at_ms, envelope);
                }
            }
            ControlServerFrame::MessagePinned {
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
            ControlServerFrame::MessageDeleted {
                channel_id,
                message_id,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session
                    && let Some(list) = sess.messages.get_mut(&channel_id)
                {
                    list.retain(|m| m.id != message_id);
                }
            }
            ControlServerFrame::ReactionUpdated {
                channel_id,
                message_id,
                reactions,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    update_reactions(sess, channel_id, message_id, reactions);
                }
            }
            ControlServerFrame::UserTyping {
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
            ControlServerFrame::DmOpened {
                channel,
                epochs,
                messages,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let cid = channel.id;
                    if !sess.channels.iter().any(|c| c.id == cid) {
                        sess.channels.push(channel);
                    }
                    for ep in epochs {
                        apply_signed_epoch(sess, &ep);
                    }
                    sess.messages.remove(&cid);
                    for m in messages {
                        insert_or_buffer_message(sess, m, false);
                    }
                    sess.view_mode = ViewMode::Home;
                    sess.selected_channel = cid;
                    sess.show_voice_stage = false;
                    sess.unread_counts.remove(&cid);
                    ensure_channel_epoch(sess, cid, false);
                }
            }
            ControlServerFrame::GuildCreated(g) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    sess.selected_guild = g.id;
                    sess.view_mode = ViewMode::Guild(g.id);
                    sess.guilds.push(g);
                }
            }
            ControlServerFrame::ChannelCreated(ch) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let cid = ch.id;
                    if ch.kind == ChannelKind::WarungTeks && ch.guild_id == sess.selected_guild {
                        sess.selected_channel = cid;
                        sess.show_voice_stage = false;
                    }
                    sess.channels.push(ch);
                    ensure_channel_epoch(sess, cid, false);
                }
            }
            ControlServerFrame::ChannelDeleted(cid) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    sess.channels.retain(|c| c.id != cid);
                    if sess.selected_channel == cid {
                        sess.selected_channel = sess
                            .channels
                            .iter()
                            .find(|c| {
                                c.guild_id == sess.selected_guild
                                    && c.kind == ChannelKind::WarungTeks
                            })
                            .map(|c| c.id)
                            .unwrap_or(0);
                    }
                }
            }
            ControlServerFrame::PresenceUpdated {
                users,
                peer_bundles,
            } => {
                let store = crate::store::TofuTrustStore::open(&self.data_root.join("client")).ok();
                if let SessionMode::Connected(ref mut sess) = self.session {
                    for u in &users {
                        if u.online {
                            sess.kicked_users.remove(&u.id);
                        }
                    }
                    if let Some(updated_me) = users.iter().find(|u| u.id == sess.me.id) {
                        sess.me = updated_me.clone();
                    }
                    sess.users = users;
                    ingest_bundles_into_directory(
                        &peer_bundles,
                        &mut sess.peer_trust,
                        &mut sess.verified_safety_peers,
                        &sess.server_addr,
                        store.as_ref(),
                    );
                }
            }
            ControlServerFrame::OlderMessages {
                channel_id,
                epochs,
                messages,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    for ep in epochs {
                        apply_signed_epoch(sess, &ep);
                    }
                    let mut decoded_batch = Vec::new();
                    for raw in messages {
                        decoded_batch.push(decrypt_snapshot_msg(sess, raw));
                    }
                    let list = sess.messages.entry(channel_id).or_default();
                    let existing_min = list.first().map(|m| m.id).unwrap_or(u64::MAX);
                    decoded_batch.retain(|m| m.id < existing_min);
                    decoded_batch.append(list);
                    *list = decoded_batch;
                }
            }
            ControlServerFrame::AttachmentUploadReady { .. }
            | ControlServerFrame::Pong(_)
            | ControlServerFrame::RekeyAck => {}
            ControlServerFrame::AttachmentUploaded { transfer_id, meta } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    handle_attachment_uploaded(sess, transfer_id, meta);
                }
            }
            ControlServerFrame::AttachmentData {
                hash,
                filename,
                mime,
                bytes,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    handle_attachment_data(sess, hash, filename, mime, bytes, images, save_dialogs);
                }
            }
            ControlServerFrame::Snapshot(snap) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    sess.guilds = snap.guilds;
                    sess.channels = snap.channels;
                    sess.users = snap.users;
                    for ep in &snap.channel_epochs {
                        apply_signed_epoch(sess, ep);
                    }
                }
            }
        }
    }
}

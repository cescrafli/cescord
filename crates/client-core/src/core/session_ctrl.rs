use crate::core::chat_ctrl::{
    decrypt_edit_into_message, decrypt_snapshot_msg, flush_pending_messages,
    handle_attachment_data, handle_attachment_uploaded, insert_or_buffer_message,
    retry_pending_decrypts, update_reactions,
};
use crate::core::e2ee_ctrl::{
    apply_signed_epoch, apply_signed_epoch_with_mode, drain_pending_epochs, ensure_channel_epoch,
    ingest_bundles_into_directory, rotate_channels_excluding_user,
};
use crate::core::state::{
    ActiveSession, AppController, AuthTab, BgOpResult, DecodedImageReady, SessionMode,
    TofuConflict, UiViewState, ViewMode,
};
use crate::core::voice_ctrl::leave_voice_channel;
use crate::net::{AuthRequest, ClientEvent, connect_client, spawn_local_server};
use cescord_crypto::group_keys::ChannelKeyring;
use cescord_crypto::tofu::PeerTrustDirectory;
use cescord_proto::{ChannelId, ChannelKind, ControlClientFrame, ControlServerFrame, EpochId};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use zeroize::{Zeroize, Zeroizing};

impl AppController {
    pub fn new(rt: Arc<Runtime>, data_root: PathBuf) -> Self {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let trust_store = crate::store::TofuTrustStore::open(&data_root.join("client"))
            .ok()
            .map(Arc::new);
        let saved_session = trust_store
            .as_ref()
            .and_then(|s| s.load_last_session().ok().flatten())
            .map(|(sess, tok)| (sess, Zeroizing::new(tok)));

        let (auth_tab, server_addr_input, username_input) =
            if let Some((ref saved, _)) = saved_session {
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
            trust_store,
            local_server: None,
            event_tx,
            event_rx,
            wakeup: Arc::new(StdRwLock::new(None)),
            auth_tab,
            server_addr_input,
            username_input,
            display_name_input: "Bos Bebek".into(),
            password_input: String::new(),
            password_confirm_input: String::new(),
            duck_color_rgb: [245, 195, 65],
            saved_session,
            banner_message: None,
            tofu_conflict: None,
            pending_identity: None,
            pending_pinned_peers: Vec::new(),
            pending_verified_safety: HashSet::new(),
            pending_epoch_hashes: HashMap::new(),
            pending_conn: None,
            pending_auth: None,
            pending_connect_task: None,
            reconnect_attempts: 0,
            next_reconnect_at: None,
            manual_disconnect: false,
            session: SessionMode::Disconnected,
        }
    }

    pub fn build_auth_request(&self) -> Result<AuthRequest, String> {
        if self.username_input.trim().is_empty() || self.password_input.is_empty() {
            return Err("Username dan password wajib diisi.".into());
        }
        if matches!(self.auth_tab, AuthTab::Register)
            && !self.password_confirm_input.is_empty()
            && self.password_input != self.password_confirm_input
        {
            return Err("Konfirmasi password tidak cocok.".into());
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

    pub fn clear_password_buffers(&mut self) {
        self.password_input.zeroize();
        self.password_confirm_input.zeroize();
    }

    pub fn ensure_local_server(&mut self) -> Result<(), String> {
        if self.local_server.is_some() {
            return Ok(());
        }
        let server_dir = self.data_root.join("server");
        let proc = spawn_local_server(&server_dir, "CesCord HQ")?;
        if let Some(fp) = proc.expected_fingerprint
            && let Some(ref store) = self.trust_store
        {
            let _ = store.pin(&proc.tcp_addr, &fp);
        }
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
        self.clear_password_buffers();
        if let Err(e) = self.ensure_local_server() {
            self.banner_message = Some((format!("Gagal menyalakan server lokal: {e}"), true));
            return;
        }
        self.begin_connect(auth, false);
    }

    pub fn quick_resume_saved_session(&mut self, host_local_first: bool) {
        let Some((saved, tok)) = self.saved_session.clone() else {
            return;
        };
        if host_local_first && saved.server_addr.starts_with("127.0.0.1:") {
            let reachable = std::net::TcpStream::connect_timeout(
                &saved
                    .server_addr
                    .parse()
                    .unwrap_or_else(|_| "127.0.0.1:4242".parse().unwrap()),
                Duration::from_millis(250),
            )
            .is_ok();
            if reachable {
                self.server_addr_input = saved.server_addr;
            } else if let Err(e) = self.ensure_local_server() {
                self.banner_message = Some((format!("Gagal menyalakan server lokal: {e}"), true));
                return;
            }
        } else {
            self.server_addr_input = saved.server_addr;
        }
        self.begin_connect(
            AuthRequest::LoginWithToken {
                username: saved.username,
                token: *tok,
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
        self.clear_password_buffers();
        self.manual_disconnect = false;
        self.next_reconnect_at = None;
        if let Some(prev) = self.pending_connect_task.take() {
            prev.abort();
        }
        self.banner_message = None;
        self.tofu_conflict = None;
        self.pending_conn = None;
        self.pending_identity = None;
        self.pending_pinned_peers.clear();
        self.pending_verified_safety.clear();
        self.pending_epoch_hashes.clear();
        self.pending_auth = Some(auth.clone());
        self.session = SessionMode::Connecting(addr.clone());

        let tx = self.event_tx.clone();
        let store = self.trust_store.clone();
        let client_dir = self.data_root.join("client");
        let wakeup = Arc::clone(&self.wakeup);
        let handle = self.rt.spawn(async move {
            let local_store = store.or_else(|| {
                crate::store::TofuTrustStore::open(&client_dir)
                    .ok()
                    .map(Arc::new)
            });
            match connect_client(
                &addr,
                auth,
                local_store.as_deref(),
                accept_changed_tofu,
                tx.clone(),
            )
            .await
            {
                Ok(_conn) => {}
                Err(err) => {
                    let _ = tx.send(ClientEvent::Disconnected(err));
                }
            }
            if let Ok(g) = wakeup.read()
                && let Some(cb) = g.as_ref()
            {
                cb();
            }
        });
        self.pending_connect_task = Some(handle);
    }

    pub fn logout(&mut self) {
        self.manual_disconnect = true;
        self.reconnect_attempts = 0;
        self.next_reconnect_at = None;
        self.clear_password_buffers();
        if let Some(prev) = self.pending_connect_task.take() {
            prev.abort();
        }
        if let Some(ref store) = self.trust_store {
            let _ = store.clear_last_session();
        }
        self.saved_session = None;
        self.pending_conn = None;
        self.session = SessionMode::Disconnected;
    }

    pub fn poll_reconnect(&mut self) {
        let Some(at) = self.next_reconnect_at else {
            return;
        };
        if Instant::now() < at || !matches!(self.session, SessionMode::Disconnected) {
            return;
        }
        self.next_reconnect_at = None;
        if let Some((saved, tok)) = self.saved_session.clone() {
            self.server_addr_input = saved.server_addr;
            self.begin_connect(
                AuthRequest::LoginWithToken {
                    username: saved.username,
                    token: *tok,
                },
                false,
            );
        }
    }

    pub fn process_events(&mut self) -> (Vec<DecodedImageReady>, Vec<(String, Vec<u8>)>) {
        self.poll_reconnect();

        let mut images = Vec::new();
        let mut save_dialogs = Vec::new();

        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                ClientEvent::SessionContext {
                    identity,
                    pinned_peers,
                    verified_safety_peers,
                    persisted_epoch_hashes,
                    ..
                } => {
                    self.pending_identity = Some(identity);
                    self.pending_pinned_peers = pinned_peers;
                    self.pending_verified_safety = verified_safety_peers;
                    self.pending_epoch_hashes = persisted_epoch_hashes;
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
                    self.next_reconnect_at = None;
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
                    let was_connected = matches!(self.session, SessionMode::Connected(_));
                    self.pending_connect_task = None;
                    self.pending_conn = None;
                    self.session = SessionMode::Disconnected;

                    if !self.manual_disconnect
                        && self.tofu_conflict.is_none()
                        && was_connected
                        && self.saved_session.is_some()
                        && self.reconnect_attempts < 3
                    {
                        let delay_secs = 2u64 << self.reconnect_attempts;
                        self.reconnect_attempts += 1;
                        self.next_reconnect_at =
                            Some(Instant::now() + Duration::from_secs(delay_secs));
                        self.banner_message = Some((
                            format!("{reason} — menyambung ulang dalam {delay_secs} dtk..."),
                            true,
                        ));
                    } else if self.tofu_conflict.is_none() {
                        self.banner_message = Some((reason, true));
                    }
                }
                ClientEvent::Server(frame) => {
                    self.handle_server_frame(frame, &mut save_dialogs);
                }
            }
        }

        if let SessionMode::Connected(ref mut sess) = self.session {
            // Clear stale epoch proposals after 6 seconds so channels never wedge forever.
            sess.epoch_proposal_inflight
                .retain(|_, ts| ts.elapsed() < Duration::from_secs(6));
            // Prune expired typing indicators cleanly.
            sess.typing_users
                .retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(6));

            let mut bg_errors = Vec::new();
            while let Ok(bg) = sess.bg_rx.try_recv() {
                match bg {
                    BgOpResult::PreparedUpload {
                        ticket,
                        cipher_bytes,
                        expected_blake3,
                    } => {
                        let tid = ticket.transfer_id;
                        let channel_id = ticket.channel_id;
                        let send_name = ticket.original_filename.clone();
                        let send_mime = ticket.mime.clone();
                        sess.pending_uploads.insert(tid, ticket);
                        let conn = sess.conn.clone();
                        conn.send(ControlClientFrame::UploadAttachmentStart {
                            channel_id,
                            transfer_id: tid,
                            filename: send_name,
                            mime: send_mime,
                            total_bytes: cipher_bytes.len() as u64,
                            expected_blake3,
                        });
                        for chunk in cipher_bytes.chunks(cescord_proto::ATTACHMENT_CHUNK_SIZE) {
                            conn.send(ControlClientFrame::UploadAttachmentChunk {
                                transfer_id: tid,
                                data: chunk.to_vec(),
                            });
                        }
                    }
                    BgOpResult::ImageDecoded(img) => images.push(img),
                    BgOpResult::AudioDevicesListed { inputs, outputs } => {
                        sess.audio_inputs_cache = inputs;
                        sess.audio_outputs_cache = outputs;
                        sess.audio_devices_loading = false;
                    }
                    BgOpResult::Error(e) => bg_errors.push(e),
                }
            }
            if let Some(first_err) = bg_errors.into_iter().next() {
                self.banner_message = Some((first_err, true));
            }
        }

        (images, save_dialogs)
    }

    fn handle_server_frame(
        &mut self,
        frame: ControlServerFrame,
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
                self.reconnect_attempts = 0;
                self.next_reconnect_at = None;
                self.saved_session = self
                    .trust_store
                    .as_ref()
                    .and_then(|s| s.load_last_session().ok().flatten())
                    .map(|(sess, tok)| (sess, Zeroizing::new(tok)));

                let mut peer_trust = PeerTrustDirectory::default();
                let pins = std::mem::take(&mut self.pending_pinned_peers);
                peer_trust.seed_pinned(pins);
                let mut verified_safety_peers = std::mem::take(&mut self.pending_verified_safety);
                let persisted_hashes: HashMap<(ChannelId, EpochId), [u8; 32]> =
                    std::mem::take(&mut self.pending_epoch_hashes);
                ingest_bundles_into_directory(
                    &snapshot.peer_bundles,
                    &mut peer_trust,
                    &mut verified_safety_peers,
                    &self.server_addr_input,
                    self.trust_store.as_deref(),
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
                let (bg_tx, bg_rx) = mpsc::unbounded_channel();

                let mut sess = Box::new(ActiveSession {
                    conn,
                    rt_handle: self.rt.handle().clone(),
                    trust_store: self.trust_store.clone(),
                    server_addr: self.server_addr_input.clone(),
                    server_name: snapshot.server_name,
                    me: user,
                    user_identity,
                    keyring: ChannelKeyring::default(),
                    peer_trust,
                    verified_safety_peers,
                    epoch_hashes: persisted_hashes,
                    epoch_rosters: HashMap::new(),
                    pending_epochs: HashMap::new(),
                    equivocation_alerts: Vec::new(),
                    kicked_users: HashSet::new(),
                    epoch_proposal_inflight: HashMap::new(),
                    pending_outgoing: HashMap::new(),
                    pending_decrypt_raw: Vec::new(),
                    pending_edit_retries: Vec::new(),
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
                    typing_users: HashMap::new(),
                    last_typing_sent: Instant::now() - Duration::from_secs(5),
                    vad_threshold: 0.015,
                    mic_gain: 1.0,
                    push_to_talk: false,
                    mic_test_active: false,
                    audio_inputs_cache: Vec::new(),
                    audio_outputs_cache: Vec::new(),
                    audio_devices_loading: false,
                    selected_input_device: None,
                    selected_output_device: None,
                    latency_ms: 0,
                    rekey_epoch: 0,
                    voice: None,
                    next_transfer_id: 1,
                    pending_attachment: None,
                    requested_attachments: HashMap::new(),
                    file_downloads: HashMap::new(),
                    file_download_order: VecDeque::new(),
                    pending_save_dialog_hash: None,
                    self_initiated_dm: None,
                    self_pending_create_guild: false,
                    self_pending_create_channel: false,
                    bg_tx,
                    bg_rx,
                    wakeup: Arc::clone(&self.wakeup),
                    ui: UiViewState::new(status_draft),
                });

                for epoch in &snapshot.channel_epochs {
                    apply_signed_epoch_with_mode(&mut sess, epoch, true);
                }
                for raw_msg in snapshot.recent_messages {
                    insert_or_buffer_message(&mut sess, raw_msg, false);
                }
                ensure_channel_epoch(&mut sess, selected_channel, false);

                self.banner_message = None;
                self.session = SessionMode::Connected(sess);
            }
            ControlServerFrame::AuthError(err) => {
                self.manual_disconnect = true;
                self.banner_message = Some((err, true));
                self.pending_connect_task = None;
                self.session = SessionMode::Disconnected;
            }
            ControlServerFrame::ActionError(err) => {
                self.banner_message = Some((err, true));
                if let SessionMode::Connected(ref mut sess) = self.session {
                    sess.epoch_proposal_inflight.clear();
                    sess.self_pending_create_guild = false;
                    sess.self_pending_create_channel = false;
                    sess.self_initiated_dm = None;
                }
            }
            ControlServerFrame::Kicked(reason) => {
                self.manual_disconnect = true;
                self.next_reconnect_at = None;
                self.banner_message = Some((reason, true));
                self.pending_connect_task = None;
                self.session = SessionMode::Disconnected;
            }
            ControlServerFrame::PeerBundleUpdated(bundle) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let store = sess.trust_store.clone();
                    ingest_bundles_into_directory(
                        &[bundle],
                        &mut sess.peer_trust,
                        &mut sess.verified_safety_peers,
                        &sess.server_addr,
                        store.as_deref(),
                    );
                    drain_pending_epochs(sess);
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
                        apply_signed_epoch_with_mode(sess, &ep, true);
                    }
                    retry_pending_decrypts(sess, channel_id);
                    flush_pending_messages(sess, channel_id);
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
                    let is_current = sess.selected_channel == cid && !sess.ui.show_voice_stage;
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
                    let is_peer_initiated = channel.dm_participants.is_some_and(|(a, b)| {
                        let peer = if a == sess.me.id { b } else { a };
                        sess.self_initiated_dm == Some(peer)
                    });
                    if !sess.channels.iter().any(|c| c.id == cid) {
                        sess.channels.push(channel);
                    }
                    for ep in epochs {
                        apply_signed_epoch_with_mode(sess, &ep, true);
                    }
                    sess.messages.remove(&cid);
                    for m in messages {
                        insert_or_buffer_message(sess, m, false);
                    }
                    if is_peer_initiated {
                        sess.self_initiated_dm = None;
                        sess.view_mode = ViewMode::Home;
                        sess.selected_channel = cid;
                        sess.ui.show_voice_stage = false;
                        sess.unread_counts.remove(&cid);
                    }
                    ensure_channel_epoch(sess, cid, false);
                }
            }
            ControlServerFrame::GuildCreated(g) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    if sess.self_pending_create_guild {
                        sess.self_pending_create_guild = false;
                        sess.selected_guild = g.id;
                        sess.view_mode = ViewMode::Guild(g.id);
                    }
                    sess.guilds.push(g);
                }
            }
            ControlServerFrame::ChannelCreated(ch) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let cid = ch.id;
                    if sess.self_pending_create_channel
                        && ch.kind == ChannelKind::WarungTeks
                        && ch.guild_id == sess.selected_guild
                    {
                        sess.self_pending_create_channel = false;
                        sess.selected_channel = cid;
                        sess.ui.show_voice_stage = false;
                    }
                    sess.channels.push(ch);
                    ensure_channel_epoch(sess, cid, false);
                }
            }
            ControlServerFrame::ChannelDeleted(cid) => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    if sess.me.voice_channel == Some(cid) {
                        leave_voice_channel(sess);
                    }
                    sess.channels.retain(|c| c.id != cid);
                    sess.messages.remove(&cid);
                    sess.unread_counts.remove(&cid);
                    sess.pending_outgoing.remove(&cid);
                    sess.epoch_proposal_inflight.remove(&cid);
                    sess.pending_decrypt_raw.retain(|m| m.channel_id != cid);
                    sess.pending_edit_retries.retain(|e| e.channel_id != cid);
                    if sess
                        .pending_attachment
                        .as_ref()
                        .is_some_and(|(att_cid, _, _)| *att_cid == cid)
                    {
                        sess.pending_attachment = None;
                    }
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
            ControlServerFrame::PresenceDelta { user } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    if user.online {
                        // Server denies logins to banned users, so online status means newly registered or unbanned.
                        sess.kicked_users.remove(&user.id);
                    }
                    if user.id == sess.me.id {
                        sess.me = user.clone();
                    }
                    if let Some(existing) = sess.users.iter_mut().find(|u| u.id == user.id) {
                        *existing = user;
                    } else {
                        sess.users.push(user);
                    }
                }
            }
            ControlServerFrame::OlderMessages {
                channel_id,
                epochs,
                messages,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    for ep in epochs {
                        apply_signed_epoch_with_mode(sess, &ep, true);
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
                    handle_attachment_data(sess, hash, filename, mime, bytes, save_dialogs);
                }
            }
        }
    }
}

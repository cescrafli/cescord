use crate::audio::VoiceEngine;
use crate::core::state::{
    ActiveSession, AppController, AuthTab, DecodedImageReady, DecryptedChatMessage,
    QueuedE2eeWrite, SessionMode, TofuConflict, ViewMode,
};
use crate::net::{
    AuthRequest, ClientEvent, connect_client, spawn_local_server,
};
use crate::store::TofuTrustStore;
use cescord_crypto::e2ee_text::{
    decrypt_attachment_bytes, open_chat_payload_live, open_chat_payload_stateless, seal_chat_payload,
};
use cescord_crypto::group_keys::{ChannelEpochKey, ChannelKeyring, create_epoch_proposal, open_epoch_proposal};
use cescord_crypto::identity::user_bundle_fingerprint;
use cescord_crypto::tofu::{PeerTrustDirectory, TofuDecision};
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, ControlClientFrame, ControlServerFrame,
    EncryptedAttachmentRef, EncryptedChatMessage, MessageBody, MessageId, PlainChatContent,
    PublicIdentityKeys, SignedGroupEpoch, UserId, UserPublicBundle,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

impl AppController {
    pub fn new(rt: Arc<Runtime>, data_root: PathBuf) -> Self {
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
            pending_conn: None,
            pending_auth: None,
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
        self.banner_message = None;
        self.tofu_conflict = None;
        self.pending_conn = None;
        self.pending_identity = None;
        self.pending_pinned_peers.clear();
        self.pending_auth = Some(auth.clone());
        self.session = SessionMode::Connecting(addr.clone());

        let tx = self.event_tx.clone();
        let client_dir = self.data_root.join("client");
        self.rt.spawn(async move {
            let store = TofuTrustStore::open(&client_dir).ok();
            match connect_client(&addr, auth, store.as_ref(), accept_changed_tofu, tx.clone()).await
            {
                Ok(_conn) => {}
                Err(err) => {
                    let _ = tx.send(ClientEvent::Disconnected(err));
                }
            }
        });
    }

    pub fn logout(&mut self) {
        if let Ok(store) = TofuTrustStore::open(&self.data_root.join("client")) {
            let _ = store.clear_last_session();
        }
        self.saved_session = None;
        self.session = SessionMode::Disconnected;
    }

    /// Processes all pending network events cleanly without UI framework coupling.
    /// Returns any newly decrypted images ready for GPU texture upload plus completed file saves.
    pub fn process_events(&mut self) -> (Vec<DecodedImageReady>, Vec<(String, Vec<u8>)>) {
        let mut images = Vec::new();
        let mut save_dialogs = Vec::new();

        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                ClientEvent::SessionContext {
                    identity,
                    pinned_peers,
                    ..
                } => {
                    self.pending_identity = Some(identity);
                    self.pending_pinned_peers = pinned_peers;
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
                    self.banner_message = Some(("Koneksi terputus saat init sesi E2EE.".into(), true));
                    self.session = SessionMode::Disconnected;
                    return;
                };
                self.saved_session = TofuTrustStore::open(&self.data_root.join("client"))
                    .ok()
                    .and_then(|s| s.load_last_session().ok().flatten());

                let mut peer_trust = PeerTrustDirectory::default();
                let pins = std::mem::take(&mut self.pending_pinned_peers);
                peer_trust.seed_pinned(pins);
                if let Ok(store) = TofuTrustStore::open(&self.data_root.join("client")) {
                    ingest_bundles_into_directory(
                        &snapshot.peer_bundles,
                        &mut peer_trust,
                        &self.server_addr_input,
                        Some(&store),
                    );
                } else {
                    ingest_bundles_into_directory(
                        &snapshot.peer_bundles,
                        &mut peer_trust,
                        &self.server_addr_input,
                        None,
                    );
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
                    epoch_rosters: HashMap::new(),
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
                    self.session = SessionMode::Disconnected;
                }
            }
            ControlServerFrame::Kicked(reason) => {
                self.banner_message = Some((reason, true));
                self.session = SessionMode::Disconnected;
            }
            ControlServerFrame::PeerBundleUpdated(bundle) => {
                let store = TofuTrustStore::open(&self.data_root.join("client")).ok();
                if let SessionMode::Connected(ref mut sess) = self.session {
                    ingest_bundles_into_directory(
                        &[bundle],
                        &mut sess.peer_trust,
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
                    // Only re-propose if we still need a new epoch because roster changed/missing us, otherwise flush immediately!
                    if ensure_channel_epoch(sess, channel_id, false) {
                        flush_pending_messages(sess, channel_id);
                    }
                }
            }
            ControlServerFrame::ChannelEpochs {
                channel_id,
                epochs,
            } => {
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
                if let SessionMode::Connected(ref mut sess) = self.session
                    && let Some(list) = sess.messages.get_mut(&channel_id)
                    && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
                {
                    msg.edited_at_ms = Some(edited_at_ms);
                    if let Some(key) = sess.keyring.get_key(channel_id, envelope.epoch).cloned() {
                        let guard = sess.keyring.live_text_replay_mut(
                            channel_id,
                            envelope.epoch,
                            msg.sender_id,
                        );
                        match open_chat_payload_live(&key, msg.sender_id, &envelope, guard) {
                            Ok(plain) => {
                                if let Some(ref att) = plain.attachment {
                                    sess.attachment_keys.insert(att.meta.hash, att.clone());
                                }
                                msg.body = plain.body;
                                msg.attachment = plain.attachment;
                                msg.locked_notice = None;
                            }
                            Err(e) => {
                                msg.locked_notice = Some(e);
                            }
                        }
                    } else {
                        msg.locked_notice = Some("Menunggu kunci epoch untuk dekripsi editan.".into());
                    }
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
                if let SessionMode::Connected(ref mut sess) = self.session
                    && let Some(list) = sess.messages.get_mut(&channel_id)
                    && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
                {
                    msg.reactions = reactions;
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
                                c.guild_id == sess.selected_guild && c.kind == ChannelKind::WarungTeks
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
                let store = TofuTrustStore::open(&self.data_root.join("client")).ok();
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
                if let SessionMode::Connected(ref mut sess) = self.session
                    && let Some(ticket) = sess.pending_uploads.remove(&transfer_id)
                {
                    let mut clean_meta = meta;
                    clean_meta.size_bytes = ticket.original_size_bytes;
                    clean_meta.filename = ticket.original_filename.clone();
                    let att_ref = EncryptedAttachmentRef {
                        meta: clean_meta,
                        file_key: ticket.file_key,
                        file_nonce: ticket.file_nonce,
                    };
                    sess.attachment_keys
                        .insert(att_ref.meta.hash, att_ref.clone());
                    sess.pending_attachment_name = Some(ticket.original_filename);
                    sess.pending_attachment_ref = Some(att_ref);
                }
            }
            ControlServerFrame::AttachmentData {
                hash,
                filename,
                mime,
                bytes,
            } => {
                if let SessionMode::Connected(ref mut sess) = self.session {
                    let plain_bytes = if let Some(att_ref) = sess.attachment_keys.get(&hash) {
                        match decrypt_attachment_bytes(&bytes, &att_ref.file_key, &att_ref.file_nonce) {
                            Ok(pt) => pt,
                            Err(_) => return,
                        }
                    } else {
                        return;
                    };

                    if mime.starts_with("image/")
                        && let Ok(img) = image::load_from_memory(&plain_bytes)
                    {
                        let rgba = img.to_rgba8();
                        images.push(DecodedImageReady {
                            hash,
                            width: rgba.width(),
                            height: rgba.height(),
                            rgba: rgba.into_raw(),
                        });
                    }
                    sess.file_downloads
                        .insert(hash, (filename.clone(), plain_bytes.clone()));
                    if sess.pending_save_dialog_hash == Some(hash) {
                        sess.pending_save_dialog_hash = None;
                        save_dialogs.push((filename, plain_bytes));
                    }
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

fn ingest_bundles_into_directory(
    bundles: &[UserPublicBundle],
    dir: &mut PeerTrustDirectory,
    server_addr: &str,
    store: Option<&TofuTrustStore>,
) {
    for b in bundles {
        let decision = dir.ingest_bundle(b.clone());
        if decision == TofuDecision::FirstUsePin
            && let Some(st) = store
        {
            let fp = user_bundle_fingerprint(&b.keys);
            let _ = st.pin_peer(server_addr, b.user_id, &fp);
        }
    }
}

fn apply_signed_epoch(sess: &mut ActiveSession, signed: &SignedGroupEpoch) {
    let cid = signed.proposal.channel_id;
    let ep = signed.proposal.new_epoch;
    let roster: HashSet<UserId> = signed
        .proposal
        .envelopes
        .iter()
        .map(|e| e.recipient_id)
        .collect();
    sess.epoch_rosters.insert((cid, ep), roster);

    let proposer_id = signed.proposal.proposer_id;
    let proposer_keys = if proposer_id == sess.me.id {
        Some(sess.user_identity.public_keys())
    } else {
        sess.peer_trust.get_verified_keys(proposer_id).ok().cloned()
    };

    if let Some(pk) = proposer_keys
        && let Ok(key) =
            open_epoch_proposal(&sess.user_identity, sess.me.id, &signed.proposal, &pk)
    {
        sess.keyring.insert_epoch(key.clone());
        sess.conn.voice_crypto.install_epoch_key(key);
    }
}

fn authorized_verified_recipients(
    sess: &ActiveSession,
    ch: &ChannelInfo,
    exclude_uid: Option<UserId>,
) -> Vec<(UserId, PublicIdentityKeys)> {
    let mut list = Vec::new();
    let my_id = sess.me.id;
    if exclude_uid != Some(my_id) && ch.allows_user(my_id) {
        list.push((my_id, sess.user_identity.public_keys()));
    }
    for u in &sess.users {
        if u.id == my_id
            || exclude_uid == Some(u.id)
            || sess.kicked_users.contains(&u.id)
            || !ch.allows_user(u.id)
        {
            continue;
        }
        if let Ok(keys) = sess.peer_trust.get_verified_keys(u.id) {
            list.push((u.id, keys.clone()));
        }
    }
    list
}

/// Ensures `channel_id` has an active `ChannelEpochKey` that we possess and that includes
/// all current verified channel peers. Returns `true` if the active key is already usable now,
/// or `false` if a fresh epoch proposal was submitted to the server and pending CAS confirmation.
pub fn ensure_channel_epoch(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    force_rotate: bool,
) -> bool {
    let Some(ch) = sess.channels.iter().find(|c| c.id == channel_id).cloned() else {
        return false;
    };
    let cur_ep = sess.keyring.active_epoch(channel_id);
    let server_latest_ep = sess
        .epoch_rosters
        .keys()
        .filter(|(c, _)| *c == channel_id)
        .map(|(_, e)| *e)
        .max()
        .unwrap_or(0);

    let recipients = authorized_verified_recipients(sess, &ch, None);
    let need_rotate = if force_rotate || cur_ep == 0 {
        true
    } else if let Some(roster) = sess.epoch_rosters.get(&(channel_id, cur_ep)) {
        recipients.iter().any(|(uid, _)| !roster.contains(uid))
    } else {
        true
    };

    let have_active_key =
        cur_ep > 0 && cur_ep >= server_latest_ep && sess.keyring.get_key(channel_id, cur_ep).is_some();

    if !need_rotate && have_active_key {
        return true;
    }

    if sess.epoch_proposal_inflight.contains(&channel_id) {
        return false;
    }

    let prev = server_latest_ep.max(cur_ep);
    let next = prev + 1;
    if let Ok((_, proposal)) = create_epoch_proposal(
        &sess.user_identity,
        sess.me.id,
        channel_id,
        prev,
        next,
        &recipients,
    ) {
        sess.epoch_proposal_inflight.insert(channel_id);
        sess.conn
            .send(ControlClientFrame::ProposeGroupEpoch(proposal));
        return false;
    }

    have_active_key
}

fn rotate_channels_excluding_user(sess: &mut ActiveSession, kicked_uid: UserId) {
    let active_channels: Vec<ChannelInfo> = sess
        .channels
        .iter()
        .filter(|c| c.allows_user(sess.me.id))
        .cloned()
        .collect();
    for ch in active_channels {
        let latest = sess
            .epoch_rosters
            .keys()
            .filter(|(cid, _)| *cid == ch.id)
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(0);
        if latest == 0 {
            continue;
        }
        let includes_kicked = sess
            .epoch_rosters
            .get(&(ch.id, latest))
            .is_some_and(|r| r.contains(&kicked_uid));
        if !includes_kicked {
            continue;
        }
        let recipients = authorized_verified_recipients(sess, &ch, Some(kicked_uid));
        if let Ok((_, proposal)) = create_epoch_proposal(
            &sess.user_identity,
            sess.me.id,
            ch.id,
            latest,
            latest + 1,
            &recipients,
        ) {
            sess.epoch_proposal_inflight.insert(ch.id);
            sess.conn
                .send(ControlClientFrame::ProposeGroupEpoch(proposal));
        }
    }
}

pub fn send_active_message(sess: &mut ActiveSession) {
    let body = sess.draft.trim().to_string();
    let attachment = sess.pending_attachment_ref.take();
    sess.pending_attachment_name = None;
    if body.is_empty() && attachment.is_none() {
        return;
    }
    let ch_id = sess.selected_channel;
    let content = PlainChatContent {
        body,
        reply_to: sess.reply_to.take(),
        attachment,
    };
    sess.draft.clear();

    if ensure_channel_epoch(sess, ch_id, false) {
        encrypt_and_send_now(sess, ch_id, QueuedE2eeWrite::New { content });
    } else {
        sess.pending_outgoing
            .entry(ch_id)
            .or_default()
            .push(QueuedE2eeWrite::New { content });
    }
}

pub fn save_edited_message(
    sess: &mut ActiveSession,
    ch_id: ChannelId,
    message_id: MessageId,
    new_body: String,
) {
    let clean = new_body.trim().to_string();
    if clean.is_empty() {
        return;
    }
    let existing = sess
        .messages
        .get(&ch_id)
        .and_then(|list| list.iter().find(|m| m.id == message_id))
        .cloned();
    let content = PlainChatContent {
        body: clean,
        reply_to: existing.as_ref().and_then(|m| m.reply_to),
        attachment: existing.and_then(|m| m.attachment),
    };
    let write = QueuedE2eeWrite::Edit {
        message_id,
        content,
    };
    if ensure_channel_epoch(sess, ch_id, false) {
        encrypt_and_send_now(sess, ch_id, write);
    } else {
        sess.pending_outgoing.entry(ch_id).or_default().push(write);
    }
}

pub fn switch_text_or_dm_channel(sess: &mut ActiveSession, ch_id: ChannelId, is_dm: bool) {
    if is_dm {
        sess.view_mode = ViewMode::Home;
    }
    sess.selected_channel = ch_id;
    sess.show_voice_stage = false;
    sess.unread_counts.remove(&ch_id);
    ensure_channel_epoch(sess, ch_id, false);
}

pub fn join_voice_channel(sess: &mut ActiveSession, ch_id: ChannelId) {
    ensure_channel_epoch(sess, ch_id, false);
    let ep = sess.keyring.active_epoch(ch_id);
    if let Some(key) = sess.keyring.get_key(ch_id, ep).cloned() {
        sess.conn.voice_crypto.install_epoch_key(key);
    }
    sess.conn.join_voice(ch_id, ep);
    sess.show_voice_stage = true;
}

pub fn upload_file_for_session(sess: &mut ActiveSession, path: &Path) {
    if let Ok(bytes) = std::fs::read(path) {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let lower = fname.to_ascii_lowercase();
        let mime = if lower.ends_with(".png") {
            "image/png"
        } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
            "image/jpeg"
        } else {
            "application/octet-stream"
        };
        let tid = sess.next_transfer_id;
        sess.next_transfer_id += 1;
        if let Ok(ticket) = sess
            .conn
            .upload_e2ee_file(tid, fname, mime.into(), bytes)
        {
            sess.pending_uploads.insert(tid, ticket);
        }
    }
}

pub fn accept_peer_tofu_conflict(
    sess: &mut ActiveSession,
    data_root: &Path,
    user_id: UserId,
) {
    if let Some(new_fp) = sess.peer_trust.accept_conflict(user_id)
        && let Ok(store) = TofuTrustStore::open(&data_root.join("client"))
    {
        let _ = store.pin_peer(&sess.server_addr, user_id, &new_fp);
    }
}

fn encrypt_and_send_now(sess: &mut ActiveSession, ch_id: ChannelId, item: QueuedE2eeWrite) {
    let Some(epoch_key) = sess.keyring.active_key(ch_id).cloned() else {
        sess.pending_outgoing.entry(ch_id).or_default().push(item);
        return;
    };
    let seq = sess.keyring.next_text_seq(ch_id, epoch_key.epoch);
    let my_id = sess.me.id;
    match item {
        QueuedE2eeWrite::New { content } => {
            if let Ok(envelope) = seal_chat_payload(&epoch_key, my_id, seq, &content) {
                sess.conn.send(ControlClientFrame::SendMessage {
                    channel_id: ch_id,
                    envelope,
                });
            }
        }
        QueuedE2eeWrite::Edit {
            message_id,
            content,
        } => {
            if let Ok(envelope) = seal_chat_payload(&epoch_key, my_id, seq, &content) {
                sess.conn.send(ControlClientFrame::EditMessage {
                    channel_id: ch_id,
                    message_id,
                    envelope,
                });
            }
        }
    }
}

fn flush_pending_messages(sess: &mut ActiveSession, ch_id: ChannelId) {
    if let Some(queue) = sess.pending_outgoing.remove(&ch_id) {
        for item in queue {
            encrypt_and_send_now(sess, ch_id, item);
        }
    }
}

fn insert_or_buffer_message(sess: &mut ActiveSession, raw: EncryptedChatMessage, live: bool) {
    let decrypted = if live {
        decrypt_live_msg(sess, &raw)
    } else {
        Ok(decrypt_snapshot_msg(sess, raw.clone()))
    };
    match decrypted {
        Ok(dec) => {
            sess.messages.entry(raw.channel_id).or_default().push(dec);
        }
        Err(need_wait_raw) => {
            sess.pending_decrypt_raw.push(need_wait_raw);
        }
    }
}

fn decrypt_live_msg(
    sess: &mut ActiveSession,
    raw: &EncryptedChatMessage,
) -> Result<DecryptedChatMessage, EncryptedChatMessage> {
    match &raw.payload {
        MessageBody::SystemNotice(text) => {
            let (body, locked_notice) = if raw.sender_id == 0 {
                (text.clone(), None)
            } else {
                (
                    String::new(),
                    Some("DITOLAK: Pesan user tanpa enkripsi E2EE!".into()),
                )
            };
            Ok(DecryptedChatMessage {
                id: raw.id,
                channel_id: raw.channel_id,
                sender_id: raw.sender_id,
                sender_name: raw.sender_name.clone(),
                sender_color: raw.sender_color,
                timestamp_unix_ms: raw.timestamp_unix_ms,
                edited_at_ms: raw.edited_at_ms,
                pinned: raw.pinned,
                body,
                reply_to: None,
                attachment: None,
                reactions: raw.reactions.clone(),
                locked_notice,
            })
        }
        MessageBody::E2ee(env) => {
            let Some(key) = sess.keyring.get_key(raw.channel_id, env.epoch).cloned() else {
                return Err(raw.clone());
            };
            let guard = sess
                .keyring
                .live_text_replay_mut(raw.channel_id, env.epoch, raw.sender_id);
            match open_chat_payload_live(&key, raw.sender_id, env, guard) {
                Ok(plain) => {
                    if let Some(ref att) = plain.attachment {
                        sess.attachment_keys.insert(att.meta.hash, att.clone());
                    }
                    Ok(DecryptedChatMessage {
                        id: raw.id,
                        channel_id: raw.channel_id,
                        sender_id: raw.sender_id,
                        sender_name: raw.sender_name.clone(),
                        sender_color: raw.sender_color,
                        timestamp_unix_ms: raw.timestamp_unix_ms,
                        edited_at_ms: raw.edited_at_ms,
                        pinned: raw.pinned,
                        body: plain.body,
                        reply_to: plain.reply_to,
                        attachment: plain.attachment,
                        reactions: raw.reactions.clone(),
                        locked_notice: None,
                    })
                }
                Err(e) => Ok(DecryptedChatMessage {
                    id: raw.id,
                    channel_id: raw.channel_id,
                    sender_id: raw.sender_id,
                    sender_name: raw.sender_name.clone(),
                    sender_color: raw.sender_color,
                    timestamp_unix_ms: raw.timestamp_unix_ms,
                    edited_at_ms: raw.edited_at_ms,
                    pinned: raw.pinned,
                    body: String::new(),
                    reply_to: None,
                    attachment: None,
                    reactions: raw.reactions.clone(),
                    locked_notice: Some(e),
                }),
            }
        }
    }
}

fn decrypt_snapshot_msg(sess: &mut ActiveSession, raw: EncryptedChatMessage) -> DecryptedChatMessage {
    match &raw.payload {
        MessageBody::SystemNotice(text) => DecryptedChatMessage {
            id: raw.id,
            channel_id: raw.channel_id,
            sender_id: raw.sender_id,
            sender_name: raw.sender_name,
            sender_color: raw.sender_color,
            timestamp_unix_ms: raw.timestamp_unix_ms,
            edited_at_ms: raw.edited_at_ms,
            pinned: raw.pinned,
            body: if raw.sender_id == 0 {
                text.clone()
            } else {
                String::new()
            },
            reply_to: None,
            attachment: None,
            reactions: raw.reactions,
            locked_notice: if raw.sender_id == 0 {
                None
            } else {
                Some("Pesan tidak terenkripsi ditolak".into())
            },
        },
        MessageBody::E2ee(env) => {
            if let Some(key) = sess.keyring.get_key(raw.channel_id, env.epoch).cloned() {
                match open_chat_payload_stateless(&key, raw.sender_id, env) {
                    Ok(plain) => {
                        if let Some(ref att) = plain.attachment {
                            sess.attachment_keys.insert(att.meta.hash, att.clone());
                        }
                        DecryptedChatMessage {
                            id: raw.id,
                            channel_id: raw.channel_id,
                            sender_id: raw.sender_id,
                            sender_name: raw.sender_name,
                            sender_color: raw.sender_color,
                            timestamp_unix_ms: raw.timestamp_unix_ms,
                            edited_at_ms: raw.edited_at_ms,
                            pinned: raw.pinned,
                            body: plain.body,
                            reply_to: plain.reply_to,
                            attachment: plain.attachment,
                            reactions: raw.reactions,
                            locked_notice: None,
                        }
                    }
                    Err(e) => DecryptedChatMessage {
                        id: raw.id,
                        channel_id: raw.channel_id,
                        sender_id: raw.sender_id,
                        sender_name: raw.sender_name,
                        sender_color: raw.sender_color,
                        timestamp_unix_ms: raw.timestamp_unix_ms,
                        edited_at_ms: raw.edited_at_ms,
                        pinned: raw.pinned,
                        body: String::new(),
                        reply_to: None,
                        attachment: None,
                        reactions: raw.reactions,
                        locked_notice: Some(e),
                    },
                }
            } else {
                DecryptedChatMessage {
                    id: raw.id,
                    channel_id: raw.channel_id,
                    sender_id: raw.sender_id,
                    sender_name: raw.sender_name,
                    sender_color: raw.sender_color,
                    timestamp_unix_ms: raw.timestamp_unix_ms,
                    edited_at_ms: raw.edited_at_ms,
                    pinned: raw.pinned,
                    body: String::new(),
                    reply_to: None,
                    attachment: None,
                    reactions: raw.reactions,
                    locked_notice: Some(format!(
                        "[Pesan terenkripsi Epoch #{} — kunci tidak dibagikan ke sesi Anda]",
                        env.epoch
                    )),
                }
            }
        }
    }
}

fn retry_pending_decrypts(sess: &mut ActiveSession, ch_id: ChannelId) {
    let mut still_waiting = Vec::new();
    let drained = std::mem::take(&mut sess.pending_decrypt_raw);
    for raw in drained {
        if raw.channel_id != ch_id {
            still_waiting.push(raw);
            continue;
        }
        match decrypt_live_msg(sess, &raw) {
            Ok(dec) => {
                let list = sess.messages.entry(ch_id).or_default();
                list.push(dec);
                list.sort_by_key(|m| m.id);
            }
            Err(r) => still_waiting.push(r),
        }
    }
    sess.pending_decrypt_raw = still_waiting;
}

/// Pure helper usable by both `ChannelKeyring` tests and controller to get a channel's active epoch key.
pub fn current_epoch_key(keyring: &ChannelKeyring, channel_id: ChannelId) -> Option<ChannelEpochKey> {
    keyring.active_key(channel_id).cloned()
}

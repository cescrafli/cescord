use crate::core::e2ee_ctrl::{
    drive_paced_e2ee_queues, ensure_channel_epoch, ingest_bundles_into_directory,
    process_pending_kick_rotations, send_epoch_sync_request,
};
use crate::core::frame_handlers::handle_server_frame;
use crate::core::state::{
    ActiveSession, AppController, DecodedImageReady, SessionMode, TofuConflict, UiViewState,
    ViewMode,
};
use crate::core::transfer_ctrl::{handle_bg_op_result, prune_stale_downloads, pump_download_queue};
use crate::net::ClientEvent;
use cescord_crypto::group_keys::ChannelKeyring;
use cescord_crypto::tofu::PeerTrustDirectory;
use cescord_proto::{
    ChannelId, ChannelKind, ControlClientFrame, ControlServerFrame, EpochId, ServerSnapshot,
    UserProfile,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

impl AppController {
    pub fn process_events(&mut self) -> (Vec<DecodedImageReady>, Vec<(String, Vec<u8>)>) {
        self.poll_reconnect();

        let mut images = Vec::new();
        let mut save_dialogs = Vec::new();

        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                ClientEvent::LocalServerStarted(proc) => {
                    self.server_addr_input = proc.tcp_addr.clone();
                    self.local_server = Some(*proc);
                }
                ClientEvent::SessionContext {
                    identity,
                    prekey_secrets,
                    active_prekey,
                    prekey_grace_count,
                    pinned_peers,
                    verified_safety_peers,
                    persisted_epoch_hashes,
                    persisted_epoch_prev_hashes,
                    persisted_epoch_secrets,
                    persisted_edit_revisions,
                    ..
                } => {
                    self.pending_identity = Some(*identity);
                    self.pending_prekey_secrets = prekey_secrets;
                    self.pending_active_prekey = active_prekey;
                    self.pending_prekey_grace_count = prekey_grace_count;
                    self.pending_pinned_peers = pinned_peers;
                    self.pending_verified_safety = verified_safety_peers;
                    self.pending_epoch_hashes = persisted_epoch_hashes;
                    self.pending_epoch_prev_hashes = persisted_epoch_prev_hashes;
                    self.pending_epoch_secrets = persisted_epoch_secrets;
                    self.pending_edit_revisions = persisted_edit_revisions;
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
                    if let Some(auth) = self.pending_auth.take() {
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
                        self.pending_auth = None;
                        self.banner_message = Some((reason, true));
                    }
                }
                ClientEvent::Server(ControlServerFrame::AuthOk { user, snapshot, .. }) => {
                    self.handle_auth_ok(user, snapshot);
                }
                ClientEvent::Server(frame) => handle_server_frame(self, frame),
            }
        }

        if let SessionMode::Connected(ref mut sess) = self.session {
            sess.epoch_proposal_inflight
                .retain(|_, ts| ts.elapsed() < Duration::from_secs(6));
            sess.last_epoch_sync_req
                .retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(1));
            sess.history_load_inflight
                .retain(|_, ts| ts.elapsed() < Duration::from_secs(15));
            process_pending_kick_rotations(sess);
            drive_paced_e2ee_queues(sess);
            prune_stale_downloads(sess);
            pump_download_queue(sess);
            sess.typing_users
                .retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(6));

            let mut bg_errors = Vec::new();
            while let Ok(bg) = sess.bg_rx.try_recv() {
                handle_bg_op_result(sess, bg, &mut images, &mut save_dialogs, &mut bg_errors);
            }
            if let Some(first_err) = bg_errors.into_iter().next() {
                self.banner_message = Some((first_err, true));
            } else if let Some(notice) = sess.pending_banner_notice.take() {
                self.banner_message = Some((notice, false));
            }
        }

        (images, save_dialogs)
    }

    fn handle_auth_ok(&mut self, user: UserProfile, snapshot: ServerSnapshot) {
        self.pending_auth = None;
        self.tofu_conflict = None;
        let (Some(conn), Some(user_identity)) =
            (self.pending_conn.take(), self.pending_identity.take())
        else {
            self.banner_message = Some(("Koneksi terputus saat init sesi E2EE.".into(), true));
            self.session = SessionMode::Disconnected;
            return;
        };
        self.pending_connect_task = None;
        self.reconnect_attempts = 0;
        self.next_reconnect_at = None;
        self.saved_session = self
            .trust_store
            .as_ref()
            .and_then(|s| s.load_last_session().ok().flatten());

        let server_scope = crate::store::fp_scope_key(&conn.server_fingerprint);
        let mut peer_trust = PeerTrustDirectory::default();
        let pins = std::mem::take(&mut self.pending_pinned_peers);
        peer_trust.seed_pinned(pins);
        let mut verified_safety_peers = std::mem::take(&mut self.pending_verified_safety);
        let persisted_hashes: HashMap<(ChannelId, EpochId), [u8; 32]> =
            std::mem::take(&mut self.pending_epoch_hashes);
        let persisted_prev_hashes: HashMap<(ChannelId, EpochId), [u8; 32]> =
            std::mem::take(&mut self.pending_epoch_prev_hashes);
        let prekey_secrets = std::mem::take(&mut self.pending_prekey_secrets);
        let active_prekey = self.pending_active_prekey.take();
        let prekey_grace_count = std::mem::take(&mut self.pending_prekey_grace_count);
        let persisted_epoch_secrets = std::mem::take(&mut self.pending_epoch_secrets);
        let persisted_edit_revisions = std::mem::take(&mut self.pending_edit_revisions);
        ingest_bundles_into_directory(
            &snapshot.peer_bundles,
            &mut peer_trust,
            &mut verified_safety_peers,
            &server_scope,
            self.trust_store.as_ref(),
            Some(self.rt.handle()),
            Some(&conn.voice_crypto),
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
                snapshot
                    .channels
                    .iter()
                    .find(|c| c.guild_id == selected_guild && c.kind == ChannelKind::WarungTeks)
            })
            .map(|c| c.id)
            .unwrap_or(1);

        let status_draft = user.status_line.clone();
        let (bg_tx, bg_rx) = mpsc::unbounded_channel();
        let keyring = match ChannelKeyring::new() {
            Ok(k) => k,
            Err(e) => {
                self.banner_message = Some((e, true));
                self.session = SessionMode::Disconnected;
                return;
            }
        };

        let known_server_epochs: HashMap<ChannelId, EpochId> =
            snapshot.active_channel_epochs.iter().copied().collect();
        let now = Instant::now();

        let mut sess = Box::new(ActiveSession {
            conn,
            rt_handle: self.rt.handle().clone(),
            trust_store: self.trust_store.clone(),
            server_addr: self.server_addr_input.clone(),
            server_scope,
            server_name: snapshot.server_name,
            me: user,
            user_identity,
            invite_code: None,
            banned_users: snapshot.banned_users,
            prekey_secrets,
            active_prekey,
            prekey_grace_count,
            keyring,
            peer_trust,
            verified_safety_peers,
            epoch_hashes: persisted_hashes,
            epoch_prev_hashes: persisted_prev_hashes,
            epoch_rosters: HashMap::new(),
            known_server_epochs,
            persisted_epoch_secrets,
            proposed_epoch_keys: HashMap::new(),
            edit_revisions: persisted_edit_revisions,
            pending_banner_notice: None,
            loaded_history_channels: HashSet::new(),
            history_exhausted_channels: HashSet::new(),
            history_load_inflight: HashMap::new(),
            pending_epochs: HashMap::new(),
            epoch_bridge_step: HashMap::new(),
            stalled_epoch_bridges: HashMap::new(),
            last_epoch_sync_req: HashMap::new(),
            queued_epoch_syncs: VecDeque::new(),
            last_paced_sync_at: now - Duration::from_secs(1),
            equivocation_alerts: Vec::new(),
            kicked_users: HashSet::new(),
            pending_kick_rotations: HashMap::new(),
            queued_kick_rotations: VecDeque::new(),
            last_paced_rotation_at: now - Duration::from_secs(1),
            epoch_proposal_inflight: HashMap::new(),
            pending_epoch_rechecks: HashMap::new(),
            pending_outgoing: HashMap::new(),
            pending_decrypt_raw: Vec::new(),
            pending_history_raw: HashMap::new(),
            pending_edit_retries: Vec::new(),
            history_seq_ledger: HashMap::new(),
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
            last_typing_sent: now - Duration::from_secs(5),
            vad_threshold: 0.015,
            mic_gain: 1.0,
            push_to_talk: false,
            mic_test_active: false,
            audio_inputs_cache: Vec::new(),
            audio_outputs_cache: Vec::new(),
            audio_devices_loading: false,
            audio_devices_probed: false,
            selected_input_device: None,
            selected_output_device: None,
            latency_ms: 0,
            rekey_epoch: 0,
            voice: None,
            next_transfer_id: 1,
            pending_attachment: None,
            requested_attachments: HashSet::new(),
            wire_downloads_inflight: HashMap::new(),
            download_queue: VecDeque::new(),
            failed_attachments: HashMap::new(),
            decrypting_attachments: HashSet::new(),
            decoding_images: HashSet::new(),
            undecodable_images: HashSet::new(),
            inflight_downloads: HashMap::new(),
            file_downloads: HashMap::new(),
            file_download_order: VecDeque::new(),
            pending_save_dialogs: HashSet::new(),
            next_paced_wakeup_at: None,
            self_initiated_dm: None,
            self_pending_create_guild: false,
            self_pending_create_channel: false,
            bg_tx,
            bg_rx,
            wakeup: Arc::clone(&self.wakeup),
            ui: UiViewState::new(status_draft),
        });

        // Prioritize the currently selected channel immediately; pace remaining channels cleanly
        // so servers with >26 channels/DMs never trip the connection's initial burst quota.
        let mut selected_has_epoch = false;
        for &(cid, active_ep) in &snapshot.active_channel_epochs {
            let from_ep = active_ep.max(1);
            if cid == selected_channel {
                selected_has_epoch = true;
                send_epoch_sync_request(&mut sess, cid, from_ep);
            } else {
                sess.queued_epoch_syncs.push_back((cid, from_ep));
            }
        }
        if !selected_has_epoch {
            ensure_channel_epoch(&mut sess, selected_channel, false);
        }
        if sess.loaded_history_channels.insert(selected_channel) {
            sess.history_load_inflight.insert(selected_channel, now);
            sess.conn.send(ControlClientFrame::LoadOlderMessages {
                channel_id: selected_channel,
                before_message_id: u64::MAX,
                limit: 50,
            });
        }
        if !sess.queued_epoch_syncs.is_empty() {
            sess.schedule_paced_wakeup(Duration::from_millis(200));
        }

        self.banner_message = None;
        self.session = SessionMode::Connected(sess);
    }
}

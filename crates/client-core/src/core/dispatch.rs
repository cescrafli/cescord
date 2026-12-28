use crate::core::bounded_queue::bg_op_channel;
use crate::core::e2ee_ctrl::{
    drive_paced_e2ee_queues, ingest_bundles_into_directory, process_pending_kick_rotations,
    reconcile_prekey_with_server, send_epoch_sync_request,
};
use crate::core::frame_handlers::handle_server_frame;
use crate::core::state::{
    ActiveSession, AppController, DecodedImageReady, E2eeSessionState, HistorySyncState,
    ModerationState, PendingSessionContext, SessionMode, TofuConflict, TransferState, UiViewState,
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
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use zeroize::Zeroizing;

impl AppController {
    #[allow(clippy::type_complexity)]
    pub fn process_events(
        &mut self,
    ) -> (Vec<DecodedImageReady>, Vec<(String, Zeroizing<Vec<u8>>)>) {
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
                    active_is_imported,
                    imported_prekey_ids,
                    prekey_grace_count,
                    pinned_peers,
                    verified_safety_peers,
                    persisted_epoch_hashes,
                    persisted_epoch_prev_hashes,
                    persisted_edit_revisions,
                    strict_ephemeral_fs,
                    ..
                } => {
                    self.pending_session = Some(PendingSessionContext {
                        identity: *identity,
                        prekey_secrets,
                        active_prekey,
                        active_is_imported,
                        imported_prekey_ids,
                        prekey_grace_count,
                        pinned_peers,
                        verified_safety: verified_safety_peers,
                        epoch_hashes: persisted_epoch_hashes,
                        epoch_prev_hashes: persisted_epoch_prev_hashes,
                        edit_revisions: persisted_edit_revisions,
                        strict_ephemeral_fs,
                    });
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
                        self.tofu_conflict = Some(TofuConflict::new(
                            self.server_addr_input.clone(),
                            expected,
                            received,
                            auth,
                        ));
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
                        && (was_connected || self.reconnect_attempts > 0)
                        && self.saved_session.is_some()
                    {
                        let delay_secs = (2u64 << self.reconnect_attempts.min(5)).min(60);
                        self.reconnect_attempts = self.reconnect_attempts.saturating_add(1);
                        self.next_reconnect_at =
                            Some(Instant::now() + Duration::from_secs(delay_secs));
                        self.banner_message =
                            Some((format!("{reason} — reconnecting in {delay_secs}s..."), true));
                    } else if self.tofu_conflict.is_none() {
                        self.pending_auth = None;
                        self.banner_message = Some((reason, true));
                    }
                }
                ClientEvent::BackupFilePicked(picked) => {
                    if let Some(path) = picked {
                        self.backup_import_busy = false;
                        self.spawn_import_identity_backup_from_path(path);
                    } else {
                        self.backup_import_busy = false;
                    }
                }
                ClientEvent::AuthNotice {
                    message,
                    is_err,
                    store,
                } => {
                    self.backup_import_busy = false;
                    if let Some(st) = store
                        && self.trust_store.is_none()
                    {
                        self.trust_store = Some(st);
                    }
                    if !message.is_empty() {
                        self.banner_message = Some((message, is_err));
                    }
                }
                ClientEvent::Server(ControlServerFrame::AuthOk { user, snapshot, .. }) => {
                    self.handle_auth_ok(user, snapshot);
                }
                ClientEvent::Server(frame) => handle_server_frame(self, frame),
            }
        }

        if let SessionMode::Connected(ref mut sess) = self.session {
            sess.e2ee
                .epoch_proposal_inflight
                .retain(|_, ts| ts.elapsed() < Duration::from_secs(6));
            sess.e2ee
                .last_epoch_sync_req
                .retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(1));
            sess.history
                .history_load_inflight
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
        self.clear_password_buffers();
        self.pending_auth = None;
        self.tofu_conflict = None;
        let (Some(conn), Some(pending_ctx)) =
            (self.pending_conn.take(), self.pending_session.take())
        else {
            self.banner_message = Some((
                "Connection dropped while initializing E2EE session.".into(),
                true,
            ));
            self.session = SessionMode::Disconnected;
            return;
        };
        let user_identity = pending_ctx.identity;
        self.pending_connect_task = None;
        self.reconnect_attempts = 0;
        self.next_reconnect_at = None;
        self.saved_session = self
            .trust_store
            .as_ref()
            .and_then(|s| s.load_last_session().ok().flatten());

        let server_scope = crate::store::fp_scope_key(&conn.server_fingerprint);
        let mut peer_trust = PeerTrustDirectory::default();
        peer_trust.seed_pinned(pending_ctx.pinned_peers);
        let mut verified_safety_peers = pending_ctx.verified_safety;
        let persisted_hashes = pending_ctx.epoch_hashes;
        let persisted_prev_hashes = pending_ctx.epoch_prev_hashes;
        let prekey_secrets = pending_ctx.prekey_secrets;
        let active_prekey = pending_ctx.active_prekey;
        let active_is_imported = pending_ctx.active_is_imported;
        let imported_prekey_ids = pending_ctx.imported_prekey_ids;
        let prekey_grace_count = pending_ctx.prekey_grace_count;
        let persisted_edit_revisions = pending_ctx.edit_revisions;
        let edit_revision_order = persisted_edit_revisions.keys().copied().collect();
        let strict_ephemeral_fs = pending_ctx.strict_ephemeral_fs;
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
                c.guild_id == selected_guild && c.kind == ChannelKind::Text && c.name == "general"
            })
            .or_else(|| {
                snapshot
                    .channels
                    .iter()
                    .find(|c| c.guild_id == selected_guild && c.kind == ChannelKind::Text)
            })
            .map(|c| c.id)
            .unwrap_or(1);

        let status_draft = user.status_line.clone();
        let (bg_tx, bg_rx) = bg_op_channel();
        let (persist_done_tx, persist_done_rx) = watch::channel(0u64);
        let keyring = ChannelKeyring::new();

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
            pending_banner_notice: None,
            e2ee: E2eeSessionState {
                keyring,
                peer_trust,
                verified_safety_peers,
                prekey_secrets,
                active_prekey,
                active_is_imported,
                imported_prekey_ids,
                prekey_grace_count,
                prekey_publish_confirmed: true,
                prekey_fast_forwarded_once: false,
                prekey_recovery_halted: false,
                last_prekey_publish_attempt: None,
                strict_ephemeral_fs,
                epoch_hashes: persisted_hashes,
                epoch_prev_hashes: persisted_prev_hashes,
                epoch_rosters: HashMap::new(),
                epoch_meta_order: VecDeque::new(),
                session_boot_epochs: known_server_epochs.clone(),
                own_sent_epochs_seen: HashSet::new(),
                known_server_epochs,
                proposed_epoch_keys: HashMap::new(),
                pending_epochs: HashMap::new(),
                epoch_bridge_step: HashMap::new(),
                stalled_epoch_bridges: HashMap::new(),
                last_epoch_sync_req: HashMap::new(),
                queued_epoch_syncs: VecDeque::new(),
                last_paced_sync_at: now - Duration::from_secs(1),
                pending_kick_rotations: HashMap::new(),
                queued_kick_rotations: VecDeque::new(),
                last_paced_rotation_at: now - Duration::from_secs(1),
                epoch_proposal_inflight: HashMap::new(),
                pending_epoch_rechecks: HashMap::new(),
                persist_lock: Arc::new(StdMutex::new(())),
                persist_gen: 0,
                persist_done_tx,
                persist_done_rx,
            },
            history: HistorySyncState {
                loaded_history_channels: HashSet::new(),
                history_exhausted_channels: HashSet::new(),
                history_load_inflight: HashMap::new(),
                history_seq_ledger: HashMap::new(),
                history_seq_order: VecDeque::new(),
                edit_revisions: persisted_edit_revisions,
                edit_revision_order,
                pending_outgoing: HashMap::new(),
                pending_decrypt_raw: Vec::new(),
                pending_history_raw: HashMap::new(),
                pending_edit_retries: Vec::new(),
            },
            transfers: TransferState {
                next_transfer_id: 1,
                pending_attachment: None,
                pending_uploads: HashMap::new(),
                attachment_keys: HashMap::new(),
                attachment_key_order: VecDeque::new(),
                requested_attachments: HashSet::new(),
                wire_downloads_inflight: HashMap::new(),
                download_queue: VecDeque::new(),
                failed_attachments: HashMap::new(),
                decrypting_attachments: HashMap::new(),
                decoding_images: HashMap::new(),
                undecodable_images: HashSet::new(),
                inflight_downloads: HashMap::new(),
                file_downloads: HashMap::new(),
                file_download_order: VecDeque::new(),
                file_download_bytes: 0,
                pending_save_dialogs: HashSet::new(),
            },
            moderation: ModerationState {
                invite_code: None,
                banned_users: snapshot.banned_users,
                kicked_users: HashSet::new(),
                equivocation_alerts: Vec::new(),
            },
            ui: UiViewState::new(status_draft),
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
            next_paced_wakeup_at: None,
            self_initiated_dm: None,
            self_pending_create_guild: false,
            self_pending_create_channel: false,
            bg_tx,
            bg_rx,
            wakeup: Arc::clone(&self.wakeup),
        });

        reconcile_prekey_with_server(&mut sess, &snapshot.peer_bundles);

        // Prioritize syncing the active channel immediately; lazy rotate-on-send creates Genesis/new epochs only when transmitting.
        for &(cid, active_ep) in &snapshot.active_channel_epochs {
            let from_ep = active_ep.max(1);
            if cid == selected_channel {
                send_epoch_sync_request(&mut sess, cid, from_ep);
            } else {
                sess.e2ee.queued_epoch_syncs.push_back((cid, from_ep));
            }
        }
        if sess
            .history
            .loaded_history_channels
            .insert(selected_channel)
        {
            sess.history
                .history_load_inflight
                .insert(selected_channel, now);
            sess.conn.send(ControlClientFrame::LoadOlderMessages {
                channel_id: selected_channel,
                before_message_id: u64::MAX,
                limit: 50,
            });
        }
        if !sess.e2ee.queued_epoch_syncs.is_empty() || !sess.e2ee.prekey_publish_confirmed {
            sess.schedule_paced_wakeup(Duration::from_millis(200));
        }

        self.banner_message = None;
        self.session = SessionMode::Connected(sess);
    }
}

pub use crate::WakeupSlot;
use crate::audio::VoiceEngine;
use crate::core::bounded_queue::{
    BgOpReceiver, BgOpSender, ClientEventReceiver, ClientEventSender,
};
use crate::net::{AuthRequest, ClientConnection, EncryptedUploadTicket, LocalServerProcess};
use crate::store::TofuTrustStore;
use cescord_crypto::group_keys::{ChannelEpochKey, ChannelKeyring};
use cescord_crypto::identity::{HybridSignedPrekeySecret, HybridUserIdentity};
use cescord_crypto::tofu::PeerTrustDirectory;
use cescord_proto::{
    BannedUserInfo, ChannelId, ChannelInfo, ChannelKind, EncryptedAttachmentRef,
    EncryptedChatMessage, EncryptedChatPayload, EpochId, GroupEpochProposal, GuildId, GuildInfo,
    MessageId, PlainChatContent, ReactionCount, Role, SecretToken, SignedGroupEpoch,
    SignedPrekeyBundle, UserId, UserProfile,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_ATTACHMENT_KEY_CACHE: usize = 512;
pub const MAX_HISTORY_LEDGER_KEYS: usize = 128;
pub const MAX_EDIT_REVISION_ENTRIES: usize = 4096;
pub const MAX_EQUIVOCATION_ALERTS: usize = 64;

#[derive(PartialEq, Eq)]
pub enum AuthTab {
    Login,
    Register,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Home,
    Guild(GuildId),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    Account,
    VoiceAudio,
    QuantumSecurity,
}

#[derive(Clone, Debug)]
pub struct TofuConflict {
    pub addr: String,
    pub expected: [u8; 32],
    pub received: [u8; 32],
    pub pending_auth: AuthRequest,
    pub out_of_band_verified: bool,
    pub typed_hex_prefix: String,
    pub focus_cancel_once: bool,
}

impl TofuConflict {
    pub fn new(
        addr: String,
        expected: [u8; 32],
        received: [u8; 32],
        pending_auth: AuthRequest,
    ) -> Self {
        Self {
            addr,
            expected,
            received,
            pending_auth,
            out_of_band_verified: false,
            typed_hex_prefix: String::new(),
            focus_cancel_once: true,
        }
    }

    pub fn format_fingerprint_blocks(fp: &[u8; 32]) -> String {
        let hex: String = fp.iter().map(|b| format!("{b:02X}")).collect();
        let mut out = String::with_capacity(hex.len() + 20);
        for (idx, chunk) in hex.as_bytes().chunks(4).enumerate() {
            if idx == 8 {
                out.push('\n');
            } else if idx > 0 {
                out.push(' ');
            }
            if let Ok(s) = std::str::from_utf8(chunk) {
                out.push_str(s);
            }
        }
        out
    }

    pub fn expected_prefix_6(&self) -> String {
        self.received[..3]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect()
    }

    pub fn can_trust_new_key(&self) -> bool {
        if !self.out_of_band_verified {
            return false;
        }
        let cleaned: String = self
            .typed_hex_prefix
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != ':' && *c != '-')
            .collect::<String>()
            .to_ascii_uppercase();
        cleaned.len() == 6 && cleaned == self.expected_prefix_6()
    }
}

/// Client-decrypted chat message view produced exclusively inside client memory.
#[derive(Clone, Debug)]
pub struct DecryptedChatMessage {
    pub id: MessageId,
    pub channel_id: ChannelId,
    pub sender_id: UserId,
    pub sender_name: String,
    pub sender_color: [u8; 3],
    pub timestamp_unix_ms: u64,
    pub edited_at_ms: Option<u64>,
    pub edit_revision: u32,
    pub pinned: bool,
    pub body: String,
    pub reply_to: Option<MessageId>,
    pub reply_preview: Option<String>,
    pub attachment: Option<EncryptedAttachmentRef>,
    pub reactions: Vec<ReactionCount>,
    pub locked_notice: Option<String>,
}

pub struct DecryptedHistoryItem {
    pub msg: DecryptedChatMessage,
    /// `(epoch, sender_seq)` proof checked against `history_seq_ledger` for unedited `New` rows.
    pub new_seq_proof: Option<(EpochId, u64)>,
    /// `(edit_revision, signed_at_unix_ms)` persisted to `MESSAGE_EDIT_LEDGER_TABLE`.
    pub edit_proof: Option<(u32, u64)>,
}

pub struct ComposerBackup {
    pub raw_draft: String,
    pub reply_to: Option<MessageId>,
    pub attachment: Option<(ChannelId, String, EncryptedAttachmentRef)>,
}

pub enum QueuedE2eeWrite {
    New {
        content: PlainChatContent,
        backup: Option<Box<ComposerBackup>>,
    },
    Edit {
        message_id: MessageId,
        content: PlainChatContent,
        backup_draft: Option<String>,
    },
}

pub use crate::image_guard::DecodedImageReady;

pub enum BgOpResult {
    PreparedUpload {
        ticket: EncryptedUploadTicket,
        cipher_bytes: Vec<u8>,
        expected_blake3: [u8; 32],
    },
    HistoryBatchDecrypted {
        channel_id: ChannelId,
        items: Vec<DecryptedHistoryItem>,
        unlocked_attachments: Vec<([u8; 32], EncryptedAttachmentRef)>,
    },
    AttachmentDecrypted {
        hash: [u8; 32],
        filename: String,
        plain_bytes: Zeroizing<Vec<u8>>,
        decoded_image: Option<DecodedImageReady>,
        open_save_dialog: bool,
    },
    AttachmentDecryptFailed {
        hash: [u8; 32],
        reason: String,
    },
    ImageDecodeFailed {
        hash: [u8; 32],
    },
    ImageDecoded(DecodedImageReady),
    AudioDevicesListed {
        inputs: Vec<String>,
        outputs: Vec<String>,
    },
    EpochProposalReady {
        channel_id: ChannelId,
        proposal: Box<GroupEpochProposal>,
        epoch_key: ChannelEpochKey,
    },
    EpochProposalFailed {
        channel_id: ChannelId,
        reason: String,
    },
    PrekeyRotated {
        secrets: Vec<HybridSignedPrekeySecret>,
        active_bundle: SignedPrekeyBundle,
        active_is_imported: bool,
        imported_prekey_ids: HashSet<u64>,
        grace_count: usize,
        notice: Option<String>,
    },
    PrekeyFastForwardFailed(String),
    EpochCachePurged {
        removed: usize,
    },
    Notice(String),
    Error(String),
}

pub struct PendingEditRetry {
    pub channel_id: ChannelId,
    pub message_id: MessageId,
    pub edited_at_ms: u64,
    pub envelope: EncryptedChatPayload,
}

#[derive(Clone, Copy, Debug)]
pub struct PendingKickRotation {
    pub kicked_uid: UserId,
    pub primary_uid: UserId,
    pub primary_deadline: Instant,
    pub hard_deadline: Instant,
}

/// Zeroizes key material when evicted from `TransferState::attachment_keys`.
#[derive(Clone)]
pub struct CachedAttachmentKey {
    pub inner: EncryptedAttachmentRef,
}

impl Drop for CachedAttachmentKey {
    fn drop(&mut self) {
        self.inner.file_key.zeroize();
        self.inner.file_nonce.zeroize();
    }
}

pub struct E2eeSessionState {
    pub keyring: ChannelKeyring,
    pub peer_trust: PeerTrustDirectory,
    pub verified_safety_peers: HashSet<UserId>,
    pub prekey_secrets: Vec<HybridSignedPrekeySecret>,
    pub active_prekey: Option<SignedPrekeyBundle>,
    pub active_is_imported: bool,
    pub imported_prekey_ids: HashSet<u64>,
    pub prekey_grace_count: usize,
    pub prekey_publish_confirmed: bool,
    pub prekey_fast_forwarded_once: bool,
    pub prekey_recovery_halted: bool,
    pub last_prekey_publish_attempt: Option<Instant>,
    pub strict_ephemeral_fs: bool,
    pub epoch_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
    pub epoch_prev_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
    pub epoch_rosters: HashMap<(ChannelId, EpochId), HashSet<UserId>>,
    pub epoch_meta_order: VecDeque<(ChannelId, EpochId)>,
    pub session_boot_epochs: HashMap<ChannelId, EpochId>,
    pub own_sent_epochs_seen: HashSet<(ChannelId, EpochId)>,
    pub known_server_epochs: HashMap<ChannelId, EpochId>,
    pub proposed_epoch_keys: HashMap<(ChannelId, EpochId, [u8; 32]), ChannelEpochKey>,
    pub pending_epochs: HashMap<(ChannelId, EpochId), SignedGroupEpoch>,
    pub epoch_bridge_step: HashMap<ChannelId, u64>,
    pub stalled_epoch_bridges: HashMap<ChannelId, (EpochId, u8)>,
    pub last_epoch_sync_req: HashMap<ChannelId, (EpochId, Instant)>,
    pub queued_epoch_syncs: VecDeque<(ChannelId, EpochId)>,
    pub last_paced_sync_at: Instant,
    pub pending_kick_rotations: HashMap<ChannelId, PendingKickRotation>,
    pub queued_kick_rotations: VecDeque<(ChannelId, UserId)>,
    pub last_paced_rotation_at: Instant,
    pub epoch_proposal_inflight: HashMap<ChannelId, Instant>,
    pub pending_epoch_rechecks: HashMap<ChannelId, bool>,
    pub persist_lock: Arc<StdMutex<()>>,
    pub persist_gen: u64,
    pub persist_done_tx: tokio::sync::watch::Sender<u64>,
    pub persist_done_rx: tokio::sync::watch::Receiver<u64>,
}

pub struct HistorySyncState {
    pub loaded_history_channels: HashSet<ChannelId>,
    pub history_exhausted_channels: HashSet<ChannelId>,
    pub history_load_inflight: HashMap<ChannelId, Instant>,
    pub history_seq_ledger: HashMap<(ChannelId, EpochId, UserId), BTreeMap<MessageId, u64>>,
    pub history_seq_order: VecDeque<(ChannelId, EpochId, UserId)>,
    pub edit_revisions: HashMap<(ChannelId, MessageId), (u32, u64)>,
    pub edit_revision_order: VecDeque<(ChannelId, MessageId)>,
    pub pending_outgoing: HashMap<ChannelId, Vec<QueuedE2eeWrite>>,
    pub pending_decrypt_raw: Vec<EncryptedChatMessage>,
    pub pending_history_raw: HashMap<ChannelId, Vec<EncryptedChatMessage>>,
    pub pending_edit_retries: Vec<PendingEditRetry>,
}

impl HistorySyncState {
    pub fn record_edit_revision(&mut self, cid: ChannelId, mid: MessageId, rev: u32, ts: u64) {
        let key = (cid, mid);
        if !self.edit_revisions.contains_key(&key) {
            while self.edit_revision_order.len() >= MAX_EDIT_REVISION_ENTRIES {
                if let Some(oldest) = self.edit_revision_order.pop_front() {
                    self.edit_revisions.remove(&oldest);
                }
            }
            self.edit_revision_order.push_back(key);
        }
        self.edit_revisions.insert(key, (rev, ts));
    }

    pub fn verify_and_record_seq(
        &mut self,
        cid: ChannelId,
        ep: EpochId,
        uid: UserId,
        msg_id: MessageId,
        seq: u64,
    ) -> Result<(), String> {
        let key = (cid, ep, uid);
        if !self.history_seq_ledger.contains_key(&key) {
            while self.history_seq_order.len() >= MAX_HISTORY_LEDGER_KEYS {
                if let Some(oldest) = self.history_seq_order.pop_front() {
                    self.history_seq_ledger.remove(&oldest);
                }
            }
            self.history_seq_order.push_back(key);
        }
        let map = self.history_seq_ledger.entry(key).or_default();
        if let Some(&existing_seq) = map.get(&msg_id) {
            return if existing_seq == seq {
                Ok(())
            } else {
                Err("REJECTED: Server swapped payload sequence on an existing MessageId.".into())
            };
        }
        if let Some((&_, &prev_seq)) = map.range(..msg_id).next_back()
            && seq <= prev_seq
        {
            return Err("REJECTED: Server manipulated E2EE message sequence ordering.".into());
        }
        if let Some((&_, &next_seq)) = map
            .range((Bound::Excluded(msg_id), Bound::Unbounded))
            .next()
            && seq >= next_seq
        {
            return Err("REJECTED: Server manipulated E2EE message sequence ordering.".into());
        }
        if map.len() < 4096 {
            map.insert(msg_id, seq);
        }
        Ok(())
    }

    pub fn retain_channel_only_not(&mut self, cid: ChannelId) {
        self.loaded_history_channels.remove(&cid);
        self.history_exhausted_channels.remove(&cid);
        self.history_load_inflight.remove(&cid);
        self.pending_outgoing.remove(&cid);
        self.pending_history_raw.remove(&cid);
        self.pending_decrypt_raw.retain(|m| m.channel_id != cid);
        self.pending_edit_retries.retain(|e| e.channel_id != cid);
        self.history_seq_ledger.retain(|&(c, _, _), _| c != cid);
        self.history_seq_order.retain(|&(c, _, _)| c != cid);
        self.edit_revisions.retain(|&(c, _), _| c != cid);
        self.edit_revision_order.retain(|&(c, _)| c != cid);
    }
}

pub struct TransferState {
    pub next_transfer_id: u64,
    pub pending_attachment: Option<(ChannelId, String, EncryptedAttachmentRef)>,
    pub pending_uploads: HashMap<u64, EncryptedUploadTicket>,
    pub attachment_keys: HashMap<[u8; 32], CachedAttachmentKey>,
    pub attachment_key_order: VecDeque<[u8; 32]>,
    pub requested_attachments: HashSet<[u8; 32]>,
    pub wire_downloads_inflight: HashMap<[u8; 32], Instant>,
    pub download_queue: VecDeque<[u8; 32]>,
    pub failed_attachments: HashMap<[u8; 32], Instant>,
    pub decrypting_attachments: HashMap<[u8; 32], Instant>,
    pub decoding_images: HashMap<[u8; 32], Instant>,
    pub undecodable_images: HashSet<[u8; 32]>,
    pub inflight_downloads: HashMap<[u8; 32], (usize, Vec<u8>, Instant)>,
    pub file_downloads: HashMap<[u8; 32], (String, Zeroizing<Vec<u8>>)>,
    pub file_download_order: VecDeque<[u8; 32]>,
    pub file_download_bytes: usize,
    pub pending_save_dialogs: HashSet<[u8; 32]>,
}

pub const MAX_CACHED_DOWNLOADS: usize = 32;
pub const MAX_CACHED_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;

impl TransferState {
    pub fn insert_attachment_key(&mut self, hash: [u8; 32], att: EncryptedAttachmentRef) {
        if !self.attachment_keys.contains_key(&hash) {
            while self.attachment_key_order.len() >= MAX_ATTACHMENT_KEY_CACHE {
                if let Some(oldest) = self.attachment_key_order.pop_front() {
                    self.attachment_keys.remove(&oldest);
                }
            }
            self.attachment_key_order.push_back(hash);
        }
        self.attachment_keys
            .insert(hash, CachedAttachmentKey { inner: att });
    }

    pub fn get_attachment_key(&self, hash: &[u8; 32]) -> Option<&EncryptedAttachmentRef> {
        self.attachment_keys.get(hash).map(|w| &w.inner)
    }

    pub fn insert_downloaded_file(
        &mut self,
        hash: [u8; 32],
        filename: String,
        data: Zeroizing<Vec<u8>>,
    ) {
        let new_len = data.len();
        if let Some((_, old)) = self.file_downloads.remove(&hash) {
            self.file_download_bytes = self.file_download_bytes.saturating_sub(old.len());
            self.file_download_order.retain(|&h| h != hash);
        }
        while (self.file_download_order.len() >= MAX_CACHED_DOWNLOADS
            || self.file_download_bytes.saturating_add(new_len) > MAX_CACHED_DOWNLOAD_BYTES)
            && let Some(oldest) = self.file_download_order.pop_front()
        {
            if let Some((_, evicted)) = self.file_downloads.remove(&oldest) {
                self.file_download_bytes = self.file_download_bytes.saturating_sub(evicted.len());
            }
        }
        self.file_download_order.push_back(hash);
        self.file_download_bytes = self.file_download_bytes.saturating_add(new_len);
        self.file_downloads.insert(hash, (filename, data));
    }
}

pub struct ModerationState {
    pub invite_code: Option<String>,
    pub banned_users: Vec<BannedUserInfo>,
    pub kicked_users: HashSet<UserId>,
    pub equivocation_alerts: Vec<String>,
}

impl ModerationState {
    pub fn record_alert(&mut self, msg: String) {
        if self.equivocation_alerts.contains(&msg) {
            return;
        }
        if self.equivocation_alerts.len() >= MAX_EQUIVOCATION_ALERTS {
            self.equivocation_alerts.remove(0);
        }
        self.equivocation_alerts.push(msg);
    }
}

/// Pure GUI presentation/modal/draft state cleanly isolated from domain E2EE & network session state.
pub struct UiViewState {
    pub show_voice_stage: bool,
    pub show_member_list: bool,
    pub collapsed_categories: HashSet<String>,

    pub reply_to: Option<MessageId>,
    pub editing_message: Option<(ChannelId, MessageId)>,
    pub editing_draft: String,
    pub draft: String,
    pub status_draft: String,
    pub search_query: String,

    pub settings_tab: Option<SettingsTab>,
    pub show_quantum_modal: bool,
    pub show_pinned_popover: bool,
    pub show_soundboard_bar: bool,
    pub show_self_status_menu: bool,
    pub show_quick_switcher: bool,
    pub quick_switcher_query: String,
    pub selected_profile_popover: Option<UserId>,
    pub show_dm_safety_modal: bool,
    pub confirm_delete_channel: Option<(ChannelId, String)>,

    pub show_create_guild: bool,
    pub new_guild_name: String,
    pub new_guild_motto: String,
    pub show_create_channel: bool,
    pub new_channel_category: String,
    pub new_channel_name: String,
    pub new_channel_kind: ChannelKind,
    pub new_channel_topic: String,
    pub backup_export_pw: String,
}

impl UiViewState {
    pub fn clear_backup_export_pw(&mut self) {
        self.backup_export_pw.zeroize();
    }

    pub fn take_backup_export_pw_zeroizing(&mut self) -> Zeroizing<String> {
        Zeroizing::new(std::mem::take(&mut self.backup_export_pw))
    }
}

impl Drop for UiViewState {
    fn drop(&mut self) {
        self.clear_backup_export_pw();
    }
}

impl UiViewState {
    pub fn new(status_draft: String) -> Self {
        Self {
            show_voice_stage: false,
            show_member_list: true,
            collapsed_categories: HashSet::new(),
            reply_to: None,
            editing_message: None,
            editing_draft: String::new(),
            draft: String::new(),
            status_draft,
            search_query: String::new(),
            settings_tab: None,
            show_quantum_modal: false,
            show_pinned_popover: false,
            show_soundboard_bar: false,
            show_self_status_menu: false,
            show_quick_switcher: false,
            quick_switcher_query: String::new(),
            selected_profile_popover: None,
            show_dm_safety_modal: false,
            confirm_delete_channel: None,
            show_create_guild: false,
            new_guild_name: String::new(),
            new_guild_motto: String::new(),
            show_create_channel: false,
            new_channel_category: "TEXT CHANNELS".into(),
            new_channel_name: String::new(),
            new_channel_kind: ChannelKind::Text,
            new_channel_topic: String::new(),
            backup_export_pw: String::new(),
        }
    }
}

pub enum SessionMode {
    Disconnected,
    Connecting(String),
    Connected(Box<ActiveSession>),
}

pub struct ActiveSession {
    pub conn: ClientConnection,
    pub rt_handle: tokio::runtime::Handle,
    pub trust_store: Option<Arc<TofuTrustStore>>,
    pub server_addr: String,
    pub server_scope: String,
    pub server_name: String,
    pub me: UserProfile,
    pub user_identity: HybridUserIdentity,
    pub pending_banner_notice: Option<String>,

    pub e2ee: E2eeSessionState,
    pub history: HistorySyncState,
    pub transfers: TransferState,
    pub moderation: ModerationState,
    pub ui: UiViewState,

    pub guilds: Vec<GuildInfo>,
    pub channels: Vec<ChannelInfo>,
    pub users: Vec<UserProfile>,
    pub messages: HashMap<ChannelId, Vec<DecryptedChatMessage>>,
    pub unread_counts: HashMap<ChannelId, u32>,

    pub view_mode: ViewMode,
    pub selected_guild: GuildId,
    pub selected_channel: ChannelId,
    pub typing_users: HashMap<(UserId, ChannelId), (String, Instant)>,
    pub last_typing_sent: Instant,

    pub vad_threshold: f32,
    pub mic_gain: f32,
    pub push_to_talk: bool,
    pub mic_test_active: bool,
    pub audio_inputs_cache: Vec<String>,
    pub audio_outputs_cache: Vec<String>,
    pub audio_devices_loading: bool,
    pub audio_devices_probed: bool,
    pub selected_input_device: Option<String>,
    pub selected_output_device: Option<String>,
    pub latency_ms: u64,
    pub rekey_epoch: u32,
    pub voice: Option<VoiceEngine>,
    pub next_paced_wakeup_at: Option<Instant>,

    pub self_initiated_dm: Option<UserId>,
    pub self_pending_create_guild: bool,
    pub self_pending_create_channel: bool,

    pub bg_tx: BgOpSender,
    pub bg_rx: BgOpReceiver,
    pub wakeup: WakeupSlot,
}

pub struct PendingSessionContext {
    pub identity: HybridUserIdentity,
    pub prekey_secrets: Vec<HybridSignedPrekeySecret>,
    pub active_prekey: Option<SignedPrekeyBundle>,
    pub active_is_imported: bool,
    pub imported_prekey_ids: HashSet<u64>,
    pub prekey_grace_count: usize,
    pub pinned_peers: Vec<(UserId, [u8; 32])>,
    pub verified_safety: HashSet<UserId>,
    pub epoch_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
    pub epoch_prev_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
    pub edit_revisions: HashMap<(ChannelId, MessageId), (u32, u64)>,
    pub strict_ephemeral_fs: bool,
}

pub struct AppController {
    pub rt: Arc<Runtime>,
    pub data_root: PathBuf,
    pub trust_store: Option<Arc<TofuTrustStore>>,
    pub local_server: Option<LocalServerProcess>,
    pub event_tx: ClientEventSender,
    pub event_rx: ClientEventReceiver,
    pub wakeup: WakeupSlot,

    pub auth_tab: AuthTab,
    pub server_addr_input: String,
    pub username_input: String,
    pub display_name_input: String,
    pub password_input: String,
    pub password_confirm_input: String,
    pub invite_code_input: String,
    pub host_allow_lan: bool,
    pub duck_color_rgb: [u8; 3],
    pub saved_session: Option<(crate::store::SavedClientSession, SecretToken)>,
    pub banner_message: Option<(String, bool)>,
    pub tofu_conflict: Option<TofuConflict>,
    pub pending_session: Option<PendingSessionContext>,
    pub pending_conn: Option<ClientConnection>,
    pub pending_auth: Option<AuthRequest>,
    pub pending_connect_task: Option<JoinHandle<()>>,
    pub backup_import_busy: bool,

    pub reconnect_attempts: u8,
    pub next_reconnect_at: Option<Instant>,
    pub manual_disconnect: bool,

    pub session: SessionMode,
}

impl Drop for AppController {
    fn drop(&mut self) {
        self.clear_password_buffers();
    }
}

impl ActiveSession {
    pub fn can_moderate(&self) -> bool {
        matches!(self.me.role, Role::Owner | Role::Moderator)
    }

    pub fn notify_wakeup(&self) {
        crate::notify_wakeup_slot(&self.wakeup);
    }

    pub fn schedule_paced_wakeup(&mut self, delay: Duration) {
        let now = Instant::now();
        let target = now + delay;
        if let Some(prev) = self.next_paced_wakeup_at
            && prev > now
            && prev <= target
        {
            return;
        }
        self.next_paced_wakeup_at = Some(target);
        let wakeup = Arc::clone(&self.wakeup);
        self.rt_handle.spawn(async move {
            tokio::time::sleep(delay).await;
            crate::notify_wakeup_slot(&wakeup);
        });
    }

    pub fn pending_attachment_for_active(&self) -> Option<(&str, &EncryptedAttachmentRef)> {
        self.transfers
            .pending_attachment
            .as_ref()
            .filter(|(cid, _, _)| *cid == self.selected_channel)
            .map(|(_, name, att)| (name.as_str(), att))
    }

    pub fn clear_pending_attachment(&mut self) {
        self.transfers.pending_attachment = None;
    }

    pub fn trim_channel_messages(&mut self, channel_id: ChannelId, max_len: usize) {
        if let Some(list) = self.messages.get_mut(&channel_id)
            && list.len() > max_len
        {
            let overflow = list.len() - max_len;
            list.drain(..overflow);
            self.history.history_exhausted_channels.remove(&channel_id);
        }
    }

    pub fn request_attachment_download(&mut self, hash: [u8; 32], save_dialog: bool) {
        crate::core::transfer_ctrl::enqueue_attachment_download(self, hash, save_dialog);
    }

    pub fn ensure_inline_image_ready(&mut self, hash: [u8; 32]) {
        crate::core::transfer_ctrl::ensure_inline_image_ready(self, hash);
    }

    pub fn request_audio_devices_refresh(&mut self) {
        if self.audio_devices_loading {
            return;
        }
        self.audio_devices_loading = true;
        let tx = self.bg_tx.clone();
        let wakeup = Arc::clone(&self.wakeup);
        self.rt_handle.spawn(async move {
            let (res_tx, res_rx) = tokio::sync::oneshot::channel();
            let _ = std::thread::Builder::new()
                .name("cescord-audio-probe".into())
                .spawn(move || {
                    let listed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                        crate::audio::list_audio_devices,
                    ))
                    .unwrap_or_default();
                    let _ = res_tx.send(listed);
                });
            let (inputs, outputs) = tokio::time::timeout(Duration::from_secs(3), res_rx)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            let _ = tx
                .send_worker_async(BgOpResult::AudioDevicesListed { inputs, outputs })
                .await;
            crate::notify_wakeup_slot(&wakeup);
        });
    }
}

impl AppController {
    pub fn install_wakeup_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut guard) = self.wakeup.write() {
            *guard = Some(cb);
        }
    }

    pub fn notify_wakeup(&self) {
        crate::notify_wakeup_slot(&self.wakeup);
    }
}

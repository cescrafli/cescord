use crate::audio::VoiceEngine;
use crate::net::{
    AuthRequest, ClientConnection, ClientEvent, EncryptedUploadTicket, LocalServerProcess,
};
use crate::store::TofuTrustStore;
use cescord_crypto::group_keys::ChannelKeyring;
use cescord_crypto::identity::HybridUserIdentity;
use cescord_crypto::tofu::PeerTrustDirectory;
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, EncryptedAttachmentRef, EncryptedChatMessage,
    EncryptedChatPayload, EpochId, GuildId, GuildInfo, MessageId, PlainChatContent, ReactionCount,
    Role, SignedGroupEpoch, UserId, UserProfile,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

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
    /// `(epoch, sender_instance_id, sender_seq)` proof checked against `history_seq_ledger` for unedited `New` rows.
    pub new_seq_proof: Option<(EpochId, u64, u64)>,
}

pub enum QueuedE2eeWrite {
    New {
        content: PlainChatContent,
    },
    Edit {
        message_id: MessageId,
        content: PlainChatContent,
    },
}

pub struct DecodedImageReady {
    pub hash: [u8; 32],
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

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
        plain_bytes: Vec<u8>,
        decoded_image: Option<DecodedImageReady>,
        open_save_dialog: bool,
    },
    AttachmentDecryptFailed {
        hash: [u8; 32],
        reason: String,
    },
    ImageDecoded(DecodedImageReady),
    AudioDevicesListed {
        inputs: Vec<String>,
        outputs: Vec<String>,
    },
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
            new_channel_kind: ChannelKind::WarungTeks,
            new_channel_topic: String::new(),
        }
    }
}

pub enum SessionMode {
    Disconnected,
    Connecting(String),
    Connected(Box<ActiveSession>),
}

pub type WakeupSlot = Arc<StdRwLock<Option<Arc<dyn Fn() + Send + Sync>>>>;

pub struct ActiveSession {
    pub conn: ClientConnection,
    pub rt_handle: tokio::runtime::Handle,
    pub trust_store: Option<Arc<TofuTrustStore>>,
    pub server_addr: String,
    pub server_scope: String,
    pub server_name: String,
    pub me: UserProfile,
    pub user_identity: HybridUserIdentity,
    pub keyring: ChannelKeyring,
    pub peer_trust: PeerTrustDirectory,
    pub verified_safety_peers: HashSet<UserId>,
    pub epoch_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
    pub epoch_prev_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
    pub epoch_rosters: HashMap<(ChannelId, EpochId), HashSet<UserId>>,
    pub known_server_epochs: HashMap<ChannelId, EpochId>,
    pub loaded_history_channels: HashSet<ChannelId>,
    pub history_load_inflight: HashMap<ChannelId, Instant>,
    pub pending_epochs: HashMap<(ChannelId, EpochId), SignedGroupEpoch>,
    pub epoch_bridge_step: HashMap<ChannelId, u64>,
    pub last_epoch_sync_req: HashMap<ChannelId, (EpochId, Instant)>,
    pub queued_epoch_syncs: VecDeque<(ChannelId, EpochId)>,
    pub last_paced_sync_at: Instant,
    pub equivocation_alerts: Vec<String>,
    pub kicked_users: HashSet<UserId>,
    pub pending_kick_rotations: HashMap<ChannelId, PendingKickRotation>,
    pub queued_kick_rotations: VecDeque<(ChannelId, UserId)>,
    pub last_paced_rotation_at: Instant,
    pub epoch_proposal_inflight: HashMap<ChannelId, Instant>,
    pub pending_outgoing: HashMap<ChannelId, Vec<QueuedE2eeWrite>>,
    pub pending_decrypt_raw: Vec<EncryptedChatMessage>,
    pub pending_history_raw: HashMap<ChannelId, Vec<EncryptedChatMessage>>,
    pub pending_edit_retries: Vec<PendingEditRetry>,
    pub history_seq_ledger: HashMap<(ChannelId, EpochId, UserId, u64), BTreeMap<MessageId, u64>>,
    pub pending_uploads: HashMap<u64, EncryptedUploadTicket>,
    pub attachment_keys: HashMap<[u8; 32], EncryptedAttachmentRef>,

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

    pub next_transfer_id: u64,
    pub pending_attachment: Option<(ChannelId, String, EncryptedAttachmentRef)>,
    pub requested_attachments: HashMap<[u8; 32], bool>,
    pub wire_downloads_inflight: HashMap<[u8; 32], Instant>,
    pub download_queue: VecDeque<[u8; 32]>,
    pub failed_attachments: HashMap<[u8; 32], Instant>,
    pub decoding_images: HashSet<[u8; 32]>,
    pub inflight_downloads: HashMap<[u8; 32], (usize, Vec<u8>, Instant)>,
    pub file_downloads: HashMap<[u8; 32], (String, Vec<u8>)>,
    pub file_download_order: VecDeque<[u8; 32]>,
    pub pending_save_dialog_hash: Option<[u8; 32]>,
    pub next_paced_wakeup_at: Option<Instant>,

    pub self_initiated_dm: Option<UserId>,
    pub self_pending_create_guild: bool,
    pub self_pending_create_channel: bool,

    pub bg_tx: mpsc::UnboundedSender<BgOpResult>,
    pub bg_rx: mpsc::UnboundedReceiver<BgOpResult>,
    pub wakeup: WakeupSlot,

    pub ui: UiViewState,
}

pub struct AppController {
    pub rt: Arc<Runtime>,
    pub data_root: PathBuf,
    pub trust_store: Option<Arc<TofuTrustStore>>,
    pub local_server: Option<LocalServerProcess>,
    pub event_tx: mpsc::UnboundedSender<ClientEvent>,
    pub event_rx: mpsc::UnboundedReceiver<ClientEvent>,
    pub wakeup: WakeupSlot,

    pub auth_tab: AuthTab,
    pub server_addr_input: String,
    pub username_input: String,
    pub display_name_input: String,
    pub password_input: String,
    pub password_confirm_input: String,
    pub duck_color_rgb: [u8; 3],
    pub saved_session: Option<(crate::store::SavedClientSession, Zeroizing<[u8; 32]>)>,
    pub banner_message: Option<(String, bool)>,
    pub tofu_conflict: Option<TofuConflict>,
    pub pending_identity: Option<HybridUserIdentity>,
    pub pending_pinned_peers: Vec<(UserId, [u8; 32])>,
    pub pending_verified_safety: HashSet<UserId>,
    pub pending_epoch_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
    pub pending_epoch_prev_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
    pub pending_conn: Option<ClientConnection>,
    pub pending_auth: Option<AuthRequest>,
    pub pending_connect_task: Option<JoinHandle<()>>,

    pub reconnect_attempts: u8,
    pub next_reconnect_at: Option<Instant>,
    pub manual_disconnect: bool,

    pub session: SessionMode,
}

impl ActiveSession {
    pub fn can_moderate(&self) -> bool {
        matches!(self.me.role, Role::KetuaTongkrongan | Role::Hansip)
    }

    pub fn notify_wakeup(&self) {
        if let Ok(guard) = self.wakeup.read()
            && let Some(cb) = guard.as_ref()
        {
            cb();
        }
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
            if let Ok(guard) = wakeup.read()
                && let Some(cb) = guard.as_ref()
            {
                cb();
            }
        });
    }

    /// Ensures unedited `New` E2EE message IDs map strictly monotonically to `sender_seq`,
    /// defeating server-side historical row swaps or sequence cloning within an `(epoch, instance)`.
    pub fn verify_and_record_history_seq(
        &mut self,
        cid: ChannelId,
        ep: EpochId,
        uid: UserId,
        inst: u64,
        msg_id: MessageId,
        seq: u64,
    ) -> Result<(), String> {
        let map = self
            .history_seq_ledger
            .entry((cid, ep, uid, inst))
            .or_default();
        if let Some(&existing_seq) = map.get(&msg_id) {
            return if existing_seq == seq {
                Ok(())
            } else {
                Err("DITOLAK: Server mengganti payload/sequence pada MessageId yang sama!".into())
            };
        }
        if let Some((&_, &prev_seq)) = map.range(..msg_id).next_back()
            && seq <= prev_seq
        {
            return Err("DITOLAK: Urutan sequence pesan E2EE dimanipulasi server!".into());
        }
        if let Some((&_, &next_seq)) = map
            .range((Bound::Excluded(msg_id), Bound::Unbounded))
            .next()
            && seq >= next_seq
        {
            return Err("DITOLAK: Urutan sequence pesan E2EE dimanipulasi server!".into());
        }
        if map.len() < 4096 {
            map.insert(msg_id, seq);
        }
        Ok(())
    }

    pub fn pending_attachment_for_active(&self) -> Option<(&str, &EncryptedAttachmentRef)> {
        self.pending_attachment
            .as_ref()
            .filter(|(cid, _, _)| *cid == self.selected_channel)
            .map(|(_, name, att)| (name.as_str(), att))
    }

    pub fn clear_pending_attachment(&mut self) {
        self.pending_attachment = None;
    }

    pub fn trim_channel_messages(&mut self, channel_id: ChannelId, max_len: usize) {
        if let Some(list) = self.messages.get_mut(&channel_id)
            && list.len() > max_len
        {
            let overflow = list.len() - max_len;
            list.drain(..overflow);
        }
    }

    pub fn insert_downloaded_file(&mut self, hash: [u8; 32], filename: String, data: Vec<u8>) {
        const MAX_CACHED_DOWNLOADS: usize = 32;
        if !self.file_downloads.contains_key(&hash) {
            while self.file_download_order.len() >= MAX_CACHED_DOWNLOADS {
                if let Some(oldest) = self.file_download_order.pop_front() {
                    self.file_downloads.remove(&oldest);
                }
            }
            self.file_download_order.push_back(hash);
        }
        self.file_downloads.insert(hash, (filename, data));
    }

    /// Enqueues or triggers a bounded attachment download (max 2 wire transfers concurrently).
    pub fn request_attachment_download(&mut self, hash: [u8; 32], save_dialog: bool) {
        crate::core::transfer_ctrl::enqueue_attachment_download(self, hash, save_dialog);
    }

    /// Re-decodes an evicted inline image directly from local RAM (`file_downloads`) when available,
    /// otherwise queues a bounded network download respecting retry cooldowns.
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
            let _ = tx.send(BgOpResult::AudioDevicesListed { inputs, outputs });
            if let Ok(g) = wakeup.read()
                && let Some(cb) = g.as_ref()
            {
                cb();
            }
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
        if let Ok(guard) = self.wakeup.read()
            && let Some(cb) = guard.as_ref()
        {
            cb();
        }
    }
}

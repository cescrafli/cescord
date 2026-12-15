use crate::audio::VoiceEngine;
use crate::net::{AuthRequest, ClientConnection, ClientEvent, LocalServerProcess};
use cescord_crypto::group_keys::ChannelKeyring;
use cescord_crypto::identity::HybridUserIdentity;
use cescord_crypto::tofu::PeerTrustDirectory;
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, EncryptedAttachmentRef, EncryptedChatMessage, EpochId,
    GuildId, GuildInfo, MessageId, PlainChatContent, ReactionCount, Role, UserId, UserProfile,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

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
    pub attachment: Option<EncryptedAttachmentRef>,
    pub reactions: Vec<ReactionCount>,
    pub locked_notice: Option<String>,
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

pub enum SessionMode {
    Disconnected,
    Connecting(String),
    Connected(Box<ActiveSession>),
}

pub struct ActiveSession {
    pub conn: ClientConnection,
    pub server_addr: String,
    pub server_name: String,
    pub me: UserProfile,
    pub user_identity: HybridUserIdentity,
    pub keyring: ChannelKeyring,
    pub peer_trust: PeerTrustDirectory,
    pub verified_safety_peers: HashSet<UserId>,
    pub epoch_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
    pub epoch_rosters: HashMap<(ChannelId, EpochId), HashSet<UserId>>,
    pub equivocation_alerts: Vec<String>,
    pub kicked_users: HashSet<UserId>,
    pub epoch_proposal_inflight: HashSet<ChannelId>,
    pub pending_outgoing: HashMap<ChannelId, Vec<QueuedE2eeWrite>>,
    pub pending_decrypt_raw: Vec<EncryptedChatMessage>,
    pub pending_uploads: HashMap<u64, crate::net::EncryptedUploadTicket>,
    pub attachment_keys: HashMap<[u8; 32], EncryptedAttachmentRef>,

    pub guilds: Vec<GuildInfo>,
    pub channels: Vec<ChannelInfo>,
    pub users: Vec<UserProfile>,
    pub messages: HashMap<ChannelId, Vec<DecryptedChatMessage>>,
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
    pub pending_attachment_ref: Option<EncryptedAttachmentRef>,
    pub requested_attachments: HashMap<[u8; 32], bool>,
    pub file_downloads: HashMap<[u8; 32], (String, Vec<u8>)>,
    pub pending_save_dialog_hash: Option<[u8; 32]>,
}

pub struct AppController {
    pub rt: Arc<Runtime>,
    pub data_root: PathBuf,
    pub local_server: Option<LocalServerProcess>,
    pub event_tx: mpsc::UnboundedSender<ClientEvent>,
    pub event_rx: mpsc::UnboundedReceiver<ClientEvent>,

    pub auth_tab: AuthTab,
    pub server_addr_input: String,
    pub username_input: String,
    pub display_name_input: String,
    pub password_input: String,
    pub duck_color_rgb: [u8; 3],
    pub saved_session: Option<crate::store::SavedClientSession>,
    pub banner_message: Option<(String, bool)>,
    pub tofu_conflict: Option<TofuConflict>,
    pub pending_identity: Option<HybridUserIdentity>,
    pub pending_pinned_peers: Vec<(UserId, [u8; 32])>,
    pub pending_verified_safety: HashSet<UserId>,
    pub pending_conn: Option<ClientConnection>,
    pub pending_auth: Option<AuthRequest>,
    pub pending_connect_task: Option<JoinHandle<()>>,
    pub session: SessionMode,
}

impl ActiveSession {
    pub fn can_moderate(&self) -> bool {
        matches!(self.me.role, Role::KetuaTongkrongan | Role::Hansip)
    }
}

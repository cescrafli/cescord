use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u16 = 2;
/// Hard cap before authentication so unauthenticated LAN peers cannot exhaust memory.
pub const MAX_PREAUTH_FRAME_LEN: usize = 16 * 1024;
/// Hard cap after authentication (covers 32 KiB attachment chunks + framing overhead).
pub const MAX_AUTH_FRAME_LEN: usize = 128 * 1024;
pub const MAX_ATTACHMENT_BYTES: usize = 8 * 1024 * 1024;
pub const ATTACHMENT_CHUNK_SIZE: usize = 32 * 1024;
/// Stay safely under standard 1500-byte Ethernet MTU.
pub const MAX_UDP_PACKET_LEN: usize = 1200;

pub type UserId = u64;
pub type GuildId = u64;
pub type ChannelId = u64;
pub type MessageId = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    KetuaTongkrongan,
    Hansip,
    Warga,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::KetuaTongkrongan => "Owner",
            Self::Hansip => "Moderator",
            Self::Warga => "Member",
        }
    }

    pub fn can_manage_channels(self) -> bool {
        matches!(self, Self::KetuaTongkrongan | Self::Hansip)
    }

    pub fn can_moderate_messages(self) -> bool {
        matches!(self, Self::KetuaTongkrongan | Self::Hansip)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresenceStatus {
    Online,
    Idle,
    DoNotDisturb,
    Invisible,
}

impl PresenceStatus {
    pub const ALL: [PresenceStatus; 4] = [
        Self::Online,
        Self::Idle,
        Self::DoNotDisturb,
        Self::Invisible,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Online => "Online",
            Self::Idle => "Idle",
            Self::DoNotDisturb => "Do Not Disturb",
            Self::Invisible => "Invisible",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelKind {
    WarungTeks,
    WarungSuara,
    DirectMessage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReactionKind {
    Kwek,
    Ngakak,
    Turu,
    Api,
}

impl ReactionKind {
    pub const ALL: [ReactionKind; 4] = [Self::Kwek, Self::Ngakak, Self::Turu, Self::Api];

    pub fn badge(self) -> &'static str {
        match self {
            Self::Kwek => "Quack",
            Self::Ngakak => "Haha",
            Self::Turu => "Sleep",
            Self::Api => "Fire",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SoundEffect {
    Kwek,
    TerompetGagal,
    Boing,
    LaserKuantum,
}

impl SoundEffect {
    pub const ALL: [SoundEffect; 4] = [
        Self::Kwek,
        Self::TerompetGagal,
        Self::Boing,
        Self::LaserKuantum,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Kwek => "Quack!",
            Self::TerompetGagal => "Sad Horn",
            Self::Boing => "Boing!",
            Self::LaserKuantum => "Quantum Zap",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    pub id: UserId,
    pub username: String,
    pub display_name: String,
    pub role: Role,
    pub duck_color: [u8; 3],
    pub status_line: String,
    pub presence: PresenceStatus,
    pub online: bool,
    pub voice_channel: Option<ChannelId>,
    pub muted: bool,
    pub deafened: bool,
}

impl UserProfile {
    pub fn visible_presence(&self) -> PresenceStatus {
        if !self.online {
            PresenceStatus::Invisible
        } else {
            self.presence
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuildInfo {
    pub id: GuildId,
    pub name: String,
    pub motto: String,
    pub badge_text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub id: ChannelId,
    pub guild_id: GuildId,
    pub category: String,
    pub name: String,
    pub kind: ChannelKind,
    pub topic: String,
    pub dm_participants: Option<(UserId, UserId)>,
}

impl ChannelInfo {
    pub fn allows_user(&self, user_id: UserId) -> bool {
        match self.dm_participants {
            Some((a, b)) => a == user_id || b == user_id,
            None => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub hash: [u8; 32],
    pub filename: String,
    pub mime: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionCount {
    pub kind: ReactionKind,
    pub users: Vec<UserId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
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
    pub attachment: Option<AttachmentMeta>,
    pub reactions: Vec<ReactionCount>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSnapshot {
    pub server_name: String,
    pub guilds: Vec<GuildInfo>,
    pub channels: Vec<ChannelInfo>,
    pub users: Vec<UserProfile>,
    pub recent_messages: Vec<ChatMessage>,
}

/// First unencrypted message sent by client carrying ephemeral Classical + PQC public keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientHello {
    pub version: u16,
    pub client_random: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub mlkem768_ek: Vec<u8>,
}

/// Server handshake response signed with both Ed25519 and NIST FIPS 204 ML-DSA-65.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerHello {
    pub version: u16,
    pub server_random: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub mlkem768_ct: Vec<u8>,
    pub ed25519_vk: [u8; 32],
    pub mldsa65_vk: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
    pub mldsa65_sig: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ClientFrame {
    Register {
        username: String,
        display_name: String,
        password: String,
        duck_color: [u8; 3],
    },
    Login {
        username: String,
        password: String,
    },
    LoginWithToken {
        token: [u8; 32],
    },
    SendMessage {
        channel_id: ChannelId,
        body: String,
        reply_to: Option<MessageId>,
        attachment: Option<AttachmentMeta>,
    },
    EditMessage {
        channel_id: ChannelId,
        message_id: MessageId,
        new_body: String,
    },
    TogglePinMessage {
        channel_id: ChannelId,
        message_id: MessageId,
    },
    ToggleReaction {
        channel_id: ChannelId,
        message_id: MessageId,
        kind: ReactionKind,
    },
    TypingStart {
        channel_id: ChannelId,
    },
    OpenDm {
        peer_user_id: UserId,
    },
    CreateGuild {
        name: String,
        motto: String,
    },
    CreateChannel {
        guild_id: GuildId,
        category: String,
        name: String,
        kind: ChannelKind,
        topic: String,
    },
    DeleteChannel {
        channel_id: ChannelId,
    },
    DeleteMessage {
        channel_id: ChannelId,
        message_id: MessageId,
    },
    KickUser {
        user_id: UserId,
        reason: String,
    },
    UpdateStatus {
        status_line: String,
    },
    SetPresenceStatus {
        status: PresenceStatus,
    },
    JoinVoice {
        channel_id: ChannelId,
    },
    LeaveVoice,
    SetVoiceFlags {
        muted: bool,
        deafened: bool,
    },
    UploadAttachmentStart {
        transfer_id: u64,
        filename: String,
        mime: String,
        total_bytes: u64,
        expected_blake3: [u8; 32],
    },
    UploadAttachmentChunk {
        transfer_id: u64,
        data: Vec<u8>,
    },
    DownloadAttachment {
        hash: [u8; 32],
    },
    LoadOlderMessages {
        channel_id: ChannelId,
        before_message_id: MessageId,
        limit: u16,
    },
    /// Triggers manual or automatic symmetric ChaCha20 key ratchet over BLAKE3 chain.
    RekeyNotice,
    Ping(u64),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ServerFrame {
    AuthOk {
        user: UserProfile,
        token: [u8; 32],
        snapshot: ServerSnapshot,
        udp_session_id: u64,
        udp_port: u16,
    },
    AuthError(String),
    ActionError(String),
    Snapshot(ServerSnapshot),
    MessageAdded(ChatMessage),
    MessageEdited {
        channel_id: ChannelId,
        message_id: MessageId,
        new_body: String,
        edited_at_ms: u64,
    },
    MessagePinned {
        channel_id: ChannelId,
        message_id: MessageId,
        pinned: bool,
    },
    MessageDeleted {
        channel_id: ChannelId,
        message_id: MessageId,
    },
    ReactionUpdated {
        channel_id: ChannelId,
        message_id: MessageId,
        reactions: Vec<ReactionCount>,
    },
    UserTyping {
        channel_id: ChannelId,
        user_id: UserId,
        display_name: String,
    },
    DmOpened {
        channel: ChannelInfo,
        messages: Vec<ChatMessage>,
    },
    GuildCreated(GuildInfo),
    ChannelCreated(ChannelInfo),
    ChannelDeleted(ChannelId),
    PresenceUpdated(Vec<UserProfile>),
    OlderMessages {
        channel_id: ChannelId,
        messages: Vec<ChatMessage>,
    },
    AttachmentUploadReady {
        transfer_id: u64,
    },
    AttachmentUploaded {
        transfer_id: u64,
        meta: AttachmentMeta,
    },
    AttachmentData {
        hash: [u8; 32],
        filename: String,
        mime: String,
        bytes: Vec<u8>,
    },
    Kicked(String),
    RekeyAck,
    Pong(u64),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum VoicePayloadKind {
    AdpcmFrame {
        sample_rate: u32,
        pred_sample: i16,
        step_index: u8,
        data: Vec<u8>,
    },
    Soundboard(SoundEffect),
    KeepAlive,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VoicePayload {
    pub sender_id: UserId,
    pub channel_id: ChannelId,
    pub kind: VoicePayloadKind,
}

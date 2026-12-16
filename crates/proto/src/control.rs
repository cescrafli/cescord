use crate::e2ee::{
    AuthProof, GroupEpochProposal, PublicIdentityKeys, SignedGroupEpoch, UserPublicBundle,
};
use crate::text::{EncryptedChatMessage, EncryptedChatPayload};
use crate::types::{
    AttachmentMeta, ChannelId, ChannelInfo, ChannelKind, EpochId, GuildId, GuildInfo, MessageId,
    PresenceStatus, ReactionCount, ReactionKind, Role, UserId, UserProfile,
};
use serde::{Deserialize, Serialize};
use std::ops::Deref;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Zeroizing password wrapper preserving identical transparent `postcard` wire representation.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

/// First unencrypted handshake frame sent by client with ephemeral X25519 + ML-KEM-768 keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientHello {
    pub version: u16,
    pub client_random: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub mlkem768_ek: Vec<u8>,
}

/// Server handshake response dual-signed with Ed25519 AND NIST FIPS 204 ML-DSA-65.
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSnapshot {
    pub server_name: String,
    pub guilds: Vec<GuildInfo>,
    pub channels: Vec<ChannelInfo>,
    pub users: Vec<UserProfile>,
    pub peer_bundles: Vec<UserPublicBundle>,
    pub active_channel_epochs: Vec<(ChannelId, EpochId)>,
}

/// Authenticated TCP Control + Text Plane requests.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ControlClientFrame {
    Register {
        username: String,
        display_name: String,
        password: SecretString,
        duck_color: [u8; 3],
        public_keys: PublicIdentityKeys,
        auth_proof: AuthProof,
    },
    Login {
        username: String,
        password: SecretString,
        auth_proof: AuthProof,
    },
    LoginWithToken {
        token: [u8; 32],
        auth_proof: AuthProof,
    },
    SendMessage {
        channel_id: ChannelId,
        envelope: EncryptedChatPayload,
        blob_hashes: Vec<[u8; 32]>,
    },
    EditMessage {
        channel_id: ChannelId,
        message_id: MessageId,
        envelope: EncryptedChatPayload,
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
    UnbanUser {
        user_id: UserId,
    },
    SetUserRole {
        user_id: UserId,
        role: Role,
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
    ProposeGroupEpoch(GroupEpochProposal),
    RequestChannelEpochs {
        channel_id: ChannelId,
        from_epoch: EpochId,
    },
    UploadAttachmentStart {
        channel_id: ChannelId,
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
    RekeyNotice,
    Ping(u64),
}

/// Authenticated TCP Control + Text Plane responses.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ControlServerFrame {
    AuthOk {
        user: UserProfile,
        token: [u8; 32],
        snapshot: ServerSnapshot,
        udp_session_id: u64,
        udp_port: u16,
    },
    AuthError(String),
    ActionError(String),
    PeerBundleUpdated(UserPublicBundle),
    PresenceDelta {
        user: UserProfile,
    },
    GroupEpochConfirmed(SignedGroupEpoch),
    EpochCollision {
        channel_id: ChannelId,
        active_epoch: SignedGroupEpoch,
    },
    ChannelEpochs {
        channel_id: ChannelId,
        epochs: Vec<SignedGroupEpoch>,
    },
    MemberKicked {
        user_id: UserId,
        reason: String,
    },
    MessageAdded(EncryptedChatMessage),
    MessageEdited {
        channel_id: ChannelId,
        message_id: MessageId,
        edited_at_ms: u64,
        envelope: EncryptedChatPayload,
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
        epochs: Vec<SignedGroupEpoch>,
        messages: Vec<EncryptedChatMessage>,
    },
    GuildCreated(GuildInfo),
    ChannelCreated(ChannelInfo),
    ChannelDeleted(ChannelId),
    OlderMessages {
        channel_id: ChannelId,
        epochs: Vec<SignedGroupEpoch>,
        messages: Vec<EncryptedChatMessage>,
    },
    AttachmentUploadReady {
        transfer_id: u64,
    },
    AttachmentUploaded {
        transfer_id: u64,
        meta: AttachmentMeta,
    },
    AttachmentDownloadStart {
        hash: [u8; 32],
        total_bytes: u64,
    },
    AttachmentDownloadChunk {
        hash: [u8; 32],
        data: Vec<u8>,
    },
    AttachmentDownloadEnd {
        hash: [u8; 32],
    },
    AttachmentDownloadFailed {
        hash: [u8; 32],
        reason: String,
    },
    Kicked(String),
    RekeyAck,
    Pong(u64),
    AttachmentUploadFailed {
        transfer_id: u64,
        reason: String,
    },
}

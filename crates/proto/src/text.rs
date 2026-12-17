use crate::types::{AttachmentMeta, ChannelId, EpochId, MessageId, ReactionCount, UserId};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Attachment key metadata embedded exclusively INSIDE E2EE encrypted chat payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EncryptedAttachmentRef {
    #[zeroize(skip)]
    pub meta: AttachmentMeta,
    #[zeroize(skip)]
    pub channel_id: ChannelId,
    #[zeroize(skip)]
    pub sender_id: UserId,
    pub file_key: [u8; 32],
    pub file_nonce: [u8; 12],
}

/// Plaintext chat message structure before E2EE ChaCha20-Poly1305 encryption.
/// Never serialized directly on wire for user messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainChatContent {
    pub body: String,
    pub reply_to: Option<MessageId>,
    pub reply_preview: Option<String>,
    pub attachment: Option<EncryptedAttachmentRef>,
}

/// Server-blind AEAD payload bound to operation context (`New` vs `Edit(message_id)`),
/// monotonic `edit_revision`, sender-signed `signed_at_unix_ms`, and
/// `(channel_id, epoch, sender_id, sender_instance_id, sender_seq)`, dual-signed
/// by the sender (`Ed25519 + ML-DSA-65`) to block impersonation and edit rollback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedChatPayload {
    pub epoch: EpochId,
    pub sender_instance_id: u64,
    pub sender_seq: u64,
    pub edit_revision: u32,
    pub signed_at_unix_ms: u64,
    pub ciphertext: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
    pub mldsa65_sig: Vec<u8>,
}

/// Distinguishes E2EE user messages from local server system notices (`sender_id == 0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageBody {
    E2ee(EncryptedChatPayload),
    SystemNotice(String),
}

/// Stored & relayed message envelope (zero user plaintext visible to the server).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedChatMessage {
    pub id: MessageId,
    pub channel_id: ChannelId,
    pub sender_id: UserId,
    pub sender_name: String,
    pub sender_color: [u8; 3],
    pub timestamp_unix_ms: u64,
    pub edited_at_ms: Option<u64>,
    pub pinned: bool,
    pub payload: MessageBody,
    pub reactions: Vec<ReactionCount>,
}

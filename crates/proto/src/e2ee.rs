use crate::types::{ChannelId, EpochId, UserId};
use serde::{Deserialize, Serialize};

/// Long-term user public keys for authentication (Ed25519 + ML-DSA-65)
/// and Hybrid PQC key distribution (X25519 + ML-KEM-768).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentityKeys {
    pub ed25519_vk: [u8; 32],
    pub mldsa65_vk: Vec<u8>,
    pub x25519_pk: [u8; 32],
    pub mlkem768_ek: Vec<u8>,
}

/// Rotating Hybrid Signed Prekey (`X25519 + ML-KEM-768`) dual-signed with user's long-term identity keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPrekeyBundle {
    pub prekey_id: u64,
    pub created_at_ms: u64,
    pub x25519_pk: [u8; 32],
    pub mlkem768_ek: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
    pub mldsa65_sig: Vec<u8>,
}

/// Directory entry bound to a registered `user_id` for Peer TOFU verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPublicBundle {
    pub user_id: UserId,
    pub key_version: u64,
    pub keys: PublicIdentityKeys,
    pub signed_prekey: Option<SignedPrekeyBundle>,
}

/// Hybrid dual signature binding an authentication request to the active TLS/PQC transcript.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProof {
    pub ed25519_sig: Vec<u8>,
    pub mldsa65_sig: Vec<u8>,
}

/// Per-recipient Hybrid KEM (`X25519 + ML-KEM-768`) wrapped `ChannelEpochKey`.
/// `recipient_prekey_id >= 1` identifies the target rotating signed prekey (`0` only in migrated v7 DBs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedMemberKey {
    pub recipient_id: UserId,
    pub recipient_fp: [u8; 32],
    pub recipient_prekey_id: u64,
    pub sender_x25519_epk: [u8; 32],
    pub mlkem768_ct: Vec<u8>,
    pub wrapped_epoch_secret: Vec<u8>,
}

/// Signed proposal rotating a channel/DM symmetric key epoch for a specific member roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEpochProposal {
    pub channel_id: ChannelId,
    pub expected_prev_epoch: EpochId,
    pub prev_epoch_hash: [u8; 32],
    pub new_epoch: EpochId,
    pub proposer_id: UserId,
    pub proposer_fp: [u8; 32],
    pub roster_hash: [u8; 32],
    pub envelopes: Vec<WrappedMemberKey>,
    pub ed25519_sig: Vec<u8>,
    pub mldsa65_sig: Vec<u8>,
}

/// Server-confirmed channel epoch stored in `redb` after atomic CAS validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGroupEpoch {
    pub proposal: GroupEpochProposal,
    pub confirmed_at_ms: u64,
}

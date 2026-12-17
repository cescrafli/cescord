use crate::types::{ChannelId, EpochId, SoundEffect, UserId};
use serde::{Deserialize, Serialize};

/// Raw voice payload encrypted end-to-end inside `VoiceE2eePacket`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoicePayloadKind {
    AdpcmFrame {
        sample_rate: u32,
        pred_sample: i16,
        step_index: u8,
        data: Vec<u8>,
    },
    Soundboard(SoundEffect),
    /// Explicitly terminates an active talkspurt so jitter/PLC drains cleanly without buzz.
    EndOfSpeech,
}

/// End-to-end encrypted audio frame relayed blindly by the UDP server and Ed25519-signed by the sender.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceE2eePacket {
    pub channel_id: ChannelId,
    pub sender_id: UserId,
    pub epoch: EpochId,
    pub sender_instance_id: u64,
    pub seq: u64,
    pub ciphertext: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
}

/// Separated UDP voice plane framing wrapped inside transport AEAD between client and server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UdpVoiceWire {
    KeepAlive { channel_id: ChannelId },
    E2eeFrame(VoiceE2eePacket),
}

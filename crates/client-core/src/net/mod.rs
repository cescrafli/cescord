pub mod local_host;
pub mod text_client;
pub mod voice_client;

use crate::audio::DecodedVoiceEvent;
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::{ChannelId, ControlServerFrame, EpochId, UserId};
use std::collections::{HashMap, HashSet};

pub use local_host::{LocalServerProcess, spawn_local_server};
pub use text_client::{AuthRequest, ClientConnection, EncryptedUploadTicket, connect_client};
pub use voice_client::SharedVoiceCrypto;

#[derive(Debug)]
pub enum ClientEvent {
    LocalServerStarted(Box<LocalServerProcess>),
    SessionContext {
        identity: Box<HybridUserIdentity>,
        pinned_peers: Vec<(UserId, [u8; 32])>,
        verified_safety_peers: HashSet<UserId>,
        persisted_epoch_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
        persisted_epoch_prev_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
        server_addr: String,
    },
    Connected(ClientConnection),
    HandshakeInfo {
        fingerprint: [u8; 32],
    },
    TofuMismatch {
        expected: [u8; 32],
        received: [u8; 32],
    },
    Server(ControlServerFrame),
    Voice(DecodedVoiceEvent),
    LatencyMs(u64),
    RekeyEpoch(u32),
    Disconnected(String),
}

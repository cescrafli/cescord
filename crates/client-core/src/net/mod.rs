pub mod local_host;
pub mod text_client;
pub mod voice_client;

use crate::audio::DecodedVoiceEvent;
use crate::store::TofuTrustStore;
use cescord_crypto::identity::{HybridSignedPrekeySecret, HybridUserIdentity};
use cescord_proto::{
    ChannelId, ControlServerFrame, EpochId, MessageId, SignedPrekeyBundle, UserId,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

pub use local_host::{LocalServerProcess, spawn_local_server};
pub use text_client::{
    AuthRequest, ClientConnection, ConnectError, EncryptedUploadTicket, connect_client,
};
pub use voice_client::SharedVoiceCrypto;

#[derive(Debug)]
pub enum ClientEvent {
    LocalServerStarted(Box<LocalServerProcess>),
    SessionContext {
        identity: Box<HybridUserIdentity>,
        prekey_secrets: Vec<HybridSignedPrekeySecret>,
        active_prekey: Option<SignedPrekeyBundle>,
        active_is_imported: bool,
        imported_prekey_ids: HashSet<u64>,
        prekey_grace_count: usize,
        pinned_peers: Vec<(UserId, [u8; 32])>,
        verified_safety_peers: HashSet<UserId>,
        persisted_epoch_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
        persisted_epoch_prev_hashes: HashMap<(ChannelId, EpochId), [u8; 32]>,
        persisted_edit_revisions: HashMap<(ChannelId, MessageId), (u32, u64)>,
        strict_ephemeral_fs: bool,
        server_addr: String,
    },
    Connected(ClientConnection),
    HandshakeInfo {
        fingerprint: [u8; 32],
    },
    TofuMismatch {
        addr: String,
        expected: [u8; 32],
        received: [u8; 32],
    },
    Server(ControlServerFrame),
    Voice(DecodedVoiceEvent),
    LatencyMs(u64),
    RekeyEpoch(u32),
    Disconnected(String),
    BackupFilePicked(Option<PathBuf>),
    AuthNotice {
        message: String,
        is_err: bool,
        store: Option<Arc<TofuTrustStore>>,
    },
}

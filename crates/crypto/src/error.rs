use cescord_proto::ProtoError;
use thiserror::Error;

/// Structured cryptographic, handshake, ratchet, vault, and TOFU errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error(transparent)]
    Proto(#[from] ProtoError),
    #[error("CSPRNG failure: {0}")]
    Rng(String),
    #[error("protocol version mismatch: got {got}, expected {expected}")]
    ProtocolVersionMismatch { got: u16, expected: u16 },
    #[error("TOFU server key changed: expected {expected}, received {received}")]
    TofuMismatch { expected: String, received: String },
    #[error("peer TOFU conflict for user #{user_id}: {expected} -> {received}")]
    PeerTofuConflict {
        user_id: u64,
        expected: String,
        received: String,
    },
    #[error("invalid key material: {0}")]
    InvalidKey(&'static str),
    #[error("signature verification failed: {0}")]
    SignatureInvalid(&'static str),
    #[error("AEAD encryption or authentication failed: {0}")]
    Aead(&'static str),
    #[error("replay or duplicate sequence rejected: {0}")]
    Replay(&'static str),
    #[error("ratchet limit exhausted: {0}")]
    RatchetExhausted(&'static str),
    #[error("missing key or chain state: {0}")]
    MissingState(String),
    #[error("invalid epoch proposal: {0}")]
    InvalidProposal(String),
    #[error("vault operation failed: {0}")]
    Vault(String),
    #[error("transport I/O error: {0}")]
    Io(String),
    #[error("invalid format or bounds: {0}")]
    InvalidInput(String),
}

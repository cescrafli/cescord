use thiserror::Error;

/// Structured wire encoding, framing, and field-validation errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtoError {
    #[error("encode failed: {0}")]
    Encode(String),
    #[error("encoded frame ({len} bytes) exceeds limit ({max} bytes)")]
    FrameTooLarge { len: usize, max: usize },
    #[error("frame size rejected ({len} bytes, max {max} bytes)")]
    InvalidFrameSize { len: usize, max: usize },
    #[error("decode failed: {0}")]
    Decode(String),
    #[error("frame contains {count} trailing bytes")]
    TrailingBytes { count: usize },
    #[error("field '{field}' exceeds limit of {max} characters")]
    FieldTooLong { field: &'static str, max: usize },
    #[error("invalid preauth header: {0}")]
    InvalidPreauthHeader(&'static str),
    #[error("invalid cryptographic field length: {0}")]
    InvalidCryptoField(&'static str),
    #[error("invalid epoch proposal: {0}")]
    InvalidEpochProposal(&'static str),
    #[error("invalid chat payload: {0}")]
    InvalidChatPayload(&'static str),
    #[error("invalid control frame: {0}")]
    InvalidControlFrame(&'static str),
    #[error("invalid voice frame: {0}")]
    InvalidVoiceFrame(&'static str),
}

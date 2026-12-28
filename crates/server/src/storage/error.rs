use thiserror::Error;

/// Structured storage errors for `cescord-server` repositories and key storage.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Redb(String),
    #[error("serialization error: {0}")]
    Postcard(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("channel not found: {0}")]
    ChannelNotFound(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl StorageError {
    pub fn is_internal_corruption(&self) -> bool {
        matches!(self, Self::Redb(_) | Self::Postcard(_) | Self::Io(_))
    }

    pub fn user_message(&self) -> &str {
        match self {
            Self::Unauthorized(m)
            | Self::ChannelNotFound(m)
            | Self::QuotaExceeded(m)
            | Self::RateLimited(m)
            | Self::Validation(m)
            | Self::Crypto(m) => m.as_str(),
            Self::Redb(_) => "Internal server database error.",
            Self::Postcard(_) => "Internal server data format error.",
            Self::Io(_) => "Internal storage I/O error.",
        }
    }
}

impl From<redb::Error> for StorageError {
    fn from(e: redb::Error) -> Self {
        Self::Redb(e.to_string())
    }
}

impl From<redb::DatabaseError> for StorageError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::Redb(e.to_string())
    }
}

impl From<redb::TransactionError> for StorageError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Redb(e.to_string())
    }
}

impl From<redb::TableError> for StorageError {
    fn from(e: redb::TableError) -> Self {
        Self::Redb(e.to_string())
    }
}

impl From<redb::StorageError> for StorageError {
    fn from(e: redb::StorageError) -> Self {
        Self::Redb(e.to_string())
    }
}

impl From<redb::CommitError> for StorageError {
    fn from(e: redb::CommitError) -> Self {
        Self::Redb(e.to_string())
    }
}

impl From<postcard::Error> for StorageError {
    fn from(e: postcard::Error) -> Self {
        Self::Postcard(e.to_string())
    }
}

impl From<cescord_crypto::CryptoError> for StorageError {
    fn from(e: cescord_crypto::CryptoError) -> Self {
        Self::Crypto(e.to_string())
    }
}

impl From<cescord_proto::ProtoError> for StorageError {
    fn from(e: cescord_proto::ProtoError) -> Self {
        Self::Validation(e.to_string())
    }
}

impl From<StorageError> for String {
    fn from(e: StorageError) -> Self {
        e.to_string()
    }
}

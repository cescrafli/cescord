use crate::storage::StorageError;
use cescord_proto::{AttachmentMeta, ChannelId, PresenceStatus, Role, UserId, UserProfile};
use redb::{ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION_CURRENT: u32 = 9;

pub const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
pub const USERS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("users");
pub const USERNAMES_TABLE: TableDefinition<&str, u64> = TableDefinition::new("usernames");
pub const USER_BUNDLES_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("user_bundles");
pub const BANNED_USERS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("banned_users");
pub const SESSIONS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("sessions");
pub const USER_SESSIONS_TABLE: TableDefinition<(u64, &[u8; 32]), ()> =
    TableDefinition::new("user_sessions");
pub const GUILDS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("guilds");
pub const CHANNELS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("channels");
pub const DM_PAIRS_TABLE: TableDefinition<(u64, u64), u64> = TableDefinition::new("dm_pairs");
pub const MESSAGES_TABLE: TableDefinition<(u64, u64), &[u8]> = TableDefinition::new("messages");
pub const MSG_BLOBS_TABLE: TableDefinition<(u64, u64), &[u8]> = TableDefinition::new("msg_blobs");
pub const ATTACHMENTS_TABLE: TableDefinition<&[u8; 32], &[u8]> =
    TableDefinition::new("attachments");
pub const BLOB_CHANNELS_TABLE: TableDefinition<(&[u8; 32], u64), u64> =
    TableDefinition::new("blob_channels");
pub const CHANNEL_BLOBS_TABLE: TableDefinition<(u64, &[u8; 32]), ()> =
    TableDefinition::new("channel_blobs");
pub const BLOB_REFS_TABLE: TableDefinition<(&[u8; 32], u64, u64), ()> =
    TableDefinition::new("blob_refs");
pub const ORPHAN_BLOBS_BY_USER_TABLE: TableDefinition<(u64, &[u8; 32]), u64> =
    TableDefinition::new("orphan_blobs_by_user");
pub const CHANNEL_EPOCHS_TABLE: TableDefinition<(u64, u64), &[u8]> =
    TableDefinition::new("channel_epochs");
pub const CHANNEL_ACTIVE_EPOCH_TABLE: TableDefinition<u64, u64> =
    TableDefinition::new("channel_active_epoch");
/// Server-recorded signed prekey receipt and retirement timestamps (`user_id -> postcard(StoredPrekeyTimestamps)`).
pub const USER_PREKEY_TIMESTAMPS_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("user_prekey_timestamps");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredPrekeyTimestamps {
    pub active_prekey_id: u64,
    pub active_published_at_ms: u64,
    pub prev_prekey_id: Option<u64>,
    pub prev_retired_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredUser {
    pub id: UserId,
    pub username: String,
    pub display_name: String,
    pub password_phc: String,
    pub role: Role,
    pub duck_color: [u8; 3],
    pub status_line: String,
    pub presence: PresenceStatus,
}

impl StoredUser {
    pub fn to_profile(&self, online: bool) -> UserProfile {
        UserProfile {
            id: self.id,
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            role: self.role,
            duck_color: self.duck_color,
            status_line: self.status_line.clone(),
            presence: self.presence,
            online,
            voice_channel: None,
            muted: false,
            deafened: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredBanRecord {
    pub user_id: UserId,
    pub banned_by: String,
    pub reason: String,
    pub banned_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredSession {
    pub user_id: UserId,
    pub expires_unix_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredBlobRecord {
    pub meta: AttachmentMeta,
    pub channel_id: ChannelId,
    pub uploader_id: UserId,
    pub created_unix_ms: u64,
}

pub fn encode_row<T: Serialize>(val: &T) -> Result<Vec<u8>, StorageError> {
    Ok(postcard::to_allocvec(val)?)
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn hex_blake3(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_hex_blake3(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Generates a 128-bit CSPRNG invite code formatted as `XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX`.
pub fn generate_invite_code() -> Result<String, StorageError> {
    let raw = cescord_crypto::auth::random_bytes::<16>()?;
    let mut out = String::with_capacity(35);
    for (idx, chunk) in raw.as_chunks::<4>().0.iter().enumerate() {
        if idx > 0 {
            out.push('-');
        }
        for b in chunk {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02X}");
        }
    }
    Ok(out)
}

pub fn alloc_id(write_txn: &redb::WriteTransaction, key: &str) -> Result<u64, StorageError> {
    let mut meta = write_txn.open_table(META_TABLE)?;
    let current = meta
        .get(key)?
        .and_then(|g| {
            let bytes = g.value();
            (bytes.len() >= 8).then(|| {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&bytes[..8]);
                u64::from_le_bytes(arr)
            })
        })
        .unwrap_or(1);
    let next = current
        .checked_add(1)
        .ok_or_else(|| StorageError::Validation(format!("ID counter overflow for '{key}'.")))?;
    meta.insert(key, next.to_le_bytes().as_slice())?;
    Ok(current)
}

pub fn read_total_blob_bytes(meta: &impl ReadableTable<&'static str, &'static [u8]>) -> u64 {
    meta.get("total_blob_bytes")
        .ok()
        .flatten()
        .and_then(|g| {
            let b = g.value();
            (b.len() >= 8).then(|| {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&b[..8]);
                u64::from_le_bytes(arr)
            })
        })
        .unwrap_or(0)
}

pub fn write_total_blob_bytes(
    write_txn: &redb::WriteTransaction,
    bytes: u64,
) -> Result<(), StorageError> {
    let mut meta = write_txn.open_table(META_TABLE)?;
    meta.insert("total_blob_bytes", bytes.to_le_bytes().as_slice())?;
    Ok(())
}

use crate::storage::ServerStorage;
use crate::storage::migrations::ensure_migrated_and_seeded;
use crate::storage::schema::{
    BANNED_USERS_TABLE, CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE, MESSAGES_TABLE,
    META_TABLE, SESSIONS_TABLE, StoredBanRecord, StoredPrekeyTimestamps, StoredUser,
    USER_BUNDLES_TABLE, USER_PREKEY_TIMESTAMPS_TABLE, USERNAMES_TABLE, USERS_TABLE, encode_row,
    now_unix_ms,
};
use cescord_crypto::e2ee_text::{ChatOpContext, seal_chat_payload};
use cescord_crypto::group_keys::{ChannelEpochKey, create_epoch_proposal};
use cescord_crypto::identity::{HybridUserIdentity, generate_signed_prekey};
use cescord_proto::{
    EncryptedChatMessage, GroupEpochProposal, MessageBody, PlainChatContent, PresenceStatus, Role,
    SignedGroupEpoch, SignedPrekeyBundle, UserPublicBundle,
};
use redb::{BackendError, Database, StorageBackend};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

/// In-memory cloneable `redb::StorageBackend` so fuzz iterations start from a pre-migrated
/// `v9` snapshot in ~15 us with zero disk I/O and zero Argon2id overhead.
#[derive(Debug)]
struct CloneableMemBackend(Arc<RwLock<Vec<u8>>>);

impl CloneableMemBackend {
    fn from_snapshot(bytes: &[u8]) -> Self {
        Self(Arc::new(RwLock::new(bytes.to_vec())))
    }

    fn snapshot(&self) -> Vec<u8> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl StorageBackend for CloneableMemBackend {
    fn len(&self) -> Result<u64, BackendError> {
        Ok(self.0.read().unwrap_or_else(|e| e.into_inner()).len() as u64)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        let guard = self.0.read().unwrap_or_else(|e| e.into_inner());
        let start = usize::try_from(offset)
            .map_err(|_| BackendError::Io(io::Error::from(io::ErrorKind::InvalidInput)))?;
        let end = start
            .checked_add(out.len())
            .filter(|&e| e <= guard.len())
            .ok_or_else(|| BackendError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)))?;
        out.copy_from_slice(&guard[start..end]);
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        let new_len = usize::try_from(len)
            .map_err(|_| BackendError::Io(io::Error::from(io::ErrorKind::InvalidInput)))?;
        let mut guard = self.0.write().unwrap_or_else(|e| e.into_inner());
        guard.resize(new_len, 0);
        Ok(())
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        let start = usize::try_from(offset)
            .map_err(|_| BackendError::Io(io::Error::from(io::ErrorKind::InvalidInput)))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| BackendError::Io(io::Error::from(io::ErrorKind::InvalidInput)))?;
        let mut guard = self.0.write().unwrap_or_else(|e| e.into_inner());
        if end > guard.len() {
            guard.resize(end, 0);
        }
        guard[start..end].copy_from_slice(data);
        Ok(())
    }
}

pub struct FuzzUserFixture {
    pub id: u64,
    pub identity: HybridUserIdentity,
    pub prekey: SignedPrekeyBundle,
    pub bundle: UserPublicBundle,
}

pub fn fuzz_users_fixture() -> &'static [FuzzUserFixture; 3] {
    static FIX: OnceLock<[FuzzUserFixture; 3]> = OnceLock::new();
    FIX.get_or_init(|| {
        let make = |id: u64, seed_byte: u8| {
            let identity = HybridUserIdentity::from_seed_bytes(&[seed_byte; 160]);
            let (_, prekey) = generate_signed_prekey(&identity, 1, 1_700_000_000_000)
                .expect("deterministic fuzz prekey");
            let bundle = UserPublicBundle {
                user_id: id,
                key_version: 1,
                keys: identity.public_keys(),
                signed_prekey: Some(prekey.clone()),
            };
            FuzzUserFixture {
                id,
                identity,
                prekey,
                bundle,
            }
        };
        [make(1, 0xA1), make(2, 0xB2), make(3, 0xC3)]
    })
}

pub fn fuzz_channel2_genesis_epoch1() -> &'static (ChannelEpochKey, GroupEpochProposal) {
    static EP1: OnceLock<(ChannelEpochKey, GroupEpochProposal)> = OnceLock::new();
    EP1.get_or_init(|| {
        let users = fuzz_users_fixture();
        let owner = &users[0];
        let member = &users[1];
        let recipients = [
            (owner.id, owner.identity.public_keys(), owner.prekey.clone()),
            (
                member.id,
                member.identity.public_keys(),
                member.prekey.clone(),
            ),
        ];
        create_epoch_proposal(&owner.identity, owner.id, 2, 0, [0u8; 32], 1, &recipients)
            .expect("seed channel 2 epoch 1")
    })
}

fn base_snapshot_bytes() -> &'static [u8] {
    static SNAP: OnceLock<Vec<u8>> = OnceLock::new();
    SNAP.get_or_init(|| {
        let store = Arc::new(RwLock::new(Vec::new()));
        let backend = CloneableMemBackend(Arc::clone(&store));
        let db = Database::builder()
            .create_with_backend(backend)
            .expect("create in-memory redb");
        ensure_migrated_and_seeded(&db, "FuzzHQ").expect("seed in-memory redb");

        let users = fuzz_users_fixture();
        let now = now_unix_ms();
        let txn = db.begin_write().expect("begin seed txn");
        {
            let mut u_tbl = txn.open_table(USERS_TABLE).unwrap();
            let mut n_tbl = txn.open_table(USERNAMES_TABLE).unwrap();
            let mut b_tbl = txn.open_table(USER_BUNDLES_TABLE).unwrap();
            let mut t_tbl = txn.open_table(USER_PREKEY_TIMESTAMPS_TABLE).unwrap();
            let mut ban_tbl = txn.open_table(BANNED_USERS_TABLE).unwrap();

            for (idx, (uname, role)) in [
                ("owner", Role::Owner),
                ("member", Role::Member),
                ("banned", Role::Member),
            ]
            .into_iter()
            .enumerate()
            {
                let fix = &users[idx];
                let su = StoredUser {
                    id: fix.id,
                    username: uname.into(),
                    display_name: uname.into(),
                    password_phc: String::new(),
                    role,
                    duck_color: [245, 195, 65],
                    status_line: String::new(),
                    presence: PresenceStatus::Online,
                };
                u_tbl
                    .insert(fix.id, encode_row(&su).unwrap().as_slice())
                    .unwrap();
                n_tbl.insert(uname, fix.id).unwrap();
                b_tbl
                    .insert(fix.id, encode_row(&fix.bundle).unwrap().as_slice())
                    .unwrap();
                let ts = StoredPrekeyTimestamps {
                    active_prekey_id: fix.prekey.prekey_id,
                    active_published_at_ms: now,
                    prev_prekey_id: None,
                    prev_retired_at_ms: None,
                };
                t_tbl
                    .insert(fix.id, encode_row(&ts).unwrap().as_slice())
                    .unwrap();
                if idx == 2 {
                    let ban = StoredBanRecord {
                        user_id: fix.id,
                        banned_by: "owner".into(),
                        reason: "fuzz ban fixture".into(),
                        banned_at_ms: now,
                    };
                    ban_tbl
                        .insert(fix.id, encode_row(&ban).unwrap().as_slice())
                        .unwrap();
                }
            }
            let mut meta = txn.open_table(META_TABLE).unwrap();
            meta.insert("next_user_id", 4u64.to_le_bytes().as_slice())
                .unwrap();
            meta.insert("next_message_id", 4u64.to_le_bytes().as_slice())
                .unwrap();
            drop(meta);
            // Seed a confirmed Genesis Epoch 1 on channel #2 plus one Owner E2EE message (id = 3)
            // so Mode 1 add/edit/CAS-rotate fuzz paths all pierce storage validation.
            let (ep1_key, prop) = fuzz_channel2_genesis_epoch1();
            let confirmed = SignedGroupEpoch {
                proposal: prop.clone(),
                confirmed_at_ms: now,
            };
            let mut ep_tbl = txn.open_table(CHANNEL_EPOCHS_TABLE).unwrap();
            ep_tbl
                .insert((2, 1), encode_row(&confirmed).unwrap().as_slice())
                .unwrap();
            let mut act_tbl = txn.open_table(CHANNEL_ACTIVE_EPOCH_TABLE).unwrap();
            act_tbl.insert(2, 1u64).unwrap();
            let seed_plain = PlainChatContent {
                body: "seeded owner message".into(),
                reply_to: None,
                reply_preview: None,
                attachment: None,
            };
            let seed_env = seal_chat_payload(
                ep1_key,
                &users[0].identity,
                users[0].id,
                0,
                1_700_000_000_000,
                ChatOpContext::New,
                &seed_plain,
            )
            .expect("seed owner e2ee message");
            let seed_msg = EncryptedChatMessage {
                id: 3,
                channel_id: 2,
                sender_id: users[0].id,
                sender_name: "owner".into(),
                sender_color: [245, 195, 65],
                timestamp_unix_ms: now,
                edited_at_ms: None,
                pinned: false,
                payload: MessageBody::E2ee(seed_env),
                reactions: Vec::new(),
            };
            let mut msg_tbl = txn.open_table(MESSAGES_TABLE).unwrap();
            msg_tbl
                .insert((2, 3), encode_row(&seed_msg).unwrap().as_slice())
                .unwrap();
        }
        txn.commit().expect("commit seed txn");
        drop(db);
        store.read().unwrap_or_else(|e| e.into_inner()).clone()
    })
}

/// Opens a fresh isolated in-memory `ServerStorage` cloned from the pre-migrated `v9` snapshot.
pub fn open_fuzz_snapshot_clone() -> ServerStorage {
    let backend = CloneableMemBackend::from_snapshot(base_snapshot_bytes());
    let db = Database::builder()
        .create_with_backend(backend)
        .expect("open cloned in-memory redb");
    ServerStorage {
        db,
        attachments_dir: PathBuf::new(),
        server_name: "FuzzHQ".into(),
        max_orphan_blob_bytes_per_user: 0,
        max_total_blob_disk_bytes: 0,
        blob_fs_locks: std::array::from_fn(|_| Mutex::new(())),
    }
}

/// Writes arbitrary bytes into migration-sensitive tables (including `MESSAGES_TABLE`) on a
/// cloned in-memory DB and runs `ensure_migrated_and_seeded` to verify no panics occur on corrupt rows.
pub fn run_fuzz_corrupt_migration(selector: u8, payload: &[u8]) -> Result<bool, String> {
    let backend = CloneableMemBackend::from_snapshot(base_snapshot_bytes());
    let db = Database::builder()
        .create_with_backend(backend)
        .map_err(|e| e.to_string())?;
    {
        let txn = db.begin_write().map_err(|e| e.to_string())?;
        match selector % 5 {
            0 => {
                let mut meta = txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
                meta.insert("schema_version", payload)
                    .map_err(|e| e.to_string())?;
            }
            1 => {
                let mut meta = txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
                let ver = match payload.first().copied().unwrap_or(8) % 8 {
                    0 => 2u32,
                    1 => 3,
                    2 => 4,
                    3 => 5,
                    4 => 6,
                    5 => 7,
                    6 => 8,
                    _ => 0,
                };
                meta.insert("schema_version", ver.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                let mut bundles = txn
                    .open_table(USER_BUNDLES_TABLE)
                    .map_err(|e| e.to_string())?;
                bundles.insert(1, payload).map_err(|e| e.to_string())?;
            }
            2 => {
                let mut meta = txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
                meta.insert("schema_version", 8u32.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                let mut sessions = txn.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
                let key = [0xAAu8; 32];
                sessions.insert(&key, payload).map_err(|e| e.to_string())?;
            }
            3 => {
                let mut meta = txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
                meta.insert("schema_version", 7u32.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                let mut users = txn.open_table(USERS_TABLE).map_err(|e| e.to_string())?;
                users.insert(1, payload).map_err(|e| e.to_string())?;
            }
            _ => {
                let mut meta = txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
                let ver = 2u32 + u32::from(payload.first().copied().unwrap_or(0) % 7);
                meta.insert("schema_version", ver.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                let mut msgs = txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
                msgs.insert((2, 1), payload).map_err(|e| e.to_string())?;
            }
        }
        txn.commit().map_err(|e| e.to_string())?;
    }
    let _ = CloneableMemBackend::snapshot;
    ensure_migrated_and_seeded(&db, "FuzzHQ")
}

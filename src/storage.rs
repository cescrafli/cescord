use crate::crypto::auth::{hash_password, random_bytes, token_digest, verify_password};
use crate::crypto::hybrid_pqc::HybridServerIdentity;
use crate::protocol::{
    AttachmentMeta, ChannelId, ChannelInfo, ChannelKind, ChatMessage, GuildId, GuildInfo,
    MAX_ATTACHMENT_BYTES, MessageId, PresenceStatus, ReactionCount, ReactionKind, Role,
    ServerSnapshot, UserId, UserProfile,
};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const USERS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("users");
const USERNAMES_TABLE: TableDefinition<&str, u64> = TableDefinition::new("usernames");
const SESSIONS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("sessions");
const GUILDS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("guilds");
const CHANNELS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("channels");
const DM_PAIRS_TABLE: TableDefinition<(u64, u64), u64> = TableDefinition::new("dm_pairs");
const MESSAGES_TABLE: TableDefinition<(u64, u64), &[u8]> = TableDefinition::new("messages");
const ATTACHMENTS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("attachments");

const TRUSTED_SERVERS_TABLE: TableDefinition<&str, &[u8; 32]> =
    TableDefinition::new("trusted_servers");
const CLIENT_SESSION_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("client_session");

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredUser {
    id: UserId,
    username: String,
    display_name: String,
    password_phc: String,
    role: Role,
    duck_color: [u8; 3],
    status_line: String,
    presence: PresenceStatus,
}

impl StoredUser {
    fn to_profile(&self, online: bool) -> UserProfile {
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
struct StoredSession {
    user_id: UserId,
    expires_unix_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedClientSession {
    pub server_addr: String,
    pub username: String,
    pub token: [u8; 32],
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hex_blake3(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct ServerStorage {
    db: Database,
    attachments_dir: PathBuf,
    server_name: String,
}

impl ServerStorage {
    /// Opens (or initializes + seeds) local `redb` database and loads/creates Hybrid PQC identity.
    pub fn open(data_dir: &Path, server_name: String) -> Result<(Self, HybridServerIdentity), String> {
        fs::create_dir_all(data_dir).map_err(|e| format!("Gagal buat direktori data: {e}"))?;
        let attachments_dir = data_dir.join("attachments");
        fs::create_dir_all(&attachments_dir)
            .map_err(|e| format!("Gagal buat direktori attachments: {e}"))?;

        let identity_path = data_dir.join("server_identity.key");
        let identity = if identity_path.exists() {
            let bytes = fs::read(&identity_path)
                .map_err(|e| format!("Gagal baca server_identity.key: {e}"))?;
            HybridServerIdentity::from_seed_bytes(&bytes)?
        } else {
            let id = HybridServerIdentity::generate()?;
            fs::write(&identity_path, &*id.to_seed_bytes())
                .map_err(|e| format!("Gagal simpan server_identity.key: {e}"))?;
            id
        };

        let db_path = data_dir.join("cescord_server_v2.redb");
        let db = Database::create(&db_path).map_err(|e| format!("Gagal buka redb: {e}"))?;

        let storage = Self {
            db,
            attachments_dir,
            server_name,
        };
        storage.init_tables_and_seed()?;
        Ok((storage, identity))
    }

    fn init_tables_and_seed(&self) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let needs_seed = {
            let mut meta = write_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(USERS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(USERNAMES_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
            let guilds = write_txn.open_table(GUILDS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(DM_PAIRS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(ATTACHMENTS_TABLE).map_err(|e| e.to_string())?;

            let empty = guilds.len().map_err(|e| e.to_string())? == 0;
            if empty {
                meta.insert("next_user_id", 1u64.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                meta.insert("next_guild_id", 2u64.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                meta.insert("next_channel_id", 7u64.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                meta.insert("next_message_id", 3u64.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
            }
            empty
        };

        if needs_seed {
            let guild = GuildInfo {
                id: 1,
                name: "CesCord HQ".into(),
                motto: "100% Pure Rust • Post-Quantum Encrypted Local Chat & Voice".into(),
                badge_text: "CC".into(),
            };
            let seed_channels = [
                ChannelInfo {
                    id: 1,
                    guild_id: 1,
                    category: "INFORMATION".into(),
                    name: "welcome-rules".into(),
                    kind: ChannelKind::WarungTeks,
                    topic: "Aturan main, info keamanan X25519 + ML-KEM-768, & pintasan keyboard".into(),
                    dm_participants: None,
                },
                ChannelInfo {
                    id: 2,
                    guild_id: 1,
                    category: "TEXT CHANNELS".into(),
                    name: "general".into(),
                    kind: ChannelKind::WarungTeks,
                    topic: "Ngobrol santai 60 FPS bebas Chromium".into(),
                    dm_participants: None,
                },
                ChannelInfo {
                    id: 3,
                    guild_id: 1,
                    category: "TEXT CHANNELS".into(),
                    name: "memes-and-media".into(),
                    kind: ChannelKind::WarungTeks,
                    topic: "Drag & drop gambar atau file (verifikasi integritas BLAKE3)".into(),
                    dm_participants: None,
                },
                ChannelInfo {
                    id: 4,
                    guild_id: 1,
                    category: "TEXT CHANNELS".into(),
                    name: "quantum-lab".into(),
                    kind: ChannelKind::WarungTeks,
                    topic: "Diskusi kriptografi Ed25519 + ML-DSA-65 & performa Rust".into(),
                    dm_participants: None,
                },
                ChannelInfo {
                    id: 5,
                    guild_id: 1,
                    category: "VOICE CHANNELS".into(),
                    name: "Lounge".into(),
                    kind: ChannelKind::WarungSuara,
                    topic: "Voice chat low-latency 24 kHz IMA-ADPCM".into(),
                    dm_participants: None,
                },
                ChannelInfo {
                    id: 6,
                    guild_id: 1,
                    category: "VOICE CHANNELS".into(),
                    name: "Gaming Room".into(),
                    kind: ChannelKind::WarungSuara,
                    topic: "Mabar + Soundboard prosedural".into(),
                    dm_participants: None,
                },
            ];

            let m1 = ChatMessage {
                id: 1,
                channel_id: 1,
                sender_id: 0,
                sender_name: "CesCord System".into(),
                sender_color: [245, 183, 49],
                timestamp_unix_ms: now_unix_ms(),
                edited_at_ms: None,
                pinned: true,
                body: "**Selamat datang di CesCord v0.2!** Semua pesan dan suara Anda dienkripsi dengan **Hybrid Classical + Post-Quantum** (`X25519 + ML-KEM-768` & `Ed25519 + ML-DSA-65`).".into(),
                reply_to: None,
                attachment: None,
                reactions: vec![ReactionCount {
                    kind: ReactionKind::Kwek,
                    users: vec![],
                }],
            };
            let m2 = ChatMessage {
                id: 2,
                channel_id: 2,
                sender_id: 0,
                sender_name: "CesCord System".into(),
                sender_color: [61, 214, 208],
                timestamp_unix_ms: now_unix_ms(),
                edited_at_ms: None,
                pinned: false,
                body: "Tips: Tekan `Ctrl+K` untuk Quick Switcher, `Shift+Enter` untuk baris baru, `Panah Atas` untuk edit pesan terakhir, atau drag-and-drop file langsung ke jendela ini!".into(),
                reply_to: None,
                attachment: None,
                reactions: Vec::new(),
            };

            {
                let mut guilds = write_txn.open_table(GUILDS_TABLE).map_err(|e| e.to_string())?;
                guilds
                    .insert(1, postcard::to_allocvec(&guild).unwrap().as_slice())
                    .map_err(|e| e.to_string())?;
                let mut channels = write_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
                for ch in &seed_channels {
                    channels
                        .insert(ch.id, postcard::to_allocvec(ch).unwrap().as_slice())
                        .map_err(|e| e.to_string())?;
                }
                let mut msgs = write_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
                msgs.insert((1, 1), postcard::to_allocvec(&m1).unwrap().as_slice())
                    .map_err(|e| e.to_string())?;
                msgs.insert((2, 2), postcard::to_allocvec(&m2).unwrap().as_slice())
                    .map_err(|e| e.to_string())?;
            }
        }

        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    fn alloc_id(write_txn: &redb::WriteTransaction, key: &str) -> Result<u64, String> {
        let mut meta = write_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
        let current = meta
            .get(key)
            .map_err(|e| e.to_string())?
            .map(|g| {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&g.value()[..8]);
                u64::from_le_bytes(arr)
            })
            .unwrap_or(1);
        meta.insert(key, (current + 1).to_le_bytes().as_slice())
            .map_err(|e| e.to_string())?;
        Ok(current)
    }

    pub fn register_user(
        &self,
        username: &str,
        display_name: &str,
        password: &str,
        duck_color: [u8; 3],
    ) -> Result<(UserProfile, [u8; 32]), String> {
        let clean_user = username.trim();
        if clean_user.len() < 2
            || clean_user.len() > 24
            || !clean_user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err("Username harus 2-24 karakter (huruf, angka, _, -).".into());
        }
        let lower = clean_user.to_ascii_lowercase();
        let clean_disp = if display_name.trim().is_empty() {
            clean_user.to_string()
        } else {
            display_name.trim().chars().take(32).collect()
        };
        let password_phc = hash_password(password)?;
        let token = random_bytes::<32>()?;
        let t_digest = token_digest(&token);
        let expires = now_unix_ms().saturating_add(30 * 24 * 3600 * 1000);

        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let user_id = {
            let usernames = write_txn.open_table(USERNAMES_TABLE).map_err(|e| e.to_string())?;
            if usernames.get(lower.as_str()).map_err(|e| e.to_string())?.is_some() {
                return Err("Username sudah dipakai pengguna lain.".into());
            }
            Self::alloc_id(&write_txn, "next_user_id")?
        };
        let role = if user_id == 1 {
            Role::KetuaTongkrongan
        } else {
            Role::Warga
        };
        let stored = StoredUser {
            id: user_id,
            username: clean_user.to_string(),
            display_name: clean_disp,
            password_phc,
            role,
            duck_color,
            status_line: "Quantum-shielded".into(),
            presence: PresenceStatus::Online,
        };

        {
            let mut users = write_txn.open_table(USERS_TABLE).map_err(|e| e.to_string())?;
            users
                .insert(user_id, postcard::to_allocvec(&stored).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
            let mut usernames = write_txn.open_table(USERNAMES_TABLE).map_err(|e| e.to_string())?;
            usernames
                .insert(lower.as_str(), user_id)
                .map_err(|e| e.to_string())?;
            let mut sessions = write_txn.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
            let sess = StoredSession {
                user_id,
                expires_unix_ms: expires,
            };
            sessions
                .insert(&t_digest, postcard::to_allocvec(&sess).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((stored.to_profile(true), token))
    }

    pub fn login_password(&self, username: &str, password: &str) -> Result<(UserProfile, [u8; 32]), String> {
        let lower = username.trim().to_ascii_lowercase();
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let usernames = read_txn.open_table(USERNAMES_TABLE).map_err(|e| e.to_string())?;
        let user_id = usernames
            .get(lower.as_str())
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Username atau password salah.".to_string())?
            .value();
        let users = read_txn.open_table(USERS_TABLE).map_err(|e| e.to_string())?;
        let stored: StoredUser = postcard::from_bytes(
            users
                .get(user_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Data user tidak ditemukan.".to_string())?
                .value(),
        )
        .map_err(|e| e.to_string())?;
        drop(read_txn);

        if !verify_password(password, &stored.password_phc) {
            return Err("Username atau password salah.".into());
        }

        let token = random_bytes::<32>()?;
        let t_digest = token_digest(&token);
        let sess = StoredSession {
            user_id,
            expires_unix_ms: now_unix_ms().saturating_add(30 * 24 * 3600 * 1000),
        };
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut sessions = write_txn.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
            sessions
                .insert(&t_digest, postcard::to_allocvec(&sess).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((stored.to_profile(true), token))
    }

    pub fn login_token(&self, token: &[u8; 32]) -> Result<UserProfile, String> {
        let t_digest = token_digest(token);
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let sessions = read_txn.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
        let raw_sess = sessions
            .get(&t_digest)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Sesi tidak valid atau kedaluwarsa.".to_string())?;
        let sess: StoredSession = postcard::from_bytes(raw_sess.value()).map_err(|e| e.to_string())?;
        if sess.expires_unix_ms < now_unix_ms() {
            return Err("Sesi sudah kedaluwarsa. Silakan login ulang.".into());
        }
        let users = read_txn.open_table(USERS_TABLE).map_err(|e| e.to_string())?;
        let raw_user = users
            .get(sess.user_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Akun sudah tidak ada.".to_string())?;
        let stored: StoredUser = postcard::from_bytes(raw_user.value()).map_err(|e| e.to_string())?;
        Ok(stored.to_profile(true))
    }

    pub fn update_status(&self, user_id: UserId, status_line: &str) -> Result<UserProfile, String> {
        let clean: String = status_line.trim().chars().take(64).collect();
        self.update_user(user_id, |u| u.status_line = clean)
    }

    pub fn set_presence_status(
        &self,
        user_id: UserId,
        presence: PresenceStatus,
    ) -> Result<UserProfile, String> {
        self.update_user(user_id, |u| u.presence = presence)
    }

    fn update_user<F>(&self, user_id: UserId, mutate: F) -> Result<UserProfile, String>
    where
        F: FnOnce(&mut StoredUser),
    {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let updated = {
            let mut users = write_txn.open_table(USERS_TABLE).map_err(|e| e.to_string())?;
            let raw = users
                .get(user_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User tidak ditemukan.".to_string())?;
            let mut stored: StoredUser = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            mutate(&mut stored);
            users
                .insert(user_id, postcard::to_allocvec(&stored).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
            stored.to_profile(true)
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(updated)
    }

    pub fn list_all_users(&self) -> Result<Vec<UserProfile>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let users = read_txn.open_table(USERS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in users.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let stored: StoredUser = postcard::from_bytes(val.value()).map_err(|e| e.to_string())?;
            out.push(stored.to_profile(false));
        }
        Ok(out)
    }

    pub fn create_guild(&self, name: &str, motto: &str) -> Result<GuildInfo, String> {
        let clean_name: String = name.trim().chars().take(36).collect();
        if clean_name.len() < 2 {
            return Err("Nama server minimal 2 huruf.".into());
        }
        let clean_motto: String = motto.trim().chars().take(80).collect();
        let badge_text: String = clean_name
            .split_whitespace()
            .filter_map(|w| w.chars().next())
            .take(2)
            .collect::<String>()
            .to_uppercase();
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let id = Self::alloc_id(&write_txn, "next_guild_id")?;
        let guild = GuildInfo {
            id,
            name: clean_name,
            motto: if clean_motto.is_empty() {
                "Server lokal cepat & terenkripsi PQC".into()
            } else {
                clean_motto
            },
            badge_text: if badge_text.is_empty() {
                "CC".into()
            } else {
                badge_text
            },
        };
        {
            let mut guilds = write_txn.open_table(GUILDS_TABLE).map_err(|e| e.to_string())?;
            guilds
                .insert(id, postcard::to_allocvec(&guild).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(guild)
    }

    pub fn create_channel(
        &self,
        guild_id: GuildId,
        category: &str,
        name: &str,
        kind: ChannelKind,
        topic: &str,
    ) -> Result<ChannelInfo, String> {
        if kind == ChannelKind::DirectMessage {
            return Err("Gunakan OpenDm untuk percakapan pribadi.".into());
        }
        let clean: String = if kind == ChannelKind::WarungTeks {
            name.trim()
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .take(32)
                .collect()
        } else {
            name.trim().chars().take(32).collect()
        };
        if clean.len() < 2 {
            return Err("Nama channel minimal 2 karakter.".into());
        }
        let clean_cat: String = {
            let trimmed = category.trim();
            if trimmed.is_empty() {
                match kind {
                    ChannelKind::WarungTeks => "TEXT CHANNELS".into(),
                    ChannelKind::WarungSuara => "VOICE CHANNELS".into(),
                    ChannelKind::DirectMessage => "DIRECT MESSAGES".into(),
                }
            } else {
                trimmed.to_uppercase().chars().take(28).collect()
            }
        };

        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let guilds = write_txn.open_table(GUILDS_TABLE).map_err(|e| e.to_string())?;
            if guilds.get(guild_id).map_err(|e| e.to_string())?.is_none() {
                return Err("Server tidak ditemukan.".into());
            }
        }
        let id = Self::alloc_id(&write_txn, "next_channel_id")?;
        let ch = ChannelInfo {
            id,
            guild_id,
            category: clean_cat,
            name: clean,
            kind,
            topic: topic.trim().chars().take(96).collect(),
            dm_participants: None,
        };
        {
            let mut channels = write_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
            channels
                .insert(id, postcard::to_allocvec(&ch).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(ch)
    }

    pub fn open_or_create_dm(
        &self,
        user_a: UserId,
        user_b: UserId,
    ) -> Result<(ChannelInfo, Vec<ChatMessage>), String> {
        if user_a == user_b {
            return Err("Tidak bisa membuka DM ke diri sendiri.".into());
        }
        let pair = (user_a.min(user_b), user_a.max(user_b));
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let existing_id = {
            let users = write_txn.open_table(USERS_TABLE).map_err(|e| e.to_string())?;
            if users.get(user_b).map_err(|e| e.to_string())?.is_none() {
                return Err("Pengguna tujuan tidak ditemukan.".into());
            }
            let pairs = write_txn.open_table(DM_PAIRS_TABLE).map_err(|e| e.to_string())?;
            pairs.get(pair).map_err(|e| e.to_string())?.map(|g| g.value())
        };

        let ch = if let Some(cid) = existing_id {
            let channels = write_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
            let raw = channels
                .get(cid)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel DM hilang.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        } else {
            let cid = Self::alloc_id(&write_txn, "next_channel_id")?;
            let ch = ChannelInfo {
                id: cid,
                guild_id: 0,
                category: "DIRECT MESSAGES".into(),
                name: format!("dm-{}-{}", pair.0, pair.1),
                kind: ChannelKind::DirectMessage,
                topic: "Percakapan Pribadi Terenkripsi Hybrid PQC".into(),
                dm_participants: Some(pair),
            };
            {
                let mut pairs = write_txn.open_table(DM_PAIRS_TABLE).map_err(|e| e.to_string())?;
                pairs.insert(pair, cid).map_err(|e| e.to_string())?;
                let mut channels = write_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
                channels
                    .insert(cid, postcard::to_allocvec(&ch).unwrap().as_slice())
                    .map_err(|e| e.to_string())?;
            }
            ch
        };
        write_txn.commit().map_err(|e| e.to_string())?;

        let history = self.load_messages(ch.id, None, 50)?;
        Ok((ch, history))
    }

    pub fn delete_channel(&self, channel_id: ChannelId) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut channels = write_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
            let Some(raw) = channels.get(channel_id).map_err(|e| e.to_string())? else {
                return Err("Channel tidak ditemukan.".into());
            };
            let ch: ChannelInfo = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            if ch.kind == ChannelKind::DirectMessage {
                return Err("Channel DM tidak dapat dihapus melalui perintah ini.".into());
            }
            channels.remove(channel_id).map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_channel(&self, channel_id: ChannelId) -> Result<Option<ChannelInfo>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let channels = read_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
        let Some(raw) = channels.get(channel_id).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let ch: ChannelInfo = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        Ok(Some(ch))
    }

    pub fn add_message(
        &self,
        channel_id: ChannelId,
        sender: &UserProfile,
        body: &str,
        reply_to: Option<MessageId>,
        attachment: Option<AttachmentMeta>,
    ) -> Result<(ChannelInfo, ChatMessage), String> {
        let clean_body: String = body.trim().chars().take(2000).collect();
        if clean_body.is_empty() && attachment.is_none() {
            return Err("Pesan tidak boleh kosong.".into());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let ch: ChannelInfo = {
            let channels = write_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
            let raw = channels
                .get(channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel tidak ada.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        if !ch.allows_user(sender.id) {
            return Err("Anda bukan anggota percakapan DM ini.".into());
        }
        let msg_id = Self::alloc_id(&write_txn, "next_message_id")?;
        let msg = ChatMessage {
            id: msg_id,
            channel_id,
            sender_id: sender.id,
            sender_name: sender.display_name.clone(),
            sender_color: sender.duck_color,
            timestamp_unix_ms: now_unix_ms(),
            edited_at_ms: None,
            pinned: false,
            body: clean_body,
            reply_to,
            attachment,
            reactions: Vec::new(),
        };
        {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
            msgs.insert((channel_id, msg_id), postcard::to_allocvec(&msg).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((ch, msg))
    }

    pub fn edit_message(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        actor: &UserProfile,
        new_body: &str,
    ) -> Result<(ChannelInfo, String, u64), String> {
        let clean: String = new_body.trim().chars().take(2000).collect();
        if clean.is_empty() {
            return Err("Isi pesan edit tidak boleh kosong.".into());
        }
        let ch = self
            .get_channel(channel_id)?
            .ok_or_else(|| "Channel tidak ada.".to_string())?;
        if !ch.allows_user(actor.id) {
            return Err("Tidak punya akses ke channel ini.".into());
        }
        let edited_at = now_unix_ms();
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
            let raw = msgs
                .get((channel_id, message_id))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Pesan tidak ditemukan.".to_string())?;
            let mut msg: ChatMessage = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            if msg.sender_id != actor.id {
                return Err("Hanya pengirim asli yang dapat mengedit pesan.".into());
            }
            msg.body = clean.clone();
            msg.edited_at_ms = Some(edited_at);
            msgs.insert((channel_id, message_id), postcard::to_allocvec(&msg).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((ch, clean, edited_at))
    }

    pub fn toggle_pin_message(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        actor: &UserProfile,
    ) -> Result<(ChannelInfo, bool), String> {
        let ch = self
            .get_channel(channel_id)?
            .ok_or_else(|| "Channel tidak ada.".to_string())?;
        if !ch.allows_user(actor.id) {
            return Err("Tidak punya akses ke channel ini.".into());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let new_pinned = {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
            let raw = msgs
                .get((channel_id, message_id))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Pesan tidak ditemukan.".to_string())?;
            let mut msg: ChatMessage = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            if ch.kind != ChannelKind::DirectMessage
                && msg.sender_id != actor.id
                && !actor.role.can_moderate_messages()
            {
                return Err("Hanya pengirim atau Moderator/Owner yang dapat pin pesan.".into());
            }
            msg.pinned = !msg.pinned;
            let p = msg.pinned;
            msgs.insert((channel_id, message_id), postcard::to_allocvec(&msg).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
            p
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((ch, new_pinned))
    }

    pub fn delete_message(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        actor: &UserProfile,
    ) -> Result<ChannelInfo, String> {
        let ch = self
            .get_channel(channel_id)?
            .ok_or_else(|| "Channel tidak ada.".to_string())?;
        if !ch.allows_user(actor.id) {
            return Err("Tidak punya akses ke channel ini.".into());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
            let Some(raw) = msgs.get((channel_id, message_id)).map_err(|e| e.to_string())? else {
                return Err("Pesan tidak ditemukan.".into());
            };
            let msg: ChatMessage = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            if msg.sender_id != actor.id && !actor.role.can_moderate_messages() {
                return Err("Hanya pengirim atau Moderator/Owner yang boleh menghapus pesan ini.".into());
            }
            msgs.remove((channel_id, message_id))
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(ch)
    }

    pub fn toggle_reaction(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        user_id: UserId,
        kind: ReactionKind,
    ) -> Result<(ChannelInfo, Vec<ReactionCount>), String> {
        let ch = self
            .get_channel(channel_id)?
            .ok_or_else(|| "Channel tidak ada.".to_string())?;
        if !ch.allows_user(user_id) {
            return Err("Tidak punya akses ke channel ini.".into());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let reactions = {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
            let Some(raw) = msgs.get((channel_id, message_id)).map_err(|e| e.to_string())? else {
                return Err("Pesan tidak ditemukan.".into());
            };
            let mut msg: ChatMessage = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            if let Some(rc) = msg.reactions.iter_mut().find(|r| r.kind == kind) {
                if let Some(pos) = rc.users.iter().position(|&u| u == user_id) {
                    rc.users.remove(pos);
                } else {
                    rc.users.push(user_id);
                }
            } else {
                msg.reactions.push(ReactionCount {
                    kind,
                    users: vec![user_id],
                });
            }
            msg.reactions.retain(|r| !r.users.is_empty());
            let out = msg.reactions.clone();
            msgs.insert((channel_id, message_id), postcard::to_allocvec(&msg).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
            out
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((ch, reactions))
    }

    pub fn load_messages(
        &self,
        channel_id: ChannelId,
        before_id: Option<MessageId>,
        limit: usize,
    ) -> Result<Vec<ChatMessage>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let msgs = read_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
        let upper = before_id.map(|b| b.saturating_sub(1)).unwrap_or(u64::MAX);
        let range = msgs
            .range((channel_id, 0)..=(channel_id, upper))
            .map_err(|e| e.to_string())?;
        let mut collected = Vec::new();
        for entry in range.rev().take(limit) {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let msg: ChatMessage = postcard::from_bytes(val.value()).map_err(|e| e.to_string())?;
            collected.push(msg);
        }
        collected.reverse();
        Ok(collected)
    }

    pub fn build_snapshot_for_user(
        &self,
        for_user_id: UserId,
        live_users: Vec<UserProfile>,
    ) -> Result<ServerSnapshot, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let guilds_tbl = read_txn.open_table(GUILDS_TABLE).map_err(|e| e.to_string())?;
        let mut guilds = Vec::new();
        for entry in guilds_tbl.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            guilds.push(postcard::from_bytes(val.value()).map_err(|e| e.to_string())?);
        }

        let channels_tbl = read_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
        let mut channels: Vec<ChannelInfo> = Vec::new();
        for entry in channels_tbl.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let ch: ChannelInfo = postcard::from_bytes(val.value()).map_err(|e| e.to_string())?;
            if ch.allows_user(for_user_id) {
                channels.push(ch);
            }
        }
        drop(read_txn);

        let mut recent_messages = Vec::new();
        for ch in channels
            .iter()
            .filter(|c| matches!(c.kind, ChannelKind::WarungTeks | ChannelKind::DirectMessage))
        {
            let mut ch_msgs = self.load_messages(ch.id, None, 50)?;
            recent_messages.append(&mut ch_msgs);
        }

        Ok(ServerSnapshot {
            server_name: self.server_name.clone(),
            guilds,
            channels,
            users: live_users,
            recent_messages,
        })
    }

    /// Stores an attachment strictly by its verified BLAKE3 digest (prevents path traversal).
    pub fn store_attachment(
        &self,
        filename: &str,
        mime: &str,
        expected_blake3: [u8; 32],
        bytes: &[u8],
    ) -> Result<AttachmentMeta, String> {
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err("Lampiran melebihi batas 8 MiB.".into());
        }
        let actual = *blake3::hash(bytes).as_bytes();
        if actual != expected_blake3 {
            return Err("Verifikasi digest BLAKE3 lampiran gagal (korup/tampered).".into());
        }
        let safe_name: String = Path::new(filename)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("lampiran.bin")
            .chars()
            .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
            .take(64)
            .collect();
        let meta = AttachmentMeta {
            hash: actual,
            filename: if safe_name.is_empty() {
                "lampiran.bin".into()
            } else {
                safe_name
            },
            mime: mime.chars().take(64).collect(),
            size_bytes: bytes.len() as u64,
        };
        let disk_path = self.attachments_dir.join(format!("{}.bin", hex_blake3(&actual)));
        if !disk_path.exists() {
            fs::write(&disk_path, bytes).map_err(|e| format!("Gagal tulis lampiran: {e}"))?;
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn.open_table(ATTACHMENTS_TABLE).map_err(|e| e.to_string())?;
            tbl.insert(&actual, postcard::to_allocvec(&meta).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(meta)
    }

    pub fn load_attachment(&self, hash: &[u8; 32]) -> Result<(AttachmentMeta, Vec<u8>), String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn.open_table(ATTACHMENTS_TABLE).map_err(|e| e.to_string())?;
        let raw = tbl
            .get(hash)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Lampiran tidak ditemukan.".to_string())?;
        let meta: AttachmentMeta = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        drop(read_txn);

        let disk_path = self.attachments_dir.join(format!("{}.bin", hex_blake3(hash)));
        let bytes = fs::read(&disk_path).map_err(|e| format!("Gagal baca file lampiran: {e}"))?;
        if *blake3::hash(&bytes).as_bytes() != *hash {
            return Err("Integritas file lampiran di disk rusak.".into());
        }
        Ok((meta, bytes))
    }
}

/// Client-side TOFU fingerprint store + remembered session token for auto-login.
pub struct TofuTrustStore {
    db: Database,
}

impl TofuTrustStore {
    pub fn open(client_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(client_dir).map_err(|e| format!("Gagal buat dir client: {e}"))?;
        let db = Database::create(client_dir.join("trusted_servers_v2.redb"))
            .map_err(|e| format!("Gagal buka TOFU store: {e}"))?;
        let write_txn = db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = write_txn.open_table(TRUSTED_SERVERS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(CLIENT_SESSION_TABLE).map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(Self { db })
    }

    pub fn get_pinned(&self, server_addr: &str) -> Result<Option<[u8; 32]>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn.open_table(TRUSTED_SERVERS_TABLE).map_err(|e| e.to_string())?;
        let res = tbl
            .get(server_addr)
            .map_err(|e| e.to_string())?
            .map(|g| *g.value());
        Ok(res)
    }

    pub fn pin(&self, server_addr: &str, fingerprint: &[u8; 32]) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn.open_table(TRUSTED_SERVERS_TABLE).map_err(|e| e.to_string())?;
            tbl.insert(server_addr, fingerprint)
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn save_last_session(&self, sess: &SavedClientSession) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn.open_table(CLIENT_SESSION_TABLE).map_err(|e| e.to_string())?;
            tbl.insert("last", postcard::to_allocvec(sess).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_last_session(&self) -> Result<Option<SavedClientSession>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let tbl = read_txn.open_table(CLIENT_SESSION_TABLE).map_err(|e| e.to_string())?;
        let Some(raw) = tbl.get("last").map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let sess = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        Ok(Some(sess))
    }

    pub fn clear_last_session(&self) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = write_txn.open_table(CLIENT_SESSION_TABLE).map_err(|e| e.to_string())?;
            tbl.remove("last").map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_supports_dm_edit_pin_presence_and_attachments() {
        let dir = std::env::temp_dir().join(format!("cescord_storage_v2_{}", now_unix_ms()));
        let _ = fs::remove_dir_all(&dir);
        let (store, id1) = ServerStorage::open(&dir, "Test Server".into()).unwrap();
        let fp1 = id1.fingerprint();
        drop(store);
        let (store, id2) = ServerStorage::open(&dir, "Test Server".into()).unwrap();
        assert_eq!(fp1, id2.fingerprint(), "Identity key must persist");

        let (u1, tok1) = store
            .register_user("cescr", "Bos Bebek", "rahasia123", [255, 210, 80])
            .unwrap();
        assert_eq!(u1.role, Role::KetuaTongkrongan);
        assert_eq!(store.login_token(&tok1).unwrap().id, u1.id);

        let (u2, _) = store
            .register_user("warga1", "Warga Satu", "pass", [100, 200, 255])
            .unwrap();
        let (u3, _) = store
            .register_user("warga2", "Warga Dua", "pass", [120, 240, 140])
            .unwrap();

        let u2 = store
            .set_presence_status(u2.id, PresenceStatus::DoNotDisturb)
            .unwrap();
        assert_eq!(u2.presence, PresenceStatus::DoNotDisturb);

        // Open DM between u1 and u2; u3 must NOT see or access it
        let (dm, _) = store.open_or_create_dm(u1.id, u2.id).unwrap();
        assert!(!dm.allows_user(u3.id));
        assert!(store.add_message(dm.id, &u3, "ngintip", None, None).is_err());

        let (_, msg) = store.add_message(dm.id, &u2, "Halo DM!", None, None).unwrap();
        // Only original sender can edit
        assert!(store.edit_message(dm.id, msg.id, &u1, "diubah orang lain").is_err());
        let (_, body, _) = store.edit_message(dm.id, msg.id, &u2, "Halo DM (edited)!").unwrap();
        assert_eq!(body, "Halo DM (edited)!");

        let (_, pinned) = store.toggle_pin_message(dm.id, msg.id, &u1).unwrap();
        assert!(pinned);

        let data = b"hello safe attachment";
        let hash = *blake3::hash(data).as_bytes();
        let meta = store
            .store_attachment("..\\..\\evil\\pic.png", "image/png", hash, data)
            .unwrap();
        assert_eq!(meta.filename, "pic.png");

        let _ = fs::remove_dir_all(&dir);
    }
}

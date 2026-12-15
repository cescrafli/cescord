use crate::storage::schema::{
    ATTACHMENTS_TABLE, CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE,
    DM_PAIRS_TABLE, GUILDS_TABLE, MESSAGES_TABLE, META_TABLE, SCHEMA_VERSION_CURRENT,
    SESSIONS_TABLE, USER_BUNDLES_TABLE, USERNAMES_TABLE, USERS_TABLE, now_unix_ms,
};
use cescord_proto::{
    AttachmentMeta, ChannelId, ChannelInfo, ChannelKind, EncryptedChatMessage, GuildInfo,
    MessageBody, MessageId, ReactionCount, ReactionKind, UserId,
};
use redb::{Database, ReadableTable, ReadableTableMetadata, WriteTransaction};
use serde::Deserialize;

#[derive(Deserialize)]
struct LegacyV2Message {
    id: MessageId,
    channel_id: ChannelId,
    sender_id: UserId,
    sender_name: String,
    sender_color: [u8; 3],
    timestamp_unix_ms: u64,
    edited_at_ms: Option<u64>,
    pinned: bool,
    body: String,
    _reply_to: Option<MessageId>,
    _attachment: Option<AttachmentMeta>,
    reactions: Vec<ReactionCount>,
}

/// Runs transactional `redb` schema setup and automatic `v2 -> v3` migrations, then seeds defaults.
pub fn ensure_migrated_and_seeded(db: &Database, _server_name: &str) -> Result<(), String> {
    let write_txn = db.begin_write().map_err(|e| e.to_string())?;
    let mut needs_seed = false;

    {
        let mut meta = write_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn.open_table(USERS_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn.open_table(USERNAMES_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn.open_table(USER_BUNDLES_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
        let guilds = write_txn.open_table(GUILDS_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn.open_table(CHANNELS_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn.open_table(DM_PAIRS_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn.open_table(ATTACHMENTS_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn.open_table(CHANNEL_EPOCHS_TABLE).map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(CHANNEL_ACTIVE_EPOCH_TABLE)
            .map_err(|e| e.to_string())?;

        let stored_version = meta.get("schema_version").map_err(|e| e.to_string())?.map(|g| {
            let mut arr = [0u8; 4];
            if g.value().len() >= 4 {
                arr.copy_from_slice(&g.value()[..4]);
                u32::from_le_bytes(arr)
            } else {
                0
            }
        });

        let has_legacy_guilds = guilds.len().map_err(|e| e.to_string())? > 0;
        drop(guilds);

        match stored_version {
            None if !has_legacy_guilds => {
                meta.insert("next_user_id", 1u64.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                meta.insert("next_guild_id", 2u64.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                meta.insert("next_channel_id", 7u64.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                meta.insert("next_message_id", 3u64.to_le_bytes().as_slice())
                    .map_err(|e| e.to_string())?;
                meta.insert(
                    "schema_version",
                    SCHEMA_VERSION_CURRENT.to_le_bytes().as_slice(),
                )
                .map_err(|e| e.to_string())?;
                needs_seed = true;
            }
            None | Some(2) => {
                drop(meta);
                migrate_v2_to_v3(&write_txn)?;
                let mut meta2 = write_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
                meta2
                    .insert(
                        "schema_version",
                        SCHEMA_VERSION_CURRENT.to_le_bytes().as_slice(),
                    )
                    .map_err(|e| e.to_string())?;
            }
            Some(v) if v == SCHEMA_VERSION_CURRENT => {}
            Some(v) => {
                return Err(format!(
                    "Versi skema database server (v{v}) lebih baru daripada biner ini (v{SCHEMA_VERSION_CURRENT})."
                ));
            }
        }
    }

    if needs_seed {
        seed_default_workspace(&write_txn)?;
    }

    write_txn.commit().map_err(|e| e.to_string())?;
    Ok(())
}

/// Converts legacy v2 `messages` records atomically into v3 strict E2EE schema.
/// System announcements (`sender_id == 0`) remain as `SystemNotice`; unencrypted legacy user
/// chat rows are stripped to preserve strict E2EE invariants while keeping accounts, guilds, & channels.
fn migrate_v2_to_v3(write_txn: &WriteTransaction) -> Result<(), String> {
    let mut msgs = write_txn.open_table(MESSAGES_TABLE).map_err(|e| e.to_string())?;
    let keys_and_vals: Vec<((u64, u64), Vec<u8>)> = msgs
        .iter()
        .map_err(|e| e.to_string())?
        .filter_map(|res| {
            res.ok()
                .map(|(k, v)| (k.value(), v.value().to_vec()))
        })
        .collect();

    for (key, raw) in keys_and_vals {
        if postcard::from_bytes::<EncryptedChatMessage>(&raw).is_ok() {
            continue;
        }
        if let Ok(old) = postcard::from_bytes::<LegacyV2Message>(&raw) {
            if old.sender_id == 0 {
                let upgraded = EncryptedChatMessage {
                    id: old.id,
                    channel_id: old.channel_id,
                    sender_id: 0,
                    sender_name: old.sender_name,
                    sender_color: old.sender_color,
                    timestamp_unix_ms: old.timestamp_unix_ms,
                    edited_at_ms: old.edited_at_ms,
                    pinned: old.pinned,
                    payload: MessageBody::SystemNotice(old.body),
                    reactions: old.reactions,
                };
                msgs.insert(key, postcard::to_allocvec(&upgraded).unwrap().as_slice())
                    .map_err(|e| e.to_string())?;
            } else {
                msgs.remove(key).map_err(|e| e.to_string())?;
            }
        } else {
            msgs.remove(key).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn seed_default_workspace(write_txn: &WriteTransaction) -> Result<(), String> {
    let guild = GuildInfo {
        id: 1,
        name: "CesCord HQ".into(),
        motto: "100% Pure Rust • True E2EE Hybrid Classical + Post-Quantum Chat & Voice".into(),
        badge_text: "CC".into(),
    };
    let seed_channels = [
        ChannelInfo {
            id: 1,
            guild_id: 1,
            category: "INFORMATION".into(),
            name: "welcome-rules".into(),
            kind: ChannelKind::WarungTeks,
            topic: "Info keamanan True E2EE (ML-KEM-768 + X25519 + ML-DSA-65 + Ed25519) & pintasan".into(),
            dm_participants: None,
        },
        ChannelInfo {
            id: 2,
            guild_id: 1,
            category: "TEXT CHANNELS".into(),
            name: "general".into(),
            kind: ChannelKind::WarungTeks,
            topic: "Ngobrol E2EE cepat bebas browser".into(),
            dm_participants: None,
        },
        ChannelInfo {
            id: 3,
            guild_id: 1,
            category: "TEXT CHANNELS".into(),
            name: "memes-and-media".into(),
            kind: ChannelKind::WarungTeks,
            topic: "Drag & drop file terenkripsi E2EE + integritas BLAKE3".into(),
            dm_participants: None,
        },
        ChannelInfo {
            id: 4,
            guild_id: 1,
            category: "TEXT CHANNELS".into(),
            name: "quantum-lab".into(),
            kind: ChannelKind::WarungTeks,
            topic: "Diskusi kriptografi PQC, Dual TOFU, & rotasi epoch".into(),
            dm_participants: None,
        },
        ChannelInfo {
            id: 5,
            guild_id: 1,
            category: "VOICE CHANNELS".into(),
            name: "Lounge".into(),
            kind: ChannelKind::WarungSuara,
            topic: "Voice E2EE low-latency 24 kHz IMA-ADPCM".into(),
            dm_participants: None,
        },
        ChannelInfo {
            id: 6,
            guild_id: 1,
            category: "VOICE CHANNELS".into(),
            name: "Gaming Room".into(),
            kind: ChannelKind::WarungSuara,
            topic: "Mabar + Soundboard terenkripsi".into(),
            dm_participants: None,
        },
    ];

    let m1 = EncryptedChatMessage {
        id: 1,
        channel_id: 1,
        sender_id: 0,
        sender_name: "CesCord System".into(),
        sender_color: [245, 183, 49],
        timestamp_unix_ms: now_unix_ms(),
        edited_at_ms: None,
        pinned: true,
        payload: MessageBody::SystemNotice(
            "**Selamat datang di CesCord v0.2 (True E2EE)!** Setiap pesan teks, lampiran, dan suara voice dienkripsi **end-to-end** antar anggota channel memakai **Channel Epoch Key** yang dibungkus lewat `X25519 + ML-KEM-768` dan diverifikasi `Ed25519 + ML-DSA-65`."
                .into(),
        ),
        reactions: vec![ReactionCount {
            kind: ReactionKind::Kwek,
            users: vec![],
        }],
    };
    let m2 = EncryptedChatMessage {
        id: 2,
        channel_id: 2,
        sender_id: 0,
        sender_name: "CesCord System".into(),
        sender_color: [61, 214, 208],
        timestamp_unix_ms: now_unix_ms(),
        edited_at_ms: None,
        pinned: false,
        payload: MessageBody::SystemNotice(
            "Tips: Tekan `Ctrl+K` untuk Quick Switcher, `Shift+Enter` untuk baris baru, `Panah Atas` untuk edit pesan terakhir, atau drag-and-drop file ke jendela ini."
                .into(),
        ),
        reactions: Vec::new(),
    };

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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::ReadableDatabase;

    #[test]
    fn migrates_legacy_v2_redb_atomically_to_v3() {
        let dir = std::env::temp_dir().join(format!("cescord_mig_test_{}", now_unix_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_v2.redb");
        let db = Database::create(&db_path).unwrap();

        // Populate legacy v2 tables without schema_version
        {
            let wtx = db.begin_write().unwrap();
            let g = GuildInfo {
                id: 1,
                name: "Legacy Guild".into(),
                motto: "old".into(),
                badge_text: "LG".into(),
            };
            wtx.open_table(GUILDS_TABLE)
                .unwrap()
                .insert(1, postcard::to_allocvec(&g).unwrap().as_slice())
                .unwrap();

            #[derive(serde::Serialize)]
            struct WriteV2Msg {
                id: MessageId,
                channel_id: ChannelId,
                sender_id: UserId,
                sender_name: String,
                sender_color: [u8; 3],
                timestamp_unix_ms: u64,
                edited_at_ms: Option<u64>,
                pinned: bool,
                body: String,
                reply_to: Option<MessageId>,
                attachment: Option<AttachmentMeta>,
                reactions: Vec<ReactionCount>,
            }

            let mut mt = wtx.open_table(MESSAGES_TABLE).unwrap();
            let sys_msg = WriteV2Msg {
                id: 1,
                channel_id: 1,
                sender_id: 0,
                sender_name: "System".into(),
                sender_color: [1, 2, 3],
                timestamp_unix_ms: 100,
                edited_at_ms: None,
                pinned: false,
                body: "welcome legacy".into(),
                reply_to: None,
                attachment: None,
                reactions: vec![],
            };
            let user_msg = WriteV2Msg {
                id: 2,
                channel_id: 1,
                sender_id: 5,
                sender_name: "Bob".into(),
                sender_color: [4, 5, 6],
                timestamp_unix_ms: 101,
                edited_at_ms: None,
                pinned: false,
                body: "unencrypted legacy user msg".into(),
                reply_to: None,
                attachment: None,
                reactions: vec![],
            };
            mt.insert((1, 1), postcard::to_allocvec(&sys_msg).unwrap().as_slice())
                .unwrap();
            mt.insert((1, 2), postcard::to_allocvec(&user_msg).unwrap().as_slice())
                .unwrap();
            drop(mt);
            wtx.commit().unwrap();
        }

        ensure_migrated_and_seeded(&db, "Migrated").unwrap();

        let rtx = db.begin_read().unwrap();
        let meta = rtx.open_table(META_TABLE).unwrap();
        let ver_g = meta.get("schema_version").unwrap().unwrap();
        assert_eq!(
            u32::from_le_bytes(ver_g.value()[..4].try_into().unwrap()),
            SCHEMA_VERSION_CURRENT
        );
        let msgs = rtx.open_table(MESSAGES_TABLE).unwrap();
        let upgraded_sys: EncryptedChatMessage =
            postcard::from_bytes(msgs.get((1, 1)).unwrap().unwrap().value()).unwrap();
        assert!(matches!(upgraded_sys.payload, MessageBody::SystemNotice(_)));
        assert!(msgs.get((1, 2)).unwrap().is_none());

        drop(rtx);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

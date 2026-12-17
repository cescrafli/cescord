use crate::storage::schema::{
    ATTACHMENTS_TABLE, BANNED_USERS_TABLE, BLOB_CHANNELS_TABLE, BLOB_REFS_TABLE,
    CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE, DM_PAIRS_TABLE, GUILDS_TABLE,
    MESSAGES_TABLE, META_TABLE, MSG_BLOBS_TABLE, SCHEMA_VERSION_CURRENT, SESSIONS_TABLE,
    USER_BUNDLES_TABLE, USERNAMES_TABLE, USERS_TABLE, encode_row, generate_invite_code,
    now_unix_ms,
};
use cescord_proto::{
    AttachmentMeta, ChannelId, ChannelInfo, ChannelKind, EncryptedChatMessage, EpochId,
    GroupEpochProposal, GuildInfo, MessageBody, MessageId, PublicIdentityKeys, ReactionCount,
    ReactionKind, SignedGroupEpoch, UserId, UserPublicBundle, WrappedMemberKey,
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

#[allow(dead_code)]
#[derive(Deserialize)]
struct LegacyV4ChatPayload {
    epoch: EpochId,
    sender_seq: u64,
    ciphertext: Vec<u8>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
enum LegacyV4MessageBody {
    SystemNotice(String),
    E2ee(LegacyV4ChatPayload),
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct LegacyV4Message {
    id: MessageId,
    channel_id: ChannelId,
    sender_id: UserId,
    sender_name: String,
    sender_color: [u8; 3],
    timestamp_unix_ms: u64,
    edited_at_ms: Option<u64>,
    pinned: bool,
    payload: LegacyV4MessageBody,
    reactions: Vec<ReactionCount>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct LegacyV5ChatPayload {
    epoch: EpochId,
    sender_instance_id: u64,
    sender_seq: u64,
    ciphertext: Vec<u8>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
enum LegacyV5MessageBody {
    SystemNotice(String),
    E2ee(LegacyV5ChatPayload),
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct LegacyV5Message {
    id: MessageId,
    channel_id: ChannelId,
    sender_id: UserId,
    sender_name: String,
    sender_color: [u8; 3],
    timestamp_unix_ms: u64,
    edited_at_ms: Option<u64>,
    pinned: bool,
    payload: LegacyV5MessageBody,
    reactions: Vec<ReactionCount>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct LegacyV7ChatPayload {
    epoch: EpochId,
    sender_instance_id: u64,
    sender_seq: u64,
    ciphertext: Vec<u8>,
    ed25519_sig: Vec<u8>,
    mldsa65_sig: Vec<u8>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
enum LegacyV7MessageBody {
    E2ee(LegacyV7ChatPayload),
    SystemNotice(String),
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct LegacyV7Message {
    id: MessageId,
    channel_id: ChannelId,
    sender_id: UserId,
    sender_name: String,
    sender_color: [u8; 3],
    timestamp_unix_ms: u64,
    edited_at_ms: Option<u64>,
    pinned: bool,
    payload: LegacyV7MessageBody,
    reactions: Vec<ReactionCount>,
}

#[derive(Deserialize)]
struct LegacyV7UserBundle {
    user_id: UserId,
    key_version: u64,
    keys: PublicIdentityKeys,
}

#[derive(Deserialize)]
struct LegacyV7WrappedMemberKey {
    recipient_id: UserId,
    recipient_fp: [u8; 32],
    sender_x25519_epk: [u8; 32],
    mlkem768_ct: Vec<u8>,
    wrapped_epoch_secret: Vec<u8>,
}

#[derive(Deserialize)]
struct LegacyV7GroupEpochProposal {
    channel_id: ChannelId,
    expected_prev_epoch: EpochId,
    prev_epoch_hash: [u8; 32],
    new_epoch: EpochId,
    proposer_id: UserId,
    proposer_fp: [u8; 32],
    roster_hash: [u8; 32],
    envelopes: Vec<LegacyV7WrappedMemberKey>,
    ed25519_sig: Vec<u8>,
    mldsa65_sig: Vec<u8>,
}

#[derive(Deserialize)]
struct LegacyV7SignedGroupEpoch {
    proposal: LegacyV7GroupEpochProposal,
    confirmed_at_ms: u64,
}

/// Runs transactional `redb` schema setup and automatic `v2..=v7 -> v8` migrations, then seeds defaults.
pub fn ensure_migrated_and_seeded(db: &Database, _server_name: &str) -> Result<(), String> {
    let write_txn = db.begin_write().map_err(|e| e.to_string())?;
    let mut needs_seed = false;

    {
        let mut meta = write_txn
            .open_table(META_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(USERNAMES_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(USER_BUNDLES_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(BANNED_USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(SESSIONS_TABLE)
            .map_err(|e| e.to_string())?;
        let guilds = write_txn
            .open_table(GUILDS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(CHANNELS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(DM_PAIRS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(MESSAGES_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(MSG_BLOBS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(ATTACHMENTS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(BLOB_CHANNELS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(BLOB_REFS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(CHANNEL_EPOCHS_TABLE)
            .map_err(|e| e.to_string())?;
        let _ = write_txn
            .open_table(CHANNEL_ACTIVE_EPOCH_TABLE)
            .map_err(|e| e.to_string())?;

        let stored_version = meta
            .get("schema_version")
            .map_err(|e| e.to_string())?
            .map(|g| {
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
                let code = generate_invite_code()?;
                meta.insert("invite_code", code.as_bytes())
                    .map_err(|e| e.to_string())?;
                meta.insert(
                    "schema_version",
                    SCHEMA_VERSION_CURRENT.to_le_bytes().as_slice(),
                )
                .map_err(|e| e.to_string())?;
                needs_seed = true;
            }
            None | Some(2) | Some(3) | Some(4) | Some(5) | Some(6) | Some(7) => {
                let from_ver = stored_version.unwrap_or(2);
                drop(meta);
                migrate_to_v8(&write_txn, from_ver)?;
                let mut meta2 = write_txn
                    .open_table(META_TABLE)
                    .map_err(|e| e.to_string())?;
                if meta2
                    .get("invite_code")
                    .map_err(|e| e.to_string())?
                    .is_none()
                {
                    let code = generate_invite_code()?;
                    meta2
                        .insert("invite_code", code.as_bytes())
                        .map_err(|e| e.to_string())?;
                }
                meta2
                    .insert(
                        "schema_version",
                        SCHEMA_VERSION_CURRENT.to_le_bytes().as_slice(),
                    )
                    .map_err(|e| e.to_string())?;
            }
            Some(v) if v == SCHEMA_VERSION_CURRENT => {
                if meta
                    .get("invite_code")
                    .map_err(|e| e.to_string())?
                    .is_none()
                {
                    let code = generate_invite_code()?;
                    meta.insert("invite_code", code.as_bytes())
                        .map_err(|e| e.to_string())?;
                }
            }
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

fn clear_table<K: redb::Key + 'static>(
    write_txn: &WriteTransaction,
    def: redb::TableDefinition<K, &[u8]>,
) -> Result<(), String>
where
    for<'a> K::SelfType<'a>: Ord,
{
    let mut tbl = write_txn.open_table(def).map_err(|e| e.to_string())?;
    let keys: Vec<Vec<u8>> = tbl
        .iter()
        .map_err(|e| e.to_string())?
        .filter_map(|r| {
            r.ok()
                .map(|(k, _)| K::as_bytes(&k.value()).as_ref().to_vec())
        })
        .collect();
    for raw_k in keys {
        let k = K::from_bytes(&raw_k);
        let _ = tbl.remove(k);
    }
    Ok(())
}

fn migrate_to_v8(write_txn: &WriteTransaction, from_ver: u32) -> Result<(), String> {
    // Preserve accounts, roles, bans, sessions, guilds, channels, and SystemNotice rows across v2..=v7 -> v8.
    // Upgrade v6/v7 `UserPublicBundle` and hash-chained `SignedGroupEpoch` (tagged with recipient_prekey_id = 0)
    // while clearing incompatible pre-v8 E2EE message formats cleanly.
    let mut msgs = write_txn
        .open_table(MESSAGES_TABLE)
        .map_err(|e| e.to_string())?;
    let rows: Vec<((u64, u64), Vec<u8>)> = msgs
        .iter()
        .map_err(|e| e.to_string())?
        .filter_map(|res| res.ok().map(|(k, v)| (k.value(), v.value().to_vec())))
        .collect();

    for (key, raw) in rows {
        let kept_notice = if from_ver <= 2 {
            postcard::from_bytes::<LegacyV2Message>(&raw)
                .ok()
                .filter(|m| m.sender_id == 0)
                .map(|m| {
                    (
                        m.id,
                        m.channel_id,
                        m.sender_id,
                        m.sender_name,
                        m.sender_color,
                        m.timestamp_unix_ms,
                        m.edited_at_ms,
                        m.pinned,
                        m.body,
                        m.reactions,
                    )
                })
        } else if from_ver <= 4 {
            postcard::from_bytes::<LegacyV4Message>(&raw)
                .ok()
                .and_then(|m| match m.payload {
                    LegacyV4MessageBody::SystemNotice(txt) => Some((
                        m.id,
                        m.channel_id,
                        m.sender_id,
                        m.sender_name,
                        m.sender_color,
                        m.timestamp_unix_ms,
                        m.edited_at_ms,
                        m.pinned,
                        txt,
                        m.reactions,
                    )),
                    LegacyV4MessageBody::E2ee(_) => None,
                })
        } else if from_ver == 5 {
            postcard::from_bytes::<LegacyV5Message>(&raw)
                .ok()
                .and_then(|m| match m.payload {
                    LegacyV5MessageBody::SystemNotice(txt) => Some((
                        m.id,
                        m.channel_id,
                        m.sender_id,
                        m.sender_name,
                        m.sender_color,
                        m.timestamp_unix_ms,
                        m.edited_at_ms,
                        m.pinned,
                        txt,
                        m.reactions,
                    )),
                    LegacyV5MessageBody::E2ee(_) => None,
                })
        } else {
            postcard::from_bytes::<LegacyV7Message>(&raw)
                .ok()
                .and_then(|m| match m.payload {
                    LegacyV7MessageBody::SystemNotice(txt) => Some((
                        m.id,
                        m.channel_id,
                        m.sender_id,
                        m.sender_name,
                        m.sender_color,
                        m.timestamp_unix_ms,
                        m.edited_at_ms,
                        m.pinned,
                        txt,
                        m.reactions,
                    )),
                    LegacyV7MessageBody::E2ee(_) => None,
                })
        };

        if let Some((
            id,
            channel_id,
            sender_id,
            sender_name,
            sender_color,
            timestamp_unix_ms,
            edited_at_ms,
            pinned,
            text,
            reactions,
        )) = kept_notice
        {
            let upgraded = EncryptedChatMessage {
                id,
                channel_id,
                sender_id,
                sender_name,
                sender_color,
                timestamp_unix_ms,
                edited_at_ms,
                pinned,
                payload: MessageBody::SystemNotice(text),
                reactions,
            };
            let bytes = encode_row(&upgraded)?;
            msgs.insert(key, bytes.as_slice())
                .map_err(|e| e.to_string())?;
        } else {
            msgs.remove(key).map_err(|e| e.to_string())?;
        }
    }
    drop(msgs);

    // Upgrade legacy USER_BUNDLES_TABLE rows (which omitted Option<SignedPrekeyBundle>) into v8 layout.
    if from_ver <= 7 {
        let mut bundles = write_txn
            .open_table(USER_BUNDLES_TABLE)
            .map_err(|e| e.to_string())?;
        let brows: Vec<(u64, Vec<u8>)> = bundles
            .iter()
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok().map(|(k, v)| (k.value(), v.value().to_vec())))
            .collect();
        for (uid, raw) in brows {
            if let Ok(old) = postcard::from_bytes::<LegacyV7UserBundle>(&raw) {
                let upgraded = UserPublicBundle {
                    user_id: old.user_id,
                    key_version: old.key_version,
                    keys: old.keys,
                    signed_prekey: None,
                };
                bundles
                    .insert(uid, encode_row(&upgraded)?.as_slice())
                    .map_err(|e| e.to_string())?;
            }
        }
    }

    if from_ver <= 5 {
        clear_table(write_txn, CHANNEL_EPOCHS_TABLE)?;
        let mut active_tbl = write_txn
            .open_table(CHANNEL_ACTIVE_EPOCH_TABLE)
            .map_err(|e| e.to_string())?;
        let a_keys: Vec<u64> = active_tbl
            .iter()
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok().map(|(k, _)| k.value()))
            .collect();
        for k in a_keys {
            active_tbl.remove(k).map_err(|e| e.to_string())?;
        }
    } else if from_ver <= 7 {
        let mut epochs_tbl = write_txn
            .open_table(CHANNEL_EPOCHS_TABLE)
            .map_err(|e| e.to_string())?;
        let erows: Vec<((u64, u64), Vec<u8>)> = epochs_tbl
            .iter()
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok().map(|(k, v)| (k.value(), v.value().to_vec())))
            .collect();
        for (k, raw) in erows {
            if let Ok(old) = postcard::from_bytes::<LegacyV7SignedGroupEpoch>(&raw) {
                let upgraded = SignedGroupEpoch {
                    confirmed_at_ms: old.confirmed_at_ms,
                    proposal: GroupEpochProposal {
                        channel_id: old.proposal.channel_id,
                        expected_prev_epoch: old.proposal.expected_prev_epoch,
                        prev_epoch_hash: old.proposal.prev_epoch_hash,
                        new_epoch: old.proposal.new_epoch,
                        proposer_id: old.proposal.proposer_id,
                        proposer_fp: old.proposal.proposer_fp,
                        roster_hash: old.proposal.roster_hash,
                        envelopes: old
                            .proposal
                            .envelopes
                            .into_iter()
                            .map(|e| WrappedMemberKey {
                                recipient_id: e.recipient_id,
                                recipient_fp: e.recipient_fp,
                                recipient_prekey_id: 0,
                                sender_x25519_epk: e.sender_x25519_epk,
                                mlkem768_ct: e.mlkem768_ct,
                                wrapped_epoch_secret: e.wrapped_epoch_secret,
                            })
                            .collect(),
                        ed25519_sig: old.proposal.ed25519_sig,
                        mldsa65_sig: old.proposal.mldsa65_sig,
                    },
                };
                epochs_tbl
                    .insert(k, encode_row(&upgraded)?.as_slice())
                    .map_err(|e| e.to_string())?;
            }
        }
    }
    clear_table(write_txn, MSG_BLOBS_TABLE)?;
    clear_table(write_txn, ATTACHMENTS_TABLE)?;
    {
        let mut bch = write_txn
            .open_table(BLOB_CHANNELS_TABLE)
            .map_err(|e| e.to_string())?;
        let bch_keys: Vec<([u8; 32], u64)> = bch
            .iter()
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok().map(|(k, _)| (*k.value().0, k.value().1)))
            .collect();
        for (h, cid) in bch_keys {
            let _ = bch.remove((&h, cid));
        }
    }
    {
        let mut brefs = write_txn
            .open_table(BLOB_REFS_TABLE)
            .map_err(|e| e.to_string())?;
        let ref_keys: Vec<([u8; 32], u64, u64)> = brefs
            .iter()
            .map_err(|e| e.to_string())?
            .filter_map(|r| {
                r.ok()
                    .map(|(k, _)| (*k.value().0, k.value().1, k.value().2))
            })
            .collect();
        for (h, cid, mid) in ref_keys {
            let _ = brefs.remove((&h, cid, mid));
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
            topic: "Info keamanan True E2EE (Hash-Chained Epochs, Hybrid PQC, Dual TOFU)".into(),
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
            topic: "Drag & drop file terenkripsi E2EE terikat channel + BLAKE3".into(),
            dm_participants: None,
        },
        ChannelInfo {
            id: 4,
            guild_id: 1,
            category: "TEXT CHANNELS".into(),
            name: "quantum-lab".into(),
            kind: ChannelKind::WarungTeks,
            topic: "Diskusi kriptografi PQC, Safety Numbers, & rotasi epoch".into(),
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
            "**Selamat datang di CesCord (True E2EE v8)!** Setiap pesan, ringkasan balasan, file terikat channel, dan suara dienkripsi **end-to-end** sekaligus ditandatangani per pengirim dengan pemisahan konteks New/Edit/Revisi, SignedPrekey rotasi (`X25519 + ML-KEM-768`), & symmetric sender ratchet di atas `ChannelEpochKey` berantai hash (`Ed25519 + ML-DSA-65`)."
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
            "Tips: Tekan `Ctrl+K` untuk Quick Switcher, `Shift+Enter` untuk baris baru, `Panah Atas` untuk edit pesan terakhir, atau verifikasi **Safety Number** di profil teman."
                .into(),
        ),
        reactions: Vec::new(),
    };

    let mut guilds = write_txn
        .open_table(GUILDS_TABLE)
        .map_err(|e| e.to_string())?;
    guilds
        .insert(1, encode_row(&guild)?.as_slice())
        .map_err(|e| e.to_string())?;
    let mut channels = write_txn
        .open_table(CHANNELS_TABLE)
        .map_err(|e| e.to_string())?;
    for ch in &seed_channels {
        channels
            .insert(ch.id, encode_row(ch)?.as_slice())
            .map_err(|e| e.to_string())?;
    }
    let mut msgs = write_txn
        .open_table(MESSAGES_TABLE)
        .map_err(|e| e.to_string())?;
    msgs.insert((1, 1), encode_row(&m1)?.as_slice())
        .map_err(|e| e.to_string())?;
    msgs.insert((2, 2), encode_row(&m2)?.as_slice())
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::ReadableDatabase;

    #[test]
    fn migrates_legacy_v2_and_v4_redb_atomically_to_v8() {
        let dir = std::env::temp_dir().join(format!("cescord_mig_v8_{}", now_unix_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_v2.redb");
        let db = Database::create(&db_path).unwrap();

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
            mt.insert((1, 1), postcard::to_allocvec(&sys_msg).unwrap().as_slice())
                .unwrap();

            let user_msg = WriteV2Msg {
                id: 2,
                channel_id: 1,
                sender_id: 5,
                sender_name: "Alice".into(),
                sender_color: [9, 9, 9],
                timestamp_unix_ms: 200,
                edited_at_ms: None,
                pinned: false,
                body: "plaintext legacy".into(),
                reply_to: None,
                attachment: None,
                reactions: vec![],
            };
            mt.insert((1, 2), postcard::to_allocvec(&user_msg).unwrap().as_slice())
                .unwrap();
            drop(mt);
            wtx.commit().unwrap();
        }

        ensure_migrated_and_seeded(&db, "Legacy").unwrap();
        {
            let rtx = db.begin_read().unwrap();
            let mt = rtx.open_table(MESSAGES_TABLE).unwrap();
            assert!(mt.get((1, 1)).unwrap().is_some());
            assert!(mt.get((1, 2)).unwrap().is_none());
        }
        drop(db);

        // Explicit v4 -> v6 schema upgrade: SystemNotice preserved, unsigned v4 E2EE row cleared.
        #[derive(serde::Serialize)]
        struct WriteV4Payload {
            epoch: u64,
            sender_seq: u64,
            ciphertext: Vec<u8>,
        }
        #[derive(serde::Serialize)]
        enum WriteV4Body {
            SystemNotice(String),
            E2ee(WriteV4Payload),
        }
        #[derive(serde::Serialize)]
        struct WriteV4Msg {
            id: MessageId,
            channel_id: ChannelId,
            sender_id: UserId,
            sender_name: String,
            sender_color: [u8; 3],
            timestamp_unix_ms: u64,
            edited_at_ms: Option<u64>,
            pinned: bool,
            payload: WriteV4Body,
            reactions: Vec<ReactionCount>,
        }

        let db_v4_path = dir.join("test_v4.redb");
        let db4 = Database::create(&db_v4_path).unwrap();
        {
            let wtx = db4.begin_write().unwrap();
            wtx.open_table(META_TABLE)
                .unwrap()
                .insert("schema_version", 4u32.to_le_bytes().as_slice())
                .unwrap();
            wtx.open_table(GUILDS_TABLE)
                .unwrap()
                .insert(
                    1,
                    postcard::to_allocvec(&GuildInfo {
                        id: 1,
                        name: "V4 Guild".into(),
                        motto: "v4".into(),
                        badge_text: "V4".into(),
                    })
                    .unwrap()
                    .as_slice(),
                )
                .unwrap();
            let mut mt = wtx.open_table(MESSAGES_TABLE).unwrap();
            mt.insert(
                (1, 1),
                postcard::to_allocvec(&WriteV4Msg {
                    id: 1,
                    channel_id: 1,
                    sender_id: 0,
                    sender_name: "System".into(),
                    sender_color: [1, 2, 3],
                    timestamp_unix_ms: 100,
                    edited_at_ms: None,
                    pinned: false,
                    payload: WriteV4Body::SystemNotice("v4 notice kept".into()),
                    reactions: vec![],
                })
                .unwrap()
                .as_slice(),
            )
            .unwrap();
            mt.insert(
                (1, 2),
                postcard::to_allocvec(&WriteV4Msg {
                    id: 2,
                    channel_id: 1,
                    sender_id: 7,
                    sender_name: "Bob".into(),
                    sender_color: [9, 9, 9],
                    timestamp_unix_ms: 200,
                    edited_at_ms: None,
                    pinned: false,
                    payload: WriteV4Body::E2ee(WriteV4Payload {
                        epoch: 1,
                        sender_seq: 4,
                        ciphertext: vec![1, 2, 3],
                    }),
                    reactions: vec![],
                })
                .unwrap()
                .as_slice(),
            )
            .unwrap();
            drop(mt);
            wtx.commit().unwrap();
        }
        ensure_migrated_and_seeded(&db4, "V4").unwrap();
        let rtx4 = db4.begin_read().unwrap();
        let mt4 = rtx4.open_table(MESSAGES_TABLE).unwrap();
        assert!(mt4.get((1, 1)).unwrap().is_some());
        assert!(mt4.get((1, 2)).unwrap().is_none());
        let meta4 = rtx4.open_table(META_TABLE).unwrap();
        let ver4 = meta4.get("schema_version").unwrap().unwrap();
        let mut ver_arr = [0u8; 4];
        ver_arr.copy_from_slice(&ver4.value()[..4]);
        assert_eq!(u32::from_le_bytes(ver_arr), SCHEMA_VERSION_CURRENT);
        drop(rtx4);
        drop(db4);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

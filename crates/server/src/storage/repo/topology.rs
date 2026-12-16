use crate::storage::schema::{
    BLOB_CHANNELS_TABLE, BLOB_REFS_TABLE, CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE,
    CHANNELS_TABLE, DM_PAIRS_TABLE, GUILDS_TABLE, MESSAGES_TABLE, MSG_BLOBS_TABLE, USERS_TABLE,
    alloc_id, encode_row,
};
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, GuildId, GuildInfo, MAX_NAME_LEN, MAX_TOPIC_LEN, UserId,
};
use redb::{Database, ReadableDatabase, ReadableTable};

pub struct TopologyRepo<'a> {
    pub(crate) db: &'a Database,
}

impl<'a> TopologyRepo<'a> {
    pub fn create_guild(&self, name: &str, motto: &str) -> Result<GuildInfo, String> {
        let clean_name: String = name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_NAME_LEN)
            .collect();
        if clean_name.chars().count() < 2 {
            return Err("Nama server minimal 2 karakter.".into());
        }
        let clean_motto: String = motto
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_TOPIC_LEN)
            .collect();
        let badge_text: String = clean_name
            .split_whitespace()
            .filter_map(|w| w.chars().next())
            .take(2)
            .collect::<String>()
            .to_uppercase();
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let id = alloc_id(&write_txn, "next_guild_id")?;
        let guild = GuildInfo {
            id,
            name: clean_name,
            motto: if clean_motto.is_empty() {
                "Server lokal cepat & terenkripsi E2EE PQC".into()
            } else {
                clean_motto
            },
            badge_text: if badge_text.is_empty() {
                "CC".into()
            } else {
                badge_text
            },
        };
        let encoded = encode_row(&guild)?;
        {
            let mut guilds = write_txn
                .open_table(GUILDS_TABLE)
                .map_err(|e| e.to_string())?;
            guilds
                .insert(id, encoded.as_slice())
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
                .take(MAX_NAME_LEN)
                .collect()
        } else {
            name.trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_NAME_LEN)
                .collect()
        };
        if clean.chars().count() < 2 {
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
                trimmed
                    .to_uppercase()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(MAX_NAME_LEN)
                    .collect()
            }
        };

        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let guilds = write_txn
                .open_table(GUILDS_TABLE)
                .map_err(|e| e.to_string())?;
            if guilds.get(guild_id).map_err(|e| e.to_string())?.is_none() {
                return Err("Server tidak ditemukan.".into());
            }
        }
        let id = alloc_id(&write_txn, "next_channel_id")?;
        let ch = ChannelInfo {
            id,
            guild_id,
            category: clean_cat,
            name: clean,
            kind,
            topic: topic
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_TOPIC_LEN)
                .collect(),
            dm_participants: None,
        };
        let encoded = encode_row(&ch)?;
        {
            let mut channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            channels
                .insert(id, encoded.as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(ch)
    }

    pub fn open_or_create_dm(
        &self,
        user_a: UserId,
        user_b: UserId,
    ) -> Result<(ChannelInfo, bool), String> {
        if user_a == user_b {
            return Err("Tidak bisa membuka DM ke diri sendiri.".into());
        }
        let pair = (user_a.min(user_b), user_a.max(user_b));
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let existing_id = {
            let users = write_txn
                .open_table(USERS_TABLE)
                .map_err(|e| e.to_string())?;
            if users.get(user_b).map_err(|e| e.to_string())?.is_none() {
                return Err("Pengguna tujuan tidak ditemukan.".into());
            }
            let pairs = write_txn
                .open_table(DM_PAIRS_TABLE)
                .map_err(|e| e.to_string())?;
            pairs
                .get(pair)
                .map_err(|e| e.to_string())?
                .map(|g| g.value())
        };

        let (ch, newly_created) = if let Some(cid) = existing_id {
            let channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(cid)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel DM hilang.".to_string())?;
            (
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?,
                false,
            )
        } else {
            let cid = alloc_id(&write_txn, "next_channel_id")?;
            let ch = ChannelInfo {
                id: cid,
                guild_id: 0,
                category: "DIRECT MESSAGES".into(),
                name: format!("dm-{}-{}", pair.0, pair.1),
                kind: ChannelKind::DirectMessage,
                topic: "Percakapan Pribadi True E2EE Hybrid PQC".into(),
                dm_participants: Some(pair),
            };
            let encoded = encode_row(&ch)?;
            {
                let mut pairs = write_txn
                    .open_table(DM_PAIRS_TABLE)
                    .map_err(|e| e.to_string())?;
                pairs.insert(pair, cid).map_err(|e| e.to_string())?;
                let mut channels = write_txn
                    .open_table(CHANNELS_TABLE)
                    .map_err(|e| e.to_string())?;
                channels
                    .insert(cid, encoded.as_slice())
                    .map_err(|e| e.to_string())?;
            }
            (ch, true)
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((ch, newly_created))
    }

    /// Cascades deletion of channel metadata, messages, blob references, and epoch chain,
    /// returning candidate blob hashes so the caller can unlink unreferenced `.bin` files.
    pub fn delete_channel(&self, channel_id: ChannelId) -> Result<Vec<[u8; 32]>, String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let mut freed_blobs = Vec::new();
        {
            let mut channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let Some(raw) = channels.get(channel_id).map_err(|e| e.to_string())? else {
                return Err("Channel tidak ditemukan.".into());
            };
            let ch: ChannelInfo = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            if ch.kind == ChannelKind::DirectMessage {
                return Err("Channel DM tidak dapat dihapus melalui perintah ini.".into());
            }
            channels.remove(channel_id).map_err(|e| e.to_string())?;

            let mut msgs = write_txn
                .open_table(MESSAGES_TABLE)
                .map_err(|e| e.to_string())?;
            let msg_keys: Vec<(u64, u64)> = msgs
                .range((channel_id, 0)..=(channel_id, u64::MAX))
                .map_err(|e| e.to_string())?
                .filter_map(|e| e.ok().map(|(k, _)| k.value()))
                .collect();
            for k in msg_keys {
                let _ = msgs.remove(k);
            }

            let mut mblobs = write_txn
                .open_table(MSG_BLOBS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut brefs = write_txn
                .open_table(BLOB_REFS_TABLE)
                .map_err(|e| e.to_string())?;
            type MsgBlobRow = ((u64, u64), Vec<[u8; 32]>);
            let mb_rows: Vec<MsgBlobRow> = mblobs
                .range((channel_id, 0)..=(channel_id, u64::MAX))
                .map_err(|e| e.to_string())?
                .filter_map(|e| {
                    let (k, v) = e.ok()?;
                    let list: Vec<[u8; 32]> = postcard::from_bytes(v.value()).ok()?;
                    Some((k.value(), list))
                })
                .collect();
            for ((cid, mid), list) in mb_rows {
                let _ = mblobs.remove((cid, mid));
                for h in list {
                    let _ = brefs.remove((&h, cid, mid));
                    if !freed_blobs.contains(&h) {
                        freed_blobs.push(h);
                    }
                }
            }

            let mut bch = write_txn
                .open_table(BLOB_CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let bch_hashes: Vec<[u8; 32]> = bch
                .iter()
                .map_err(|e| e.to_string())?
                .filter_map(|e| {
                    let (k, _) = e.ok()?;
                    let (h, cid) = k.value();
                    (cid == channel_id).then_some(*h)
                })
                .collect();
            for h in bch_hashes {
                let _ = bch.remove((&h, channel_id));
                if !freed_blobs.contains(&h) {
                    freed_blobs.push(h);
                }
            }

            let mut ep_tbl = write_txn
                .open_table(CHANNEL_EPOCHS_TABLE)
                .map_err(|e| e.to_string())?;
            let ep_keys: Vec<(u64, u64)> = ep_tbl
                .range((channel_id, 0)..=(channel_id, u64::MAX))
                .map_err(|e| e.to_string())?
                .filter_map(|e| e.ok().map(|(k, _)| k.value()))
                .collect();
            for k in ep_keys {
                let _ = ep_tbl.remove(k);
            }

            let mut act_tbl = write_txn
                .open_table(CHANNEL_ACTIVE_EPOCH_TABLE)
                .map_err(|e| e.to_string())?;
            let _ = act_tbl.remove(channel_id);
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(freed_blobs)
    }

    pub fn get_channel(&self, channel_id: ChannelId) -> Result<Option<ChannelInfo>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let channels = read_txn
            .open_table(CHANNELS_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(raw) = channels.get(channel_id).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let ch: ChannelInfo = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        Ok(Some(ch))
    }

    pub fn list_guilds(&self) -> Result<Vec<GuildInfo>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let guilds_tbl = read_txn
            .open_table(GUILDS_TABLE)
            .map_err(|e| e.to_string())?;
        let mut guilds = Vec::new();
        for entry in guilds_tbl.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            guilds.push(postcard::from_bytes(val.value()).map_err(|e| e.to_string())?);
        }
        Ok(guilds)
    }

    pub fn list_channels_for_user(&self, user_id: UserId) -> Result<Vec<ChannelInfo>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let channels_tbl = read_txn
            .open_table(CHANNELS_TABLE)
            .map_err(|e| e.to_string())?;
        let mut channels = Vec::new();
        for entry in channels_tbl.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let ch: ChannelInfo = postcard::from_bytes(val.value()).map_err(|e| e.to_string())?;
            if ch.allows_user(user_id) {
                channels.push(ch);
            }
        }
        Ok(channels)
    }
}

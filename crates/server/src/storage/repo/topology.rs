use crate::storage::StorageError;
use crate::storage::schema::{
    BANNED_USERS_TABLE, BLOB_CHANNELS_TABLE, BLOB_REFS_TABLE, CHANNEL_ACTIVE_EPOCH_TABLE,
    CHANNEL_BLOBS_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE, DM_PAIRS_TABLE, GUILDS_TABLE,
    MESSAGES_TABLE, MSG_BLOBS_TABLE, USERS_TABLE, alloc_id, encode_row,
};
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, GuildId, GuildInfo, MAX_MEMBERS_PER_EPOCH, MAX_NAME_LEN,
    MAX_SNAPSHOT_CHANNELS, MAX_SNAPSHOT_GUILDS, MAX_TOPIC_LEN, UserId,
};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata};
use std::collections::HashSet;

/// Leaves full 128-peer DM headroom (`512 - 128 = 384`) so active members can always DM each other.
pub const MAX_GUILD_CHANNELS: usize = MAX_SNAPSHOT_CHANNELS - MAX_MEMBERS_PER_EPOCH;

pub struct TopologyRepo<'a> {
    pub(crate) db: &'a Database,
}

impl<'a> TopologyRepo<'a> {
    pub fn create_guild(&self, name: &str, motto: &str) -> Result<GuildInfo, StorageError> {
        let clean_name: String = name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_NAME_LEN)
            .collect();
        if clean_name.chars().count() < 2 {
            return Err(StorageError::Validation(
                "Server name must be at least 2 characters.".into(),
            ));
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
        let write_txn = self.db.begin_write()?;
        {
            let guilds = write_txn.open_table(GUILDS_TABLE)?;
            if guilds.len()? >= MAX_SNAPSHOT_GUILDS as u64 {
                return Err(StorageError::QuotaExceeded(
                    "Maximum 64 server workspaces reached.".into(),
                ));
            }
        }
        let id = alloc_id(&write_txn, "next_guild_id")?;
        let guild = GuildInfo {
            id,
            name: clean_name,
            motto: if clean_motto.is_empty() {
                "Fast local E2EE PQC server".into()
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
            let mut guilds = write_txn.open_table(GUILDS_TABLE)?;
            guilds.insert(id, encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(guild)
    }

    pub fn create_channel(
        &self,
        guild_id: GuildId,
        category: &str,
        name: &str,
        kind: ChannelKind,
        topic: &str,
    ) -> Result<ChannelInfo, StorageError> {
        if kind == ChannelKind::DirectMessage {
            return Err(StorageError::Validation(
                "Use OpenDm for direct messages.".into(),
            ));
        }
        let clean: String = if kind == ChannelKind::Text {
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
            return Err(StorageError::Validation(
                "Channel name must be at least 2 characters.".into(),
            ));
        }
        let clean_cat: String = {
            let trimmed = category.trim();
            if trimmed.is_empty() {
                match kind {
                    ChannelKind::Text => "TEXT CHANNELS".into(),
                    ChannelKind::Voice => "VOICE CHANNELS".into(),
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

        let write_txn = self.db.begin_write()?;
        {
            let guilds = write_txn.open_table(GUILDS_TABLE)?;
            if guilds.get(guild_id)?.is_none() {
                return Err(StorageError::Validation("Server not found.".into()));
            }
            drop(guilds);
            let channels = write_txn.open_table(CHANNELS_TABLE)?;
            let mut non_dm_count = 0usize;
            for entry in channels.iter()? {
                let (_, val) = entry?;
                let ch: ChannelInfo = postcard::from_bytes(val.value())?;
                if ch.kind != ChannelKind::DirectMessage {
                    non_dm_count += 1;
                }
            }
            if non_dm_count >= MAX_GUILD_CHANNELS {
                return Err(StorageError::QuotaExceeded(
                    "Maximum 384 guild channels reached.".into(),
                ));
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
            let mut channels = write_txn.open_table(CHANNELS_TABLE)?;
            channels.insert(id, encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(ch)
    }

    pub fn open_or_create_dm(
        &self,
        user_a: UserId,
        user_b: UserId,
    ) -> Result<(ChannelInfo, bool), StorageError> {
        if user_a == user_b {
            return Err(StorageError::Validation(
                "Cannot open a direct message with yourself.".into(),
            ));
        }
        let pair = (user_a.min(user_b), user_a.max(user_b));
        let write_txn = self.db.begin_write()?;
        let existing_id = {
            let users = write_txn.open_table(USERS_TABLE)?;
            if users.get(user_a)?.is_none() {
                return Err(StorageError::Unauthorized("User account not found.".into()));
            }
            if users.get(user_b)?.is_none() {
                return Err(StorageError::Validation("Target user not found.".into()));
            }
            let banned = write_txn.open_table(BANNED_USERS_TABLE)?;
            if banned.get(user_a)?.is_some() {
                return Err(StorageError::Unauthorized(
                    "Your account has been kicked and banned from this server.".into(),
                ));
            }
            if banned.get(user_b)?.is_some() {
                return Err(StorageError::Validation(
                    "Cannot open a direct message with a banned user.".into(),
                ));
            }
            let pairs = write_txn.open_table(DM_PAIRS_TABLE)?;
            pairs.get(pair)?.map(|g| g.value())
        };

        let (ch, newly_created) = if let Some(cid) = existing_id {
            let channels = write_txn.open_table(CHANNELS_TABLE)?;
            let raw = channels.get(cid)?.ok_or_else(|| {
                StorageError::ChannelNotFound("Direct message channel missing.".into())
            })?;
            (postcard::from_bytes(raw.value())?, false)
        } else {
            {
                // Defense-in-depth for legacy migrated DBs: count guild + active-peer DMs for both users.
                let users = write_txn.open_table(USERS_TABLE)?;
                let banned = write_txn.open_table(BANNED_USERS_TABLE)?;
                let channels = write_txn.open_table(CHANNELS_TABLE)?;
                let mut count_a = 0usize;
                let mut count_b = 0usize;
                for entry in channels.iter()? {
                    let (_, val) = entry?;
                    let ch: ChannelInfo = postcard::from_bytes(val.value())?;
                    if ch.kind != ChannelKind::DirectMessage {
                        count_a += 1;
                        count_b += 1;
                    } else if let Some((p0, p1)) = ch.dm_participants {
                        if p0 == user_a || p1 == user_a {
                            let peer = if p0 == user_a { p1 } else { p0 };
                            if users.get(peer)?.is_some() && banned.get(peer)?.is_none() {
                                count_a += 1;
                            }
                        }
                        if p0 == user_b || p1 == user_b {
                            let peer = if p0 == user_b { p1 } else { p0 };
                            if users.get(peer)?.is_some() && banned.get(peer)?.is_none() {
                                count_b += 1;
                            }
                        }
                    }
                }
                if count_a >= MAX_SNAPSHOT_CHANNELS || count_b >= MAX_SNAPSHOT_CHANNELS {
                    return Err(StorageError::QuotaExceeded(
                        "Maximum active channel limit reached.".into(),
                    ));
                }
            }
            let cid = alloc_id(&write_txn, "next_channel_id")?;
            let ch = ChannelInfo {
                id: cid,
                guild_id: 0,
                category: "DIRECT MESSAGES".into(),
                name: format!("dm-{}-{}", pair.0, pair.1),
                kind: ChannelKind::DirectMessage,
                topic: "Private E2EE Hybrid PQC conversation".into(),
                dm_participants: Some(pair),
            };
            let encoded = encode_row(&ch)?;
            {
                let mut pairs = write_txn.open_table(DM_PAIRS_TABLE)?;
                pairs.insert(pair, cid)?;
                let mut channels = write_txn.open_table(CHANNELS_TABLE)?;
                channels.insert(cid, encoded.as_slice())?;
            }
            (ch, true)
        };
        write_txn.commit()?;
        Ok((ch, newly_created))
    }

    /// Cascades deletion of channel metadata, messages, blob references (via `CHANNEL_BLOBS_TABLE`
    /// O(k) range query), and epoch chain.
    pub fn delete_channel(&self, channel_id: ChannelId) -> Result<Vec<[u8; 32]>, StorageError> {
        let write_txn = self.db.begin_write()?;
        let mut freed_blobs = Vec::new();
        {
            let mut channels = write_txn.open_table(CHANNELS_TABLE)?;
            let Some(raw) = channels.get(channel_id)? else {
                return Err(StorageError::ChannelNotFound("Channel not found.".into()));
            };
            let ch: ChannelInfo = postcard::from_bytes(raw.value())?;
            drop(raw);
            if ch.kind == ChannelKind::DirectMessage {
                return Err(StorageError::Validation(
                    "Direct message channels cannot be deleted with this command.".into(),
                ));
            }
            channels.remove(channel_id)?;

            let mut msgs = write_txn.open_table(MESSAGES_TABLE)?;
            let msg_keys: Vec<(u64, u64)> = msgs
                .range((channel_id, 0)..=(channel_id, u64::MAX))?
                .filter_map(|e| e.ok().map(|(k, _)| k.value()))
                .collect();
            for k in msg_keys {
                msgs.remove(k)?;
            }

            let mut mblobs = write_txn.open_table(MSG_BLOBS_TABLE)?;
            let mut brefs = write_txn.open_table(BLOB_REFS_TABLE)?;
            let mut freed_set = HashSet::<[u8; 32]>::new();
            type MsgBlobRow = ((u64, u64), Vec<[u8; 32]>);
            let mb_rows: Vec<MsgBlobRow> = mblobs
                .range((channel_id, 0)..=(channel_id, u64::MAX))?
                .filter_map(|e| {
                    let (k, v) = e.ok()?;
                    let list: Vec<[u8; 32]> = postcard::from_bytes(v.value()).ok()?;
                    Some((k.value(), list))
                })
                .collect();
            for ((cid, mid), list) in mb_rows {
                mblobs.remove((cid, mid))?;
                for h in list {
                    brefs.remove((&h, cid, mid))?;
                    if freed_set.insert(h) {
                        freed_blobs.push(h);
                    }
                }
            }

            let mut cblobs = write_txn.open_table(CHANNEL_BLOBS_TABLE)?;
            let mut bch = write_txn.open_table(BLOB_CHANNELS_TABLE)?;
            let ch_hashes: Vec<[u8; 32]> = cblobs
                .range((channel_id, &[0u8; 32])..=(channel_id, &[0xFFu8; 32]))?
                .filter_map(|e| e.ok().map(|(k, _)| *k.value().1))
                .collect();
            for h in ch_hashes {
                cblobs.remove((channel_id, &h))?;
                bch.remove((&h, channel_id))?;
                if freed_set.insert(h) {
                    freed_blobs.push(h);
                }
            }

            let mut ep_tbl = write_txn.open_table(CHANNEL_EPOCHS_TABLE)?;
            let ep_keys: Vec<(u64, u64)> = ep_tbl
                .range((channel_id, 0)..=(channel_id, u64::MAX))?
                .filter_map(|e| e.ok().map(|(k, _)| k.value()))
                .collect();
            for k in ep_keys {
                ep_tbl.remove(k)?;
            }

            let mut act_tbl = write_txn.open_table(CHANNEL_ACTIVE_EPOCH_TABLE)?;
            act_tbl.remove(channel_id)?;
        }
        write_txn.commit()?;
        Ok(freed_blobs)
    }

    pub fn get_channel(&self, channel_id: ChannelId) -> Result<Option<ChannelInfo>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let channels = read_txn.open_table(CHANNELS_TABLE)?;
        let Some(raw) = channels.get(channel_id)? else {
            return Ok(None);
        };
        let ch: ChannelInfo = postcard::from_bytes(raw.value())?;
        Ok(Some(ch))
    }

    pub fn list_guilds(&self) -> Result<Vec<GuildInfo>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let guilds_tbl = read_txn.open_table(GUILDS_TABLE)?;
        let mut guilds = Vec::new();
        for entry in guilds_tbl.iter()? {
            let (_, val) = entry?;
            guilds.push(postcard::from_bytes(val.value())?);
        }
        guilds.truncate(MAX_SNAPSHOT_GUILDS);
        Ok(guilds)
    }

    pub fn list_all_voice_channel_ids(&self) -> Result<HashSet<ChannelId>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let channels_tbl = read_txn.open_table(CHANNELS_TABLE)?;
        let mut ids = HashSet::new();
        for entry in channels_tbl.iter()? {
            let (_, val) = entry?;
            let ch: ChannelInfo = postcard::from_bytes(val.value())?;
            if ch.kind == ChannelKind::Voice {
                ids.insert(ch.id);
            }
        }
        Ok(ids)
    }

    /// Returns at most `MAX_SNAPSHOT_CHANNELS` (512) visible channels using 3-tier prioritization:
    /// guild (non-DM) channels, active-peer DMs (`<= 127`), and archived DMs with banned/deleted
    /// peers ordered newest-first (`ch.id DESC`) to fill remaining headroom.
    pub fn list_channels_for_user(
        &self,
        user_id: UserId,
    ) -> Result<Vec<ChannelInfo>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let channels_tbl = read_txn.open_table(CHANNELS_TABLE)?;
        let users_tbl = read_txn.open_table(USERS_TABLE)?;
        let banned_tbl = read_txn.open_table(BANNED_USERS_TABLE)?;
        let mut guild_chs = Vec::new();
        let mut active_dms = Vec::new();
        let mut archived_dms = Vec::new();
        for entry in channels_tbl.iter()? {
            let (_, val) = entry?;
            let ch: ChannelInfo = postcard::from_bytes(val.value())?;
            if !ch.allows_user(user_id) {
                continue;
            }
            if ch.kind != ChannelKind::DirectMessage {
                guild_chs.push(ch);
            } else if let Some((p0, p1)) = ch.dm_participants {
                let peer = if p0 == user_id { p1 } else { p0 };
                if users_tbl.get(peer)?.is_some() && banned_tbl.get(peer)?.is_none() {
                    active_dms.push(ch);
                } else {
                    archived_dms.push(ch);
                }
            }
        }
        archived_dms.sort_by_key(|c| std::cmp::Reverse(c.id));
        let mut out = Vec::with_capacity(
            (guild_chs.len() + active_dms.len() + archived_dms.len()).min(MAX_SNAPSHOT_CHANNELS),
        );
        out.extend(guild_chs);
        out.extend(active_dms);
        let remaining = MAX_SNAPSHOT_CHANNELS.saturating_sub(out.len());
        out.extend(archived_dms.into_iter().take(remaining));
        out.truncate(MAX_SNAPSHOT_CHANNELS);
        Ok(out)
    }
}

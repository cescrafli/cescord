use crate::storage::schema::{
    ATTACHMENTS_TABLE, BLOB_CHANNELS_TABLE, BLOB_REFS_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE,
    MESSAGES_TABLE, MSG_BLOBS_TABLE, ORPHAN_BLOBS_BY_USER_TABLE, StoredBlobRecord, StoredUser,
    USERS_TABLE, alloc_id, encode_row, now_unix_ms,
};
use cescord_proto::codec::validate_chat_payload;
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, EncryptedChatMessage, EncryptedChatPayload,
    MAX_BLOBS_PER_MESSAGE, MessageBody, MessageId, ReactionCount, ReactionKind, Role, UserId,
    UserProfile,
};
use redb::{Database, ReadableDatabase, ReadableTable};

pub struct MessagesRepo<'a> {
    pub(crate) db: &'a Database,
}

impl<'a> MessagesRepo<'a> {
    pub fn add_encrypted_message(
        &self,
        channel_id: ChannelId,
        sender: &UserProfile,
        envelope: EncryptedChatPayload,
        blob_hashes: Vec<[u8; 32]>,
    ) -> Result<(ChannelInfo, EncryptedChatMessage), String> {
        validate_chat_payload(&envelope).map_err(|e| e.to_string())?;
        if envelope.edit_revision != 0 {
            return Err("New messages must have edit_revision == 0.".into());
        }
        if envelope.epoch == 0 {
            return Err("E2EE messages require Channel Epoch Key >= 1.".into());
        }
        if blob_hashes.len() > MAX_BLOBS_PER_MESSAGE {
            return Err("Attachment count per message exceeds limit.".into());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let ch: ChannelInfo = {
            let channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel not found.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        if !ch.allows_user(sender.id) {
            return Err("You are not a member of this direct message.".into());
        }
        {
            let epochs = write_txn
                .open_table(CHANNEL_EPOCHS_TABLE)
                .map_err(|e| e.to_string())?;
            if epochs
                .get((channel_id, envelope.epoch))
                .map_err(|e| e.to_string())?
                .is_none()
            {
                return Err("Message epoch key is not registered for this channel.".into());
            }
            if !blob_hashes.is_empty() {
                let bch = write_txn
                    .open_table(BLOB_CHANNELS_TABLE)
                    .map_err(|e| e.to_string())?;
                for h in &blob_hashes {
                    if bch
                        .get((h, channel_id))
                        .map_err(|e| e.to_string())?
                        .is_none()
                    {
                        return Err("Message attachment was not uploaded to this channel.".into());
                    }
                }
            }
        }

        let msg_id = alloc_id(&write_txn, "next_message_id")?;
        let msg = EncryptedChatMessage {
            id: msg_id,
            channel_id,
            sender_id: sender.id,
            sender_name: sender.display_name.clone(),
            sender_color: sender.duck_color,
            timestamp_unix_ms: now_unix_ms(),
            edited_at_ms: None,
            pinned: false,
            payload: MessageBody::E2ee(envelope),
            reactions: Vec::new(),
        };
        let encoded_msg = encode_row(&msg)?;
        {
            let mut msgs = write_txn
                .open_table(MESSAGES_TABLE)
                .map_err(|e| e.to_string())?;
            msgs.insert((channel_id, msg_id), encoded_msg.as_slice())
                .map_err(|e| e.to_string())?;
            if !blob_hashes.is_empty() {
                let encoded_blobs = encode_row(&blob_hashes)?;
                let mut mblobs = write_txn
                    .open_table(MSG_BLOBS_TABLE)
                    .map_err(|e| e.to_string())?;
                mblobs
                    .insert((channel_id, msg_id), encoded_blobs.as_slice())
                    .map_err(|e| e.to_string())?;
                let mut brefs = write_txn
                    .open_table(BLOB_REFS_TABLE)
                    .map_err(|e| e.to_string())?;
                let att_tbl = write_txn
                    .open_table(ATTACHMENTS_TABLE)
                    .map_err(|e| e.to_string())?;
                let mut orphans = write_txn
                    .open_table(ORPHAN_BLOBS_BY_USER_TABLE)
                    .map_err(|e| e.to_string())?;
                for h in &blob_hashes {
                    brefs
                        .insert((h, channel_id, msg_id), ())
                        .map_err(|e| e.to_string())?;
                    if let Some(raw) = att_tbl.get(h).map_err(|e| e.to_string())?
                        && let Ok(rec) = postcard::from_bytes::<StoredBlobRecord>(raw.value())
                    {
                        let _ = orphans.remove((rec.uploader_id, h));
                    }
                }
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((ch, msg))
    }

    pub fn edit_encrypted_message(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        actor: &UserProfile,
        envelope: EncryptedChatPayload,
    ) -> Result<(ChannelInfo, u64), String> {
        validate_chat_payload(&envelope).map_err(|e| e.to_string())?;
        if envelope.edit_revision == 0 {
            return Err("Message edits must have edit_revision >= 1.".into());
        }
        if envelope.epoch == 0 {
            return Err("E2EE edits require Channel Epoch Key >= 1.".into());
        }
        let edited_at = now_unix_ms();
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let ch: ChannelInfo = {
            let channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel not found.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        if !ch.allows_user(actor.id) {
            return Err("You do not have access to this channel.".into());
        }
        {
            let epochs = write_txn
                .open_table(CHANNEL_EPOCHS_TABLE)
                .map_err(|e| e.to_string())?;
            if epochs
                .get((channel_id, envelope.epoch))
                .map_err(|e| e.to_string())?
                .is_none()
            {
                return Err("Edit epoch key is not registered for this channel.".into());
            }
        }
        {
            let mut msgs = write_txn
                .open_table(MESSAGES_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = msgs
                .get((channel_id, message_id))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Message not found.".to_string())?;
            let mut msg: EncryptedChatMessage =
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            if msg.sender_id != actor.id || msg.sender_id == 0 {
                return Err("Only the original sender can edit this message.".into());
            }
            let prev_rev = match &msg.payload {
                MessageBody::E2ee(prev) => prev.edit_revision,
                MessageBody::SystemNotice(_) => {
                    return Err("System notices cannot be edited.".into());
                }
            };
            if envelope.edit_revision <= prev_rev {
                return Err("Edit revision must strictly exceed the previous revision.".into());
            }
            msg.payload = MessageBody::E2ee(envelope);
            msg.edited_at_ms = Some(edited_at);
            let encoded = encode_row(&msg)?;
            msgs.insert((channel_id, message_id), encoded.as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((ch, edited_at))
    }

    pub fn toggle_pin_message(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        actor: &UserProfile,
    ) -> Result<(ChannelInfo, bool), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let ch: ChannelInfo = {
            let channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel not found.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        if !ch.allows_user(actor.id) {
            return Err("You do not have access to this channel.".into());
        }
        let new_pinned = {
            let mut msgs = write_txn
                .open_table(MESSAGES_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = msgs
                .get((channel_id, message_id))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Message not found.".to_string())?;
            let mut msg: EncryptedChatMessage =
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            if ch.kind != ChannelKind::DirectMessage
                && msg.sender_id != actor.id
                && !actor.role.can_moderate_messages()
            {
                return Err("Only the sender, Moderator, or Owner can pin messages.".into());
            }
            msg.pinned = !msg.pinned;
            let p = msg.pinned;
            let encoded = encode_row(&msg)?;
            msgs.insert((channel_id, message_id), encoded.as_slice())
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
    ) -> Result<(ChannelInfo, Vec<[u8; 32]>), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let ch: ChannelInfo = {
            let channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel not found.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        if !ch.allows_user(actor.id) {
            return Err("You do not have access to this channel.".into());
        }
        let removed_blobs = {
            let mut msgs = write_txn
                .open_table(MESSAGES_TABLE)
                .map_err(|e| e.to_string())?;
            let Some(raw) = msgs
                .get((channel_id, message_id))
                .map_err(|e| e.to_string())?
            else {
                return Err("Message not found.".to_string());
            };
            let msg: EncryptedChatMessage =
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            let is_authorized = msg.sender_id == actor.id
                || actor.role == Role::Owner
                || (actor.role == Role::Moderator
                    && msg.sender_id != 0
                    && write_txn
                        .open_table(USERS_TABLE)
                        .map_err(|e| e.to_string())?
                        .get(msg.sender_id)
                        .map_err(|e| e.to_string())?
                        .is_none_or(|u_raw| {
                            postcard::from_bytes::<StoredUser>(u_raw.value())
                                .is_ok_and(|u| u.role == Role::Member)
                        }));
            if !is_authorized {
                return Err(
                    "Not authorized to delete system notices or higher-rank messages.".into(),
                );
            }
            msgs.remove((channel_id, message_id))
                .map_err(|e| e.to_string())?;
            let mut mblobs = write_txn
                .open_table(MSG_BLOBS_TABLE)
                .map_err(|e| e.to_string())?;
            let hashes = mblobs
                .remove((channel_id, message_id))
                .map_err(|e| e.to_string())?
                .and_then(|g| postcard::from_bytes::<Vec<[u8; 32]>>(g.value()).ok())
                .unwrap_or_default();
            if !hashes.is_empty() {
                let mut brefs = write_txn
                    .open_table(BLOB_REFS_TABLE)
                    .map_err(|e| e.to_string())?;
                for h in &hashes {
                    let _ = brefs.remove((h, channel_id, message_id));
                }
            }
            hashes
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((ch, removed_blobs))
    }

    pub fn toggle_reaction(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        user_id: UserId,
        kind: ReactionKind,
    ) -> Result<(ChannelInfo, Vec<ReactionCount>), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let ch: ChannelInfo = {
            let channels = write_txn
                .open_table(CHANNELS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = channels
                .get(channel_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Channel not found.".to_string())?;
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?
        };
        if !ch.allows_user(user_id) {
            return Err("You do not have access to this channel.".into());
        }
        let reactions = {
            let mut msgs = write_txn
                .open_table(MESSAGES_TABLE)
                .map_err(|e| e.to_string())?;
            let Some(raw) = msgs
                .get((channel_id, message_id))
                .map_err(|e| e.to_string())?
            else {
                return Err("Message not found.".to_string());
            };
            let mut msg: EncryptedChatMessage =
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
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
            let encoded = encode_row(&msg)?;
            msgs.insert((channel_id, message_id), encoded.as_slice())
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
    ) -> Result<Vec<EncryptedChatMessage>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let msgs = read_txn
            .open_table(MESSAGES_TABLE)
            .map_err(|e| e.to_string())?;
        let upper = before_id.map(|b| b.saturating_sub(1)).unwrap_or(u64::MAX);
        let range = msgs
            .range((channel_id, 0)..=(channel_id, upper))
            .map_err(|e| e.to_string())?;
        let mut collected = Vec::new();
        for entry in range.rev().take(limit) {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let msg: EncryptedChatMessage =
                postcard::from_bytes(val.value()).map_err(|e| e.to_string())?;
            collected.push(msg);
        }
        collected.reverse();
        Ok(collected)
    }
}

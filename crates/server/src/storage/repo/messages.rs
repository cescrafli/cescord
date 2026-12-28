use crate::storage::StorageError;
use crate::storage::schema::{
    ATTACHMENTS_TABLE, BANNED_USERS_TABLE, BLOB_CHANNELS_TABLE, BLOB_REFS_TABLE,
    CHANNEL_ACTIVE_EPOCH_TABLE, CHANNEL_EPOCHS_TABLE, CHANNELS_TABLE, MESSAGES_TABLE,
    MSG_BLOBS_TABLE, ORPHAN_BLOBS_BY_USER_TABLE, StoredBlobRecord, StoredUser, USERS_TABLE,
    alloc_id, encode_row, now_unix_ms,
};
use cescord_proto::codec::validate_chat_payload;
use cescord_proto::{
    ChannelId, ChannelInfo, ChannelKind, EncryptedChatMessage, EncryptedChatPayload,
    MAX_BLOBS_PER_MESSAGE, MAX_MEMBERS_PER_EPOCH, MessageBody, MessageId, ReactionCount,
    ReactionKind, Role, SignedGroupEpoch, UserId, UserProfile,
};
use redb::{Database, ReadableDatabase, ReadableTable};

const EPOCH_SEND_GRACE_MS: u64 = 10_000;

fn ensure_not_banned(
    write_txn: &redb::WriteTransaction,
    user_id: UserId,
) -> Result<(), StorageError> {
    let banned = write_txn.open_table(BANNED_USERS_TABLE)?;
    if banned.get(user_id)?.is_some() {
        return Err(StorageError::Unauthorized(
            "Your account has been kicked and banned from this server.".into(),
        ));
    }
    Ok(())
}

fn verify_sender_epoch_eligibility(
    write_txn: &redb::WriteTransaction,
    channel_id: ChannelId,
    sender_id: UserId,
    msg_epoch: u64,
    now_ms: u64,
) -> Result<(), StorageError> {
    let active_tbl = write_txn.open_table(CHANNEL_ACTIVE_EPOCH_TABLE)?;
    let active_epoch = active_tbl.get(channel_id)?.map(|g| g.value()).unwrap_or(0);
    if active_epoch == 0 {
        return Err(StorageError::Validation(
            "Channel has no active epoch key yet.".into(),
        ));
    }
    let epochs = write_txn.open_table(CHANNEL_EPOCHS_TABLE)?;
    let target_raw = epochs.get((channel_id, msg_epoch))?.ok_or_else(|| {
        StorageError::Validation("Message epoch key is not registered for this channel.".into())
    })?;
    let target: SignedGroupEpoch = postcard::from_bytes(target_raw.value())?;
    if !target
        .proposal
        .envelopes
        .iter()
        .any(|e| e.recipient_id == sender_id)
    {
        return Err(StorageError::Unauthorized(
            "Sender is not a member of the specified channel epoch.".into(),
        ));
    }
    if msg_epoch == active_epoch {
        return Ok(());
    }
    if active_epoch > 1 && msg_epoch == active_epoch - 1 {
        let active_raw = epochs
            .get((channel_id, active_epoch))?
            .ok_or_else(|| StorageError::Redb("Active epoch row missing.".into()))?;
        let active: SignedGroupEpoch = postcard::from_bytes(active_raw.value())?;
        let sender_in_active = active
            .proposal
            .envelopes
            .iter()
            .any(|e| e.recipient_id == sender_id);
        if sender_in_active && now_ms.saturating_sub(active.confirmed_at_ms) < EPOCH_SEND_GRACE_MS {
            return Ok(());
        }
    }
    Err(StorageError::Validation(
        "Message epoch is superseded; rotate or sync to the active epoch.".into(),
    ))
}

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
    ) -> Result<(ChannelInfo, EncryptedChatMessage), StorageError> {
        validate_chat_payload(&envelope)?;
        if envelope.edit_revision != 0 {
            return Err(StorageError::Validation(
                "New messages must have edit_revision == 0.".into(),
            ));
        }
        if envelope.epoch == 0 {
            return Err(StorageError::Validation(
                "E2EE messages require Channel Epoch Key >= 1.".into(),
            ));
        }
        if blob_hashes.len() > MAX_BLOBS_PER_MESSAGE {
            return Err(StorageError::Validation(
                "Attachment count per message exceeds limit.".into(),
            ));
        }
        let now_ms = now_unix_ms();
        let write_txn = self.db.begin_write()?;
        ensure_not_banned(&write_txn, sender.id)?;
        let ch: ChannelInfo = {
            let channels = write_txn.open_table(CHANNELS_TABLE)?;
            let raw = channels
                .get(channel_id)?
                .ok_or_else(|| StorageError::ChannelNotFound("Channel not found.".into()))?;
            postcard::from_bytes(raw.value())?
        };
        if !ch.allows_user(sender.id) {
            return Err(StorageError::Unauthorized(
                "You are not a member of this direct message.".into(),
            ));
        }
        verify_sender_epoch_eligibility(&write_txn, channel_id, sender.id, envelope.epoch, now_ms)?;
        if !blob_hashes.is_empty() {
            let bch = write_txn.open_table(BLOB_CHANNELS_TABLE)?;
            for h in &blob_hashes {
                if bch.get((h, channel_id))?.is_none() {
                    return Err(StorageError::Validation(
                        "Message attachment was not uploaded to this channel.".into(),
                    ));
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
            timestamp_unix_ms: now_ms,
            edited_at_ms: None,
            pinned: false,
            payload: MessageBody::E2ee(envelope),
            reactions: Vec::new(),
        };
        let encoded_msg = encode_row(&msg)?;
        {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE)?;
            msgs.insert((channel_id, msg_id), encoded_msg.as_slice())?;
            if !blob_hashes.is_empty() {
                let encoded_blobs = encode_row(&blob_hashes)?;
                let mut mblobs = write_txn.open_table(MSG_BLOBS_TABLE)?;
                mblobs.insert((channel_id, msg_id), encoded_blobs.as_slice())?;
                let mut brefs = write_txn.open_table(BLOB_REFS_TABLE)?;
                let att_tbl = write_txn.open_table(ATTACHMENTS_TABLE)?;
                let mut orphans = write_txn.open_table(ORPHAN_BLOBS_BY_USER_TABLE)?;
                for h in &blob_hashes {
                    brefs.insert((h, channel_id, msg_id), ())?;
                    if let Some(raw) = att_tbl.get(h)?
                        && let Ok(rec) = postcard::from_bytes::<StoredBlobRecord>(raw.value())
                    {
                        orphans.remove((rec.uploader_id, h))?;
                    }
                }
            }
        }
        write_txn.commit()?;
        Ok((ch, msg))
    }

    pub fn edit_encrypted_message(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        actor: &UserProfile,
        envelope: EncryptedChatPayload,
    ) -> Result<(ChannelInfo, u64), StorageError> {
        validate_chat_payload(&envelope)?;
        if envelope.edit_revision == 0 {
            return Err(StorageError::Validation(
                "Message edits must have edit_revision >= 1.".into(),
            ));
        }
        if envelope.epoch == 0 {
            return Err(StorageError::Validation(
                "E2EE edits require Channel Epoch Key >= 1.".into(),
            ));
        }
        let edited_at = now_unix_ms();
        let write_txn = self.db.begin_write()?;
        ensure_not_banned(&write_txn, actor.id)?;
        let ch: ChannelInfo = {
            let channels = write_txn.open_table(CHANNELS_TABLE)?;
            let raw = channels
                .get(channel_id)?
                .ok_or_else(|| StorageError::ChannelNotFound("Channel not found.".into()))?;
            postcard::from_bytes(raw.value())?
        };
        if !ch.allows_user(actor.id) {
            return Err(StorageError::Unauthorized(
                "You do not have access to this channel.".into(),
            ));
        }
        verify_sender_epoch_eligibility(
            &write_txn,
            channel_id,
            actor.id,
            envelope.epoch,
            edited_at,
        )?;
        {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE)?;
            let raw = msgs
                .get((channel_id, message_id))?
                .ok_or_else(|| StorageError::Validation("Message not found.".into()))?;
            let mut msg: EncryptedChatMessage = postcard::from_bytes(raw.value())?;
            drop(raw);
            if msg.sender_id != actor.id || msg.sender_id == 0 {
                return Err(StorageError::Unauthorized(
                    "Only the original sender can edit this message.".into(),
                ));
            }
            let prev_rev = match &msg.payload {
                MessageBody::E2ee(prev) => prev.edit_revision,
                MessageBody::SystemNotice(_) => {
                    return Err(StorageError::Validation(
                        "System notices cannot be edited.".into(),
                    ));
                }
            };
            if envelope.edit_revision <= prev_rev {
                return Err(StorageError::Validation(
                    "Edit revision must strictly exceed the previous revision.".into(),
                ));
            }
            msg.payload = MessageBody::E2ee(envelope);
            msg.edited_at_ms = Some(edited_at);
            let encoded = encode_row(&msg)?;
            msgs.insert((channel_id, message_id), encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok((ch, edited_at))
    }

    pub fn toggle_pin_message(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        actor: &UserProfile,
    ) -> Result<(ChannelInfo, bool), StorageError> {
        let write_txn = self.db.begin_write()?;
        ensure_not_banned(&write_txn, actor.id)?;
        let ch: ChannelInfo = {
            let channels = write_txn.open_table(CHANNELS_TABLE)?;
            let raw = channels
                .get(channel_id)?
                .ok_or_else(|| StorageError::ChannelNotFound("Channel not found.".into()))?;
            postcard::from_bytes(raw.value())?
        };
        if !ch.allows_user(actor.id) {
            return Err(StorageError::Unauthorized(
                "You do not have access to this channel.".into(),
            ));
        }
        let new_pinned = {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE)?;
            let raw = msgs
                .get((channel_id, message_id))?
                .ok_or_else(|| StorageError::Validation("Message not found.".into()))?;
            let mut msg: EncryptedChatMessage = postcard::from_bytes(raw.value())?;
            drop(raw);
            if ch.kind != ChannelKind::DirectMessage
                && msg.sender_id != actor.id
                && !actor.role.can_moderate_messages()
            {
                return Err(StorageError::Unauthorized(
                    "Only the sender, Moderator, or Owner can pin messages.".into(),
                ));
            }
            msg.pinned = !msg.pinned;
            let p = msg.pinned;
            let encoded = encode_row(&msg)?;
            msgs.insert((channel_id, message_id), encoded.as_slice())?;
            p
        };
        write_txn.commit()?;
        Ok((ch, new_pinned))
    }

    pub fn delete_message(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        actor: &UserProfile,
    ) -> Result<(ChannelInfo, Vec<[u8; 32]>), StorageError> {
        let write_txn = self.db.begin_write()?;
        ensure_not_banned(&write_txn, actor.id)?;
        let ch: ChannelInfo = {
            let channels = write_txn.open_table(CHANNELS_TABLE)?;
            let raw = channels
                .get(channel_id)?
                .ok_or_else(|| StorageError::ChannelNotFound("Channel not found.".into()))?;
            postcard::from_bytes(raw.value())?
        };
        if !ch.allows_user(actor.id) {
            return Err(StorageError::Unauthorized(
                "You do not have access to this channel.".into(),
            ));
        }
        let removed_blobs = {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE)?;
            let Some(raw) = msgs.get((channel_id, message_id))? else {
                return Err(StorageError::Validation("Message not found.".into()));
            };
            let msg: EncryptedChatMessage = postcard::from_bytes(raw.value())?;
            drop(raw);
            let is_authorized = msg.sender_id == actor.id
                || actor.role == Role::Owner
                || (actor.role == Role::Moderator
                    && msg.sender_id != 0
                    && write_txn
                        .open_table(USERS_TABLE)?
                        .get(msg.sender_id)?
                        .is_none_or(|u_raw| {
                            postcard::from_bytes::<StoredUser>(u_raw.value())
                                .is_ok_and(|u| u.role == Role::Member)
                        }));
            if !is_authorized {
                return Err(StorageError::Unauthorized(
                    "Not authorized to delete system notices or higher-rank messages.".into(),
                ));
            }
            msgs.remove((channel_id, message_id))?;
            let mut mblobs = write_txn.open_table(MSG_BLOBS_TABLE)?;
            let hashes = mblobs
                .remove((channel_id, message_id))?
                .and_then(|g| postcard::from_bytes::<Vec<[u8; 32]>>(g.value()).ok())
                .unwrap_or_default();
            if !hashes.is_empty() {
                let mut brefs = write_txn.open_table(BLOB_REFS_TABLE)?;
                for h in &hashes {
                    brefs.remove((h, channel_id, message_id))?;
                }
            }
            hashes
        };
        write_txn.commit()?;
        Ok((ch, removed_blobs))
    }

    pub fn toggle_reaction(
        &self,
        channel_id: ChannelId,
        message_id: MessageId,
        user_id: UserId,
        kind: ReactionKind,
    ) -> Result<(ChannelInfo, Vec<ReactionCount>), StorageError> {
        let write_txn = self.db.begin_write()?;
        ensure_not_banned(&write_txn, user_id)?;
        let ch: ChannelInfo = {
            let channels = write_txn.open_table(CHANNELS_TABLE)?;
            let raw = channels
                .get(channel_id)?
                .ok_or_else(|| StorageError::ChannelNotFound("Channel not found.".into()))?;
            postcard::from_bytes(raw.value())?
        };
        if !ch.allows_user(user_id) {
            return Err(StorageError::Unauthorized(
                "You do not have access to this channel.".into(),
            ));
        }
        let reactions = {
            let mut msgs = write_txn.open_table(MESSAGES_TABLE)?;
            let Some(raw) = msgs.get((channel_id, message_id))? else {
                return Err(StorageError::Validation("Message not found.".into()));
            };
            let mut msg: EncryptedChatMessage = postcard::from_bytes(raw.value())?;
            drop(raw);
            if let Some(rc) = msg.reactions.iter_mut().find(|r| r.kind == kind) {
                if let Some(pos) = rc.users.iter().position(|&u| u == user_id) {
                    // Always allow users to remove their own reaction before enforcing the cap.
                    rc.users.remove(pos);
                } else {
                    if rc.users.len() >= MAX_MEMBERS_PER_EPOCH {
                        let banned = write_txn.open_table(BANNED_USERS_TABLE)?;
                        let users = write_txn.open_table(USERS_TABLE)?;
                        rc.users.retain(|&uid| {
                            banned.get(uid).ok().flatten().is_none()
                                && users.get(uid).ok().flatten().is_some()
                        });
                    }
                    if rc.users.len() >= MAX_MEMBERS_PER_EPOCH {
                        return Err(StorageError::QuotaExceeded(format!(
                            "Reaction limit reached ({MAX_MEMBERS_PER_EPOCH} users)."
                        )));
                    }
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
            msgs.insert((channel_id, message_id), encoded.as_slice())?;
            out
        };
        write_txn.commit()?;
        Ok((ch, reactions))
    }

    pub fn load_messages(
        &self,
        channel_id: ChannelId,
        before_id: Option<MessageId>,
        limit: usize,
    ) -> Result<Vec<EncryptedChatMessage>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let msgs = read_txn.open_table(MESSAGES_TABLE)?;
        let upper = before_id.map(|b| b.saturating_sub(1)).unwrap_or(u64::MAX);
        let range = msgs.range((channel_id, 0)..=(channel_id, upper))?;
        let mut collected = Vec::new();
        for entry in range.rev().take(limit) {
            let (_, val) = entry?;
            let msg: EncryptedChatMessage = postcard::from_bytes(val.value())?;
            collected.push(msg);
        }
        collected.reverse();
        Ok(collected)
    }
}

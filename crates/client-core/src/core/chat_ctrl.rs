use crate::core::e2ee_ctrl::{ensure_channel_epoch, prioritize_channel_epoch_sync};
use crate::core::history_ctrl::ingest_history_batch;
use crate::core::state::{
    ActiveSession, BgOpResult, DecryptedChatMessage, PendingEditRetry, QueuedE2eeWrite, ViewMode,
};
use cescord_crypto::e2ee_text::{ChatOpContext, open_chat_payload_stateless, seal_chat_payload};
use cescord_proto::{
    ChannelId, ControlClientFrame, EncryptedAttachmentRef, EncryptedChatMessage,
    EncryptedChatPayload, MAX_REPLY_PREVIEW_LEN, MessageBody, MessageId, PlainChatContent,
    PublicIdentityKeys, ReactionCount, UserId,
};
use std::time::Instant;

pub(crate) const MAX_CHANNEL_MESSAGES: usize = 600;
pub(crate) const MAX_PENDING_DECRYPT_QUEUE: usize = 256;

fn build_reply_snippet(sess: &ActiveSession, ch_id: ChannelId, rid: MessageId) -> Option<String> {
    let target = sess.messages.get(&ch_id)?.iter().find(|m| m.id == rid)?;
    Some(
        format!("{}: {}", target.sender_name, target.body)
            .chars()
            .take(MAX_REPLY_PREVIEW_LEN)
            .collect(),
    )
}

pub fn send_active_message(sess: &mut ActiveSession) {
    let raw_draft = sess.ui.draft.clone();
    let body = raw_draft.trim().to_string();
    let reply_backup = sess.ui.reply_to;
    let att_backup = sess.pending_attachment.clone();
    let attachment = if let Some((att_cid, _, att)) = sess.pending_attachment.take() {
        if att_cid == sess.selected_channel {
            Some(att)
        } else {
            None
        }
    } else {
        None
    };
    if body.is_empty() && attachment.is_none() {
        sess.pending_attachment = att_backup;
        return;
    }
    let ch_id = sess.selected_channel;
    let reply_to = sess.ui.reply_to.take();
    let reply_preview = reply_to.and_then(|rid| build_reply_snippet(sess, ch_id, rid));
    let content = PlainChatContent {
        body,
        reply_to,
        reply_preview,
        attachment,
    };
    sess.ui.draft.clear();

    if ensure_channel_epoch(sess, ch_id, false) {
        if let Err(err) = encrypt_and_send_now(sess, ch_id, QueuedE2eeWrite::New { content }) {
            sess.ui.draft = raw_draft;
            sess.ui.reply_to = reply_backup;
            sess.pending_attachment = att_backup;
            let _ = sess.bg_tx.send(BgOpResult::Error(err));
            sess.notify_wakeup();
        }
    } else {
        sess.pending_outgoing
            .entry(ch_id)
            .or_default()
            .push(QueuedE2eeWrite::New { content });
    }
}

pub fn save_edited_message(
    sess: &mut ActiveSession,
    ch_id: ChannelId,
    message_id: MessageId,
    new_body: String,
) {
    let clean = new_body.trim().to_string();
    if clean.is_empty() {
        return;
    }
    let existing = sess
        .messages
        .get(&ch_id)
        .and_then(|list| list.iter().find(|m| m.id == message_id))
        .cloned();
    let content = PlainChatContent {
        body: clean,
        reply_to: existing.as_ref().and_then(|m| m.reply_to),
        reply_preview: existing.as_ref().and_then(|m| m.reply_preview.clone()),
        attachment: existing.and_then(|m| m.attachment),
    };
    let write = QueuedE2eeWrite::Edit {
        message_id,
        content,
    };
    if ensure_channel_epoch(sess, ch_id, false) {
        if let Err(err) = encrypt_and_send_now(sess, ch_id, write) {
            let _ = sess.bg_tx.send(BgOpResult::Error(err));
            sess.notify_wakeup();
        }
    } else {
        sess.pending_outgoing.entry(ch_id).or_default().push(write);
    }
}

pub fn switch_text_or_dm_channel(sess: &mut ActiveSession, ch_id: ChannelId, is_dm: bool) {
    if is_dm {
        sess.view_mode = ViewMode::Home;
    }
    if sess.selected_channel != ch_id {
        sess.ui.search_query.clear();
        sess.ui.show_pinned_popover = false;
        sess.ui.reply_to = None;
        sess.ui.editing_message = None;
    }
    sess.selected_channel = ch_id;
    sess.ui.show_voice_stage = false;
    sess.unread_counts.remove(&ch_id);
    prioritize_channel_epoch_sync(sess, ch_id);
    ensure_channel_epoch(sess, ch_id, false);
    if sess.loaded_history_channels.insert(ch_id) {
        sess.history_load_inflight.insert(ch_id, Instant::now());
        sess.conn.send(ControlClientFrame::LoadOlderMessages {
            channel_id: ch_id,
            before_message_id: u64::MAX,
            limit: 50,
        });
    }
}

pub(crate) fn verified_sender_keys(
    sess: &ActiveSession,
    sender_id: UserId,
) -> Option<PublicIdentityKeys> {
    if sender_id == sess.me.id {
        Some(sess.user_identity.public_keys())
    } else {
        sess.peer_trust.get_verified_keys(sender_id).ok().cloned()
    }
}

fn encrypt_and_send_now(
    sess: &mut ActiveSession,
    ch_id: ChannelId,
    item: QueuedE2eeWrite,
) -> Result<(), String> {
    let Some(epoch_key) = sess.keyring.active_key(ch_id).cloned() else {
        sess.pending_outgoing.entry(ch_id).or_default().push(item);
        return Ok(());
    };
    let roster_has_kicked = sess
        .epoch_rosters
        .get(&(ch_id, epoch_key.epoch))
        .is_some_and(|r| r.iter().any(|uid| sess.kicked_users.contains(uid)));
    if !sess.keyring.is_epoch_allowed_live(ch_id, epoch_key.epoch)
        || sess.pending_kick_rotations.contains_key(&ch_id)
        || sess.queued_kick_rotations.iter().any(|&(c, _)| c == ch_id)
        || roster_has_kicked
    {
        sess.pending_outgoing.entry(ch_id).or_default().push(item);
        return Ok(());
    }
    let seq = sess.keyring.next_text_seq(ch_id, epoch_key.epoch)?;
    let inst_id = sess.keyring.sender_instance_id();
    let my_id = sess.me.id;
    match item {
        QueuedE2eeWrite::New { content } => {
            let blob_hashes = content
                .attachment
                .as_ref()
                .map(|att| vec![att.meta.hash])
                .unwrap_or_default();
            let envelope = seal_chat_payload(
                &epoch_key,
                &sess.user_identity,
                my_id,
                inst_id,
                seq,
                ChatOpContext::New,
                &content,
            )?;
            sess.conn.send(ControlClientFrame::SendMessage {
                channel_id: ch_id,
                envelope,
                blob_hashes,
            });
        }
        QueuedE2eeWrite::Edit {
            message_id,
            content,
        } => {
            let envelope = seal_chat_payload(
                &epoch_key,
                &sess.user_identity,
                my_id,
                inst_id,
                seq,
                ChatOpContext::Edit { message_id },
                &content,
            )?;
            sess.conn.send(ControlClientFrame::EditMessage {
                channel_id: ch_id,
                message_id,
                envelope,
            });
        }
    }
    Ok(())
}

pub fn flush_pending_messages(sess: &mut ActiveSession, ch_id: ChannelId) {
    if let Some(queue) = sess.pending_outgoing.remove(&ch_id) {
        for item in queue {
            if let Err(err) = encrypt_and_send_now(sess, ch_id, item) {
                let _ = sess.bg_tx.send(BgOpResult::Error(err));
                sess.notify_wakeup();
            }
        }
    }
}

pub fn insert_or_buffer_message(sess: &mut ActiveSession, raw: EncryptedChatMessage, live: bool) {
    if !live {
        ingest_history_batch(sess, raw.channel_id, vec![raw]);
        return;
    }
    match decrypt_live_msg(sess, &raw) {
        Ok(dec) => {
            let cid = dec.channel_id;
            insert_sorted_unique_msg(sess.messages.entry(cid).or_default(), dec);
            sess.trim_channel_messages(cid, MAX_CHANNEL_MESSAGES);
        }
        Err(need_wait_raw) => {
            if sess.pending_decrypt_raw.len() < MAX_PENDING_DECRYPT_QUEUE {
                sess.pending_decrypt_raw.push(*need_wait_raw);
            }
        }
    }
}

pub(crate) fn merge_message_slot(
    existing: &mut DecryptedChatMessage,
    incoming: DecryptedChatMessage,
) {
    let superseded_by_newer_edit = match (existing.edited_at_ms, incoming.edited_at_ms) {
        (Some(prev), Some(inc)) => inc < prev,
        (Some(_), None) => existing.locked_notice.is_none(),
        _ => false,
    };
    if superseded_by_newer_edit {
        return;
    }
    if incoming.locked_notice.is_none() || existing.locked_notice.is_some() {
        *existing = incoming;
    }
}

pub(crate) fn insert_sorted_unique_msg(
    list: &mut Vec<DecryptedChatMessage>,
    incoming: DecryptedChatMessage,
) {
    if let Some(existing) = list.iter_mut().find(|m| m.id == incoming.id) {
        merge_message_slot(existing, incoming);
        return;
    }
    list.push(incoming);
    list.sort_by_key(|m| m.id);
}

fn queue_edit_retry(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    message_id: MessageId,
    edited_at_ms: u64,
    envelope: EncryptedChatPayload,
) {
    if let Some(slot) = sess
        .pending_edit_retries
        .iter_mut()
        .find(|e| e.channel_id == channel_id && e.message_id == message_id)
    {
        if edited_at_ms >= slot.edited_at_ms {
            slot.edited_at_ms = edited_at_ms;
            slot.envelope = envelope;
        }
        return;
    }
    if sess.pending_edit_retries.len() < MAX_PENDING_DECRYPT_QUEUE {
        sess.pending_edit_retries.push(PendingEditRetry {
            channel_id,
            message_id,
            edited_at_ms,
            envelope,
        });
    }
}

pub fn decrypt_edit_into_message(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    message_id: MessageId,
    edited_at_ms: u64,
    envelope: EncryptedChatPayload,
) {
    let Some((sender_id, prev_edited_at_ms)) = sess.messages.get(&channel_id).and_then(|list| {
        list.iter()
            .find(|m| m.id == message_id)
            .map(|m| (m.sender_id, m.edited_at_ms))
    }) else {
        queue_edit_retry(sess, channel_id, message_id, edited_at_ms, envelope);
        return;
    };
    if prev_edited_at_ms.is_some_and(|prev| edited_at_ms < prev) {
        return;
    }

    if !sess
        .keyring
        .is_epoch_allowed_live(channel_id, envelope.epoch)
    {
        if let Some(list) = sess.messages.get_mut(&channel_id)
            && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
        {
            msg.locked_notice =
                Some("DITOLAK: Edit memakai epoch pra-kick yang sudah dicabut.".into());
        }
        return;
    }

    let op_ctx = ChatOpContext::Edit { message_id };
    let decrypted = if let Some(key) = sess.keyring.get_key(channel_id, envelope.epoch).cloned() {
        if let Some(sender_keys) = verified_sender_keys(sess, sender_id) {
            if !sess.keyring.check_text_replay(
                channel_id,
                envelope.epoch,
                sender_id,
                envelope.sender_instance_id,
                envelope.sender_seq,
            ) {
                Err("DITOLAK: Replay/duplikat sequence edit pesan E2EE.".to_string())
            } else {
                match open_chat_payload_stateless(&key, &sender_keys, sender_id, op_ctx, &envelope)
                {
                    Ok(plain) => {
                        sess.keyring.commit_text_replay(
                            channel_id,
                            envelope.epoch,
                            sender_id,
                            envelope.sender_instance_id,
                            envelope.sender_seq,
                        );
                        Ok(Some(plain))
                    }
                    Err(e) => Err(e),
                }
            }
        } else if sess.peer_trust.has_conflict(sender_id) {
            Err("DITOLAK: Konflik kunci identitas TOFU pengirim edit.".to_string())
        } else {
            Ok(None)
        }
    } else {
        Ok(None)
    };

    match decrypted {
        Ok(Some(plain)) => {
            let valid_att = validated_attachment(plain.attachment, channel_id, sender_id);
            if let Some(ref att) = valid_att {
                sess.attachment_keys.insert(att.meta.hash, att.clone());
            }
            if let Some(list) = sess.messages.get_mut(&channel_id)
                && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
                && msg.edited_at_ms.is_none_or(|prev| edited_at_ms >= prev)
            {
                msg.edited_at_ms = Some(edited_at_ms);
                msg.body = plain.body;
                msg.reply_preview = plain.reply_preview;
                msg.attachment = valid_att;
                msg.locked_notice = None;
            }
        }
        Ok(None) => {
            queue_edit_retry(sess, channel_id, message_id, edited_at_ms, envelope);
            if let Some(list) = sess.messages.get_mut(&channel_id)
                && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
                && msg.edited_at_ms.is_none_or(|prev| edited_at_ms >= prev)
            {
                msg.edited_at_ms = Some(edited_at_ms);
                msg.locked_notice = Some("Menunggu kunci epoch untuk dekripsi editan.".into());
            }
        }
        Err(e) => {
            if let Some(list) = sess.messages.get_mut(&channel_id)
                && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
                && msg.edited_at_ms.is_none_or(|prev| edited_at_ms >= prev)
            {
                msg.edited_at_ms = Some(edited_at_ms);
                msg.locked_notice = Some(e);
            }
        }
    }
}

pub(crate) fn validated_attachment(
    att: Option<EncryptedAttachmentRef>,
    expected_channel: ChannelId,
    expected_sender: UserId,
) -> Option<EncryptedAttachmentRef> {
    att.filter(|a| a.channel_id == expected_channel && a.sender_id == expected_sender)
}

pub(crate) fn build_decrypted_msg(
    raw: &EncryptedChatMessage,
    body: String,
    reply_to: Option<MessageId>,
    reply_preview: Option<String>,
    attachment: Option<EncryptedAttachmentRef>,
    locked_notice: Option<String>,
) -> DecryptedChatMessage {
    DecryptedChatMessage {
        id: raw.id,
        channel_id: raw.channel_id,
        sender_id: raw.sender_id,
        sender_name: raw.sender_name.clone(),
        sender_color: raw.sender_color,
        timestamp_unix_ms: raw.timestamp_unix_ms,
        edited_at_ms: raw.edited_at_ms,
        pinned: raw.pinned,
        body,
        reply_to,
        reply_preview,
        attachment,
        reactions: raw.reactions.clone(),
        locked_notice,
    }
}

pub(crate) fn decrypt_live_msg(
    sess: &mut ActiveSession,
    raw: &EncryptedChatMessage,
) -> Result<DecryptedChatMessage, Box<EncryptedChatMessage>> {
    match &raw.payload {
        MessageBody::SystemNotice(text) => {
            let (body, locked) = if raw.sender_id == 0 {
                (text.clone(), None)
            } else {
                (
                    String::new(),
                    Some("DITOLAK: Pesan user tanpa enkripsi E2EE!".into()),
                )
            };
            Ok(build_decrypted_msg(raw, body, None, None, None, locked))
        }
        MessageBody::E2ee(env) => {
            if raw.edited_at_ms.is_some() {
                return Ok(build_decrypted_msg(
                    raw,
                    String::new(),
                    None,
                    None,
                    None,
                    Some("DITOLAK: Pesan baru membawa penanda edit tidak sah.".into()),
                ));
            }
            if !sess
                .keyring
                .is_epoch_allowed_live(raw.channel_id, env.epoch)
            {
                return Ok(build_decrypted_msg(
                    raw,
                    String::new(),
                    None,
                    None,
                    None,
                    Some(format!(
                        "DITOLAK: Pesan live memakai epoch pra-kick #{} yang telah dicabut.",
                        env.epoch
                    )),
                ));
            }
            let Some(key) = sess.keyring.get_key(raw.channel_id, env.epoch).cloned() else {
                return Err(Box::new(raw.clone()));
            };
            let Some(sender_keys) = verified_sender_keys(sess, raw.sender_id) else {
                if sess.peer_trust.has_conflict(raw.sender_id) {
                    return Ok(build_decrypted_msg(
                        raw,
                        String::new(),
                        None,
                        None,
                        None,
                        Some("DITOLAK: Konflik kunci identitas TOFU pengirim pesan!".into()),
                    ));
                }
                return Err(Box::new(raw.clone()));
            };
            if !sess.keyring.check_text_replay(
                raw.channel_id,
                env.epoch,
                raw.sender_id,
                env.sender_instance_id,
                env.sender_seq,
            ) {
                return Ok(build_decrypted_msg(
                    raw,
                    String::new(),
                    None,
                    None,
                    None,
                    Some("DITOLAK: Replay / sequence pesan duplikat.".into()),
                ));
            }
            match open_chat_payload_stateless(
                &key,
                &sender_keys,
                raw.sender_id,
                ChatOpContext::New,
                env,
            ) {
                Ok(plain) => {
                    if let Err(err) = sess.verify_and_record_history_seq(
                        raw.channel_id,
                        env.epoch,
                        raw.sender_id,
                        env.sender_instance_id,
                        raw.id,
                        env.sender_seq,
                    ) {
                        return Ok(build_decrypted_msg(
                            raw,
                            String::new(),
                            None,
                            None,
                            None,
                            Some(err),
                        ));
                    }
                    sess.keyring.commit_text_replay(
                        raw.channel_id,
                        env.epoch,
                        raw.sender_id,
                        env.sender_instance_id,
                        env.sender_seq,
                    );
                    let valid_att =
                        validated_attachment(plain.attachment, raw.channel_id, raw.sender_id);
                    if let Some(ref att) = valid_att {
                        sess.attachment_keys.insert(att.meta.hash, att.clone());
                    }
                    Ok(build_decrypted_msg(
                        raw,
                        plain.body,
                        plain.reply_to,
                        plain.reply_preview,
                        valid_att,
                        None,
                    ))
                }
                Err(e) => Ok(build_decrypted_msg(
                    raw,
                    String::new(),
                    None,
                    None,
                    None,
                    Some(e),
                )),
            }
        }
    }
}

pub fn update_reactions(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    message_id: MessageId,
    reactions: Vec<ReactionCount>,
) {
    if let Some(list) = sess.messages.get_mut(&channel_id)
        && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
    {
        msg.reactions = reactions;
    }
}

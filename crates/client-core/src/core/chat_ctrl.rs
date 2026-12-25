use crate::core::e2ee_ctrl::{ensure_channel_epoch, prioritize_channel_epoch_sync};
use crate::core::history_ctrl::ingest_history_batch;
use crate::core::state::{
    ActiveSession, BgOpResult, ComposerBackup, DecryptedChatMessage, PendingEditRetry,
    QueuedE2eeWrite, ViewMode,
};
use crate::unix_now_ms;
use cescord_crypto::e2ee_text::{
    ChatOpContext, open_chat_payload_ratcheted_live, seal_chat_payload_with_key,
};
use cescord_proto::{
    ChannelId, ControlClientFrame, EncryptedAttachmentRef, EncryptedChatMessage,
    EncryptedChatPayload, MAX_REPLY_PREVIEW_LEN, MessageBody, MessageId, PlainChatContent,
    PublicIdentityKeys, ReactionCount, UserId,
};
use std::collections::HashMap;
use std::sync::Arc;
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
    let att_backup = sess.transfers.pending_attachment.clone();
    let attachment = if let Some((att_cid, _, att)) = sess.transfers.pending_attachment.take() {
        if att_cid == sess.selected_channel {
            Some(att)
        } else {
            None
        }
    } else {
        None
    };
    if body.is_empty() && attachment.is_none() {
        sess.transfers.pending_attachment = att_backup;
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
    let backup = ComposerBackup {
        raw_draft,
        reply_to: reply_backup,
        attachment: att_backup,
    };
    sess.ui.draft.clear();

    if ensure_channel_epoch(sess, ch_id, false) {
        if let Err(err) = encrypt_and_send_now(
            sess,
            ch_id,
            QueuedE2eeWrite::New {
                content,
                backup: Some(Box::new(backup)),
            },
        ) {
            let _ = sess.bg_tx.send(BgOpResult::Error(err));
            sess.notify_wakeup();
        }
    } else {
        sess.history
            .pending_outgoing
            .entry(ch_id)
            .or_default()
            .push(QueuedE2eeWrite::New {
                content,
                backup: Some(Box::new(backup)),
            });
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
        backup_draft: Some(new_body),
    };
    if ensure_channel_epoch(sess, ch_id, false) {
        if let Err(err) = encrypt_and_send_now(sess, ch_id, write) {
            let _ = sess.bg_tx.send(BgOpResult::Error(err));
            sess.notify_wakeup();
        }
    } else {
        sess.history
            .pending_outgoing
            .entry(ch_id)
            .or_default()
            .push(write);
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
    if sess.history.loaded_history_channels.insert(ch_id) {
        sess.history
            .history_load_inflight
            .insert(ch_id, Instant::now());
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
        sess.e2ee
            .peer_trust
            .get_verified_keys(sender_id)
            .ok()
            .cloned()
    }
}

fn restore_composer_if_empty(sess: &mut ActiveSession, backup: ComposerBackup) {
    if sess.ui.draft.is_empty() && sess.transfers.pending_attachment.is_none() {
        sess.ui.draft = backup.raw_draft;
        sess.ui.reply_to = backup.reply_to;
        sess.transfers.pending_attachment = backup.attachment;
    }
}

fn encrypt_and_send_now(
    sess: &mut ActiveSession,
    ch_id: ChannelId,
    item: QueuedE2eeWrite,
) -> Result<(), String> {
    let ep = sess.e2ee.keyring.active_epoch(ch_id);
    if ep == 0 || !sess.e2ee.keyring.has_live_sender_chain(ch_id, ep) {
        sess.history
            .pending_outgoing
            .entry(ch_id)
            .or_default()
            .push(item);
        let _ = ensure_channel_epoch(sess, ch_id, false);
        return Ok(());
    }
    let roster_has_kicked = sess.e2ee.epoch_rosters.get(&(ch_id, ep)).is_some_and(|r| {
        r.iter()
            .any(|uid| sess.moderation.kicked_users.contains(uid))
    });
    if !sess.e2ee.keyring.is_epoch_allowed_live(ch_id, ep)
        || sess.e2ee.pending_kick_rotations.contains_key(&ch_id)
        || sess
            .e2ee
            .queued_kick_rotations
            .iter()
            .any(|&(c, _)| c == ch_id)
        || roster_has_kicked
    {
        sess.history
            .pending_outgoing
            .entry(ch_id)
            .or_default()
            .push(item);
        return Ok(());
    }
    let my_id = sess.me.id;
    let Ok((seq, msg_key)) = sess.e2ee.keyring.next_text_message_key(ch_id, ep) else {
        // Symmetric ratchet hit MAX_RATCHET_STEPS_PER_EPOCH: queue item and force epoch rotation.
        sess.history
            .pending_outgoing
            .entry(ch_id)
            .or_default()
            .push(item);
        let _ = ensure_channel_epoch(sess, ch_id, true);
        return Ok(());
    };
    let proactive_rotate = sess.e2ee.keyring.needs_proactive_text_rotation(ch_id, ep);
    let signed_at_ms = unix_now_ms().max(1);
    match item {
        QueuedE2eeWrite::New { content, backup } => {
            let blob_hashes = content
                .attachment
                .as_ref()
                .map(|att| vec![att.meta.hash])
                .unwrap_or_default();
            let send_res = (|| -> Result<(), String> {
                let envelope = seal_chat_payload_with_key(
                    ch_id,
                    ep,
                    &msg_key,
                    &sess.user_identity,
                    my_id,
                    seq,
                    signed_at_ms,
                    ChatOpContext::New,
                    &content,
                )
                .map_err(|e| e.to_string())?;
                sess.conn.try_send_checked(ControlClientFrame::SendMessage {
                    channel_id: ch_id,
                    envelope,
                    blob_hashes,
                })
            })();
            if let Err(err) = send_res {
                if let Some(b) = backup {
                    restore_composer_if_empty(sess, *b);
                }
                return Err(err);
            }
        }
        QueuedE2eeWrite::Edit {
            message_id,
            content,
            backup_draft,
        } => {
            let cur_rev = sess
                .messages
                .get(&ch_id)
                .and_then(|list| list.iter().find(|m| m.id == message_id))
                .map(|m| m.edit_revision)
                .unwrap_or(0)
                .max(
                    sess.history
                        .edit_revisions
                        .get(&(ch_id, message_id))
                        .map(|r| r.0)
                        .unwrap_or(0),
                );
            let edit_revision = cur_rev.saturating_add(1).max(1);
            let send_res = (|| -> Result<(), String> {
                let envelope = seal_chat_payload_with_key(
                    ch_id,
                    ep,
                    &msg_key,
                    &sess.user_identity,
                    my_id,
                    seq,
                    signed_at_ms,
                    ChatOpContext::Edit {
                        message_id,
                        edit_revision,
                    },
                    &content,
                )
                .map_err(|e| e.to_string())?;
                sess.conn.try_send_checked(ControlClientFrame::EditMessage {
                    channel_id: ch_id,
                    message_id,
                    envelope,
                })
            })();
            if let Err(err) = send_res {
                if let Some(draft) = backup_draft
                    && sess.ui.editing_message.is_none()
                    && sess.selected_channel == ch_id
                {
                    sess.ui.editing_message = Some((ch_id, message_id));
                    sess.ui.editing_draft = draft;
                }
                return Err(err);
            }
        }
    }
    if proactive_rotate {
        let _ = ensure_channel_epoch(sess, ch_id, true);
    }
    Ok(())
}

pub fn flush_pending_messages(sess: &mut ActiveSession, ch_id: ChannelId) {
    if let Some(queue) = sess.history.pending_outgoing.remove(&ch_id) {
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
        ingest_history_batch(sess, raw.channel_id, vec![raw], &HashMap::new());
        return;
    }
    match decrypt_live_msg(sess, &raw) {
        Ok(dec) => {
            let cid = dec.channel_id;
            insert_sorted_unique_msg(sess.messages.entry(cid).or_default(), dec);
            sess.trim_channel_messages(cid, MAX_CHANNEL_MESSAGES);
        }
        Err(need_wait_raw) => {
            if sess.history.pending_decrypt_raw.len() < MAX_PENDING_DECRYPT_QUEUE {
                sess.history.pending_decrypt_raw.push(*need_wait_raw);
            }
        }
    }
}

pub(crate) fn merge_message_slot(
    existing: &mut DecryptedChatMessage,
    incoming: DecryptedChatMessage,
) {
    let superseded_by_newer_edit = match (existing.edit_revision, incoming.edit_revision) {
        (prev_r, inc_r) if inc_r != prev_r => inc_r < prev_r,
        _ => match (existing.edited_at_ms, incoming.edited_at_ms) {
            (Some(prev), Some(inc)) => inc < prev,
            (Some(_), None) => existing.locked_notice.is_none(),
            _ => false,
        },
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
        .history
        .pending_edit_retries
        .iter_mut()
        .find(|e| e.channel_id == channel_id && e.message_id == message_id)
    {
        // Compare authenticated `edit_revision` (never untrusted server `edited_at_ms`).
        if (envelope.edit_revision, envelope.signed_at_unix_ms)
            >= (slot.envelope.edit_revision, slot.envelope.signed_at_unix_ms)
        {
            slot.edited_at_ms = edited_at_ms;
            slot.envelope = envelope;
        }
        return;
    }
    if sess.history.pending_edit_retries.len() < MAX_PENDING_DECRYPT_QUEUE {
        sess.history.pending_edit_retries.push(PendingEditRetry {
            channel_id,
            message_id,
            edited_at_ms,
            envelope,
        });
    }
}

/// Applies an authenticated in-place edit without ever mutating an existing decrypted message
/// on unauthenticated, missing-epoch, or tampered frames.
pub fn decrypt_edit_into_message(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    message_id: MessageId,
    edited_at_ms: u64,
    envelope: EncryptedChatPayload,
) {
    let Some((sender_id, prev_edit_rev, prev_locked)) =
        sess.messages.get(&channel_id).and_then(|list| {
            list.iter()
                .find(|m| m.id == message_id)
                .map(|m| (m.sender_id, m.edit_revision, m.locked_notice.is_some()))
        })
    else {
        queue_edit_retry(sess, channel_id, message_id, edited_at_ms, envelope);
        return;
    };
    let incoming_rev = envelope.edit_revision;
    if incoming_rev == 0 || envelope.signed_at_unix_ms == 0 {
        sess.moderation.record_alert(format!(
            "REJECTED: Unauthenticated edit on channel #{channel_id} message #{message_id} carried invalid revision or timestamp."
        ));
        return;
    }
    let ledger_entry = sess
        .history
        .edit_revisions
        .get(&(channel_id, message_id))
        .copied();
    if incoming_rev < prev_edit_rev || (incoming_rev == prev_edit_rev && !prev_locked) {
        return;
    }
    if let Some((rec_rev, rec_ts)) = ledger_entry {
        if incoming_rev < rec_rev {
            return;
        }
        if incoming_rev == rec_rev && envelope.signed_at_unix_ms != rec_ts {
            sess.moderation.record_alert(format!(
                "SECURITY WARNING: Conflicting timestamp for edit revision #{incoming_rev} on channel #{channel_id} message #{message_id}."
            ));
            return;
        }
    }

    if !sess
        .e2ee
        .keyring
        .is_epoch_allowed_live(channel_id, envelope.epoch)
    {
        sess.moderation.record_alert(format!(
            "REJECTED: Edit on channel #{channel_id} message #{message_id} used revoked pre-kick epoch #{}.",
            envelope.epoch
        ));
        return;
    }

    let op_ctx = ChatOpContext::Edit {
        message_id,
        edit_revision: incoming_rev,
    };
    let sender_keys_opt = verified_sender_keys(sess, sender_id);
    let decrypted = if let Some(sender_keys) = sender_keys_opt {
        if sess.e2ee.keyring.has_epoch(channel_id, envelope.epoch) {
            match sess
                .e2ee
                .keyring
                .live_text_chain_mut(channel_id, envelope.epoch, sender_id)
            {
                Ok(rx_chain) => match open_chat_payload_ratcheted_live(
                    channel_id,
                    envelope.epoch,
                    &sender_keys,
                    sender_id,
                    op_ctx,
                    &envelope,
                    rx_chain,
                ) {
                    Ok(plain) => Ok(Some(plain)),
                    Err(e) => Err(e.to_string()),
                },
                Err(e) => Err(e.to_string()),
            }
        } else {
            Ok(None)
        }
    } else if sess.e2ee.peer_trust.has_conflict(sender_id) {
        Err("REJECTED: TOFU identity key conflict for edit sender.".to_string())
    } else {
        Ok(None)
    };

    match decrypted {
        Ok(Some(mut plain)) => {
            let valid_att = validated_attachment(plain.attachment.take(), channel_id, sender_id);
            if let Some(ref att) = valid_att {
                sess.transfers
                    .insert_attachment_key(att.meta.hash, att.clone());
            }
            let auth_ts = envelope.signed_at_unix_ms;
            if let Some(list) = sess.messages.get_mut(&channel_id)
                && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
                && (incoming_rev > msg.edit_revision
                    || (incoming_rev == msg.edit_revision && msg.locked_notice.is_some()))
            {
                msg.edited_at_ms = Some(auth_ts);
                msg.edit_revision = incoming_rev;
                msg.body = std::mem::take(&mut plain.body);
                msg.reply_preview = plain.reply_preview.take();
                msg.attachment = valid_att;
                msg.locked_notice = None;
                sess.history
                    .record_edit_revision(channel_id, message_id, incoming_rev, auth_ts);
                if let Some(ref st) = sess.trust_store {
                    let store = Arc::clone(st);
                    let scope = sess.server_scope.clone();
                    sess.rt_handle.spawn_blocking(move || {
                        let _ = store.record_edit_revisions_batch(
                            &scope,
                            &[(channel_id, message_id, incoming_rev, auth_ts)],
                        );
                    });
                }
            }
        }
        Ok(None) => {
            // Leave existing verified message intact while waiting for missing epoch/keys.
            queue_edit_retry(sess, channel_id, message_id, edited_at_ms, envelope);
        }
        Err(e) => {
            if prev_locked
                && let Some(list) = sess.messages.get_mut(&channel_id)
                && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
            {
                msg.locked_notice = Some(e);
            } else {
                sess.moderation.record_alert(format!(
                    "REJECTED: Invalid edit on channel #{channel_id} message #{message_id}: {e}"
                ));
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
    edit_revision: u32,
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
        edit_revision,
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
                    Some("REJECTED: User message lacked E2EE encryption.".into()),
                )
            };
            Ok(build_decrypted_msg(raw, 0, body, None, None, None, locked))
        }
        MessageBody::E2ee(env) => {
            if raw.edited_at_ms.is_some() || env.edit_revision != 0 {
                return Ok(build_decrypted_msg(
                    raw,
                    0,
                    String::new(),
                    None,
                    None,
                    None,
                    Some("REJECTED: New message carried an invalid edit marker.".into()),
                ));
            }
            if let Some(&(ledger_rev, _)) =
                sess.history.edit_revisions.get(&(raw.channel_id, raw.id))
                && ledger_rev > 0
            {
                return Ok(build_decrypted_msg(
                    raw,
                    0,
                    String::new(),
                    None,
                    None,
                    None,
                    Some(format!(
                        "REJECTED: Server attempted to roll back message from edit revision #{ledger_rev}."
                    )),
                ));
            }
            if !sess
                .e2ee
                .keyring
                .is_epoch_allowed_live(raw.channel_id, env.epoch)
            {
                return Ok(build_decrypted_msg(
                    raw,
                    0,
                    String::new(),
                    None,
                    None,
                    None,
                    Some(format!(
                        "REJECTED: Live message used revoked pre-kick epoch #{}.",
                        env.epoch
                    )),
                ));
            }
            if !sess.e2ee.keyring.has_epoch(raw.channel_id, env.epoch) {
                return Err(Box::new(raw.clone()));
            }
            let Some(sender_keys) = verified_sender_keys(sess, raw.sender_id) else {
                if sess.e2ee.peer_trust.has_conflict(raw.sender_id) {
                    return Ok(build_decrypted_msg(
                        raw,
                        0,
                        String::new(),
                        None,
                        None,
                        None,
                        Some("REJECTED: TOFU identity key conflict for message sender.".into()),
                    ));
                }
                return Err(Box::new(raw.clone()));
            };
            let res = match sess.e2ee.keyring.live_text_chain_mut(
                raw.channel_id,
                env.epoch,
                raw.sender_id,
            ) {
                Ok(rx_chain) => open_chat_payload_ratcheted_live(
                    raw.channel_id,
                    env.epoch,
                    &sender_keys,
                    raw.sender_id,
                    ChatOpContext::New,
                    env,
                    rx_chain,
                )
                .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            match res {
                Ok(mut plain) => {
                    if let Err(err) = sess.history.verify_and_record_seq(
                        raw.channel_id,
                        env.epoch,
                        raw.sender_id,
                        raw.id,
                        env.sender_seq,
                    ) {
                        return Ok(build_decrypted_msg(
                            raw,
                            0,
                            String::new(),
                            None,
                            None,
                            None,
                            Some(err),
                        ));
                    }
                    if raw.sender_id == sess.me.id {
                        sess.e2ee
                            .own_sent_epochs_seen
                            .insert((raw.channel_id, env.epoch));
                    }
                    let valid_att = validated_attachment(
                        plain.attachment.take(),
                        raw.channel_id,
                        raw.sender_id,
                    );
                    if let Some(ref att) = valid_att {
                        sess.transfers
                            .insert_attachment_key(att.meta.hash, att.clone());
                    }
                    Ok(build_decrypted_msg(
                        raw,
                        0,
                        std::mem::take(&mut plain.body),
                        plain.reply_to,
                        plain.reply_preview.take(),
                        valid_att,
                        None,
                    ))
                }
                Err(e) => Ok(build_decrypted_msg(
                    raw,
                    0,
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

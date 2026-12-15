use crate::core::e2ee_ctrl::ensure_channel_epoch;
use crate::core::state::{
    ActiveSession, DecodedImageReady, DecryptedChatMessage, QueuedE2eeWrite, ViewMode,
};
use cescord_crypto::e2ee_text::{
    decrypt_attachment_bytes, open_chat_payload_live, open_chat_payload_stateless,
    seal_chat_payload,
};
use cescord_proto::{
    ChannelId, ControlClientFrame, EncryptedAttachmentRef, EncryptedChatMessage,
    EncryptedChatPayload, MessageBody, MessageId, PlainChatContent, ReactionCount,
};
use std::path::Path;

pub fn send_active_message(sess: &mut ActiveSession) {
    let body = sess.draft.trim().to_string();
    let attachment = sess.pending_attachment_ref.take();
    sess.pending_attachment_name = None;
    if body.is_empty() && attachment.is_none() {
        return;
    }
    let ch_id = sess.selected_channel;
    let content = PlainChatContent {
        body,
        reply_to: sess.reply_to.take(),
        attachment,
    };
    sess.draft.clear();

    if ensure_channel_epoch(sess, ch_id, false) {
        encrypt_and_send_now(sess, ch_id, QueuedE2eeWrite::New { content });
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
        attachment: existing.and_then(|m| m.attachment),
    };
    let write = QueuedE2eeWrite::Edit {
        message_id,
        content,
    };
    if ensure_channel_epoch(sess, ch_id, false) {
        encrypt_and_send_now(sess, ch_id, write);
    } else {
        sess.pending_outgoing.entry(ch_id).or_default().push(write);
    }
}

pub fn switch_text_or_dm_channel(sess: &mut ActiveSession, ch_id: ChannelId, is_dm: bool) {
    if is_dm {
        sess.view_mode = ViewMode::Home;
    }
    sess.selected_channel = ch_id;
    sess.show_voice_stage = false;
    sess.unread_counts.remove(&ch_id);
    ensure_channel_epoch(sess, ch_id, false);
}

pub fn upload_file_for_session(sess: &mut ActiveSession, path: &Path) {
    if let Ok(bytes) = std::fs::read(path) {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let lower = fname.to_ascii_lowercase();
        let mime = if lower.ends_with(".png") {
            "image/png"
        } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
            "image/jpeg"
        } else {
            "application/octet-stream"
        };
        let tid = sess.next_transfer_id;
        sess.next_transfer_id += 1;
        if let Ok(ticket) = sess.conn.upload_e2ee_file(
            sess.selected_channel,
            sess.me.id,
            tid,
            fname,
            mime.into(),
            bytes,
        ) {
            sess.pending_uploads.insert(tid, ticket);
        }
    }
}

fn encrypt_and_send_now(sess: &mut ActiveSession, ch_id: ChannelId, item: QueuedE2eeWrite) {
    let Some(epoch_key) = sess.keyring.active_key(ch_id).cloned() else {
        sess.pending_outgoing.entry(ch_id).or_default().push(item);
        return;
    };
    let seq = sess.keyring.next_text_seq(ch_id, epoch_key.epoch);
    let my_id = sess.me.id;
    match item {
        QueuedE2eeWrite::New { content } => {
            let blob_hashes = content
                .attachment
                .as_ref()
                .map(|att| vec![att.meta.hash])
                .unwrap_or_default();
            if let Ok(envelope) = seal_chat_payload(&epoch_key, my_id, seq, &content) {
                sess.conn.send(ControlClientFrame::SendMessage {
                    channel_id: ch_id,
                    envelope,
                    blob_hashes,
                });
            }
        }
        QueuedE2eeWrite::Edit {
            message_id,
            content,
        } => {
            if let Ok(envelope) = seal_chat_payload(&epoch_key, my_id, seq, &content) {
                sess.conn.send(ControlClientFrame::EditMessage {
                    channel_id: ch_id,
                    message_id,
                    envelope,
                });
            }
        }
    }
}

pub fn flush_pending_messages(sess: &mut ActiveSession, ch_id: ChannelId) {
    if let Some(queue) = sess.pending_outgoing.remove(&ch_id) {
        for item in queue {
            encrypt_and_send_now(sess, ch_id, item);
        }
    }
}

pub fn insert_or_buffer_message(sess: &mut ActiveSession, raw: EncryptedChatMessage, live: bool) {
    let decrypted = if live {
        decrypt_live_msg(sess, &raw)
    } else {
        Ok(decrypt_snapshot_msg(sess, raw))
    };
    match decrypted {
        Ok(dec) => {
            let cid = dec.channel_id;
            sess.messages.entry(cid).or_default().push(dec);
        }
        Err(need_wait_raw) => {
            sess.pending_decrypt_raw.push(*need_wait_raw);
        }
    }
}

pub fn retry_pending_decrypts(sess: &mut ActiveSession, ch_id: ChannelId) {
    let mut still_waiting = Vec::new();
    let drained = std::mem::take(&mut sess.pending_decrypt_raw);
    for raw in drained {
        if raw.channel_id != ch_id {
            still_waiting.push(raw);
            continue;
        }
        match decrypt_live_msg(sess, &raw) {
            Ok(dec) => {
                let list = sess.messages.entry(ch_id).or_default();
                list.push(dec);
                list.sort_by_key(|m| m.id);
            }
            Err(r) => still_waiting.push(*r),
        }
    }
    sess.pending_decrypt_raw = still_waiting;
}

pub fn decrypt_edit_into_message(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    message_id: MessageId,
    edited_at_ms: u64,
    envelope: EncryptedChatPayload,
) {
    let Some(sender_id) = sess.messages.get(&channel_id).and_then(|list| {
        list.iter()
            .find(|m| m.id == message_id)
            .map(|m| m.sender_id)
    }) else {
        return;
    };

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

    let decrypted = if let Some(key) = sess.keyring.get_key(channel_id, envelope.epoch).cloned() {
        let guard = sess
            .keyring
            .live_text_replay_mut(channel_id, envelope.epoch, sender_id);
        open_chat_payload_live(&key, sender_id, &envelope, guard).map(Some)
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
            {
                msg.edited_at_ms = Some(edited_at_ms);
                msg.body = plain.body;
                msg.attachment = valid_att;
                msg.locked_notice = None;
            }
        }
        Ok(None) => {
            if let Some(list) = sess.messages.get_mut(&channel_id)
                && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
            {
                msg.edited_at_ms = Some(edited_at_ms);
                msg.locked_notice = Some("Menunggu kunci epoch untuk dekripsi editan.".into());
            }
        }
        Err(e) => {
            if let Some(list) = sess.messages.get_mut(&channel_id)
                && let Some(msg) = list.iter_mut().find(|m| m.id == message_id)
            {
                msg.edited_at_ms = Some(edited_at_ms);
                msg.locked_notice = Some(e);
            }
        }
    }
}

pub fn handle_attachment_uploaded(
    sess: &mut ActiveSession,
    transfer_id: u64,
    mut meta: cescord_proto::AttachmentMeta,
) {
    if let Some(ticket) = sess.pending_uploads.remove(&transfer_id) {
        meta.size_bytes = ticket.original_size_bytes;
        meta.filename = ticket.original_filename.clone();
        let att_ref = EncryptedAttachmentRef {
            meta,
            channel_id: ticket.channel_id,
            sender_id: ticket.sender_id,
            file_key: ticket.file_key,
            file_nonce: ticket.file_nonce,
        };
        sess.attachment_keys
            .insert(att_ref.meta.hash, att_ref.clone());
        sess.pending_attachment_name = Some(ticket.original_filename);
        sess.pending_attachment_ref = Some(att_ref);
    }
}

pub fn handle_attachment_data(
    sess: &mut ActiveSession,
    hash: [u8; 32],
    filename: String,
    mime: String,
    bytes: Vec<u8>,
    images: &mut Vec<DecodedImageReady>,
    save_dialogs: &mut Vec<(String, Vec<u8>)>,
) {
    let Some(att_ref) = sess.attachment_keys.get(&hash) else {
        return;
    };
    let Ok(plain_bytes) = decrypt_attachment_bytes(
        &bytes,
        &att_ref.file_key,
        &att_ref.file_nonce,
        att_ref.channel_id,
        att_ref.sender_id,
    ) else {
        return;
    };

    if mime.starts_with("image/")
        && let Ok(img) = image::load_from_memory(&plain_bytes)
    {
        let rgba = img.to_rgba8();
        images.push(DecodedImageReady {
            hash,
            width: rgba.width(),
            height: rgba.height(),
            rgba: rgba.into_raw(),
        });
    }
    sess.file_downloads
        .insert(hash, (filename.clone(), plain_bytes.clone()));
    if sess.pending_save_dialog_hash == Some(hash) {
        sess.pending_save_dialog_hash = None;
        save_dialogs.push((filename, plain_bytes));
    }
}

fn validated_attachment(
    att: Option<EncryptedAttachmentRef>,
    expected_channel: ChannelId,
    expected_sender: cescord_proto::UserId,
) -> Option<EncryptedAttachmentRef> {
    att.filter(|a| a.channel_id == expected_channel && a.sender_id == expected_sender)
}

fn build_decrypted_msg(
    raw: &EncryptedChatMessage,
    body: String,
    reply_to: Option<MessageId>,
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
        attachment,
        reactions: raw.reactions.clone(),
        locked_notice,
    }
}

fn decrypt_live_msg(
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
            Ok(build_decrypted_msg(raw, body, None, None, locked))
        }
        MessageBody::E2ee(env) => {
            if !sess
                .keyring
                .is_epoch_allowed_live(raw.channel_id, env.epoch)
            {
                return Ok(build_decrypted_msg(
                    raw,
                    String::new(),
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
            let guard = sess
                .keyring
                .live_text_replay_mut(raw.channel_id, env.epoch, raw.sender_id);
            match open_chat_payload_live(&key, raw.sender_id, env, guard) {
                Ok(plain) => {
                    let valid_att =
                        validated_attachment(plain.attachment, raw.channel_id, raw.sender_id);
                    if let Some(ref att) = valid_att {
                        sess.attachment_keys.insert(att.meta.hash, att.clone());
                    }
                    Ok(build_decrypted_msg(
                        raw,
                        plain.body,
                        plain.reply_to,
                        valid_att,
                        None,
                    ))
                }
                Err(e) => Ok(build_decrypted_msg(raw, String::new(), None, None, Some(e))),
            }
        }
    }
}

pub fn decrypt_snapshot_msg(
    sess: &mut ActiveSession,
    raw: EncryptedChatMessage,
) -> DecryptedChatMessage {
    match &raw.payload {
        MessageBody::SystemNotice(text) => {
            let (body, locked) = if raw.sender_id == 0 {
                (text.clone(), None)
            } else {
                (
                    String::new(),
                    Some("Pesan tidak terenkripsi ditolak".into()),
                )
            };
            build_decrypted_msg(&raw, body, None, None, locked)
        }
        MessageBody::E2ee(env) => {
            if let Some(key) = sess.keyring.get_key(raw.channel_id, env.epoch).cloned() {
                match open_chat_payload_stateless(&key, raw.sender_id, env) {
                    Ok(plain) => {
                        let valid_att =
                            validated_attachment(plain.attachment, raw.channel_id, raw.sender_id);
                        if let Some(ref att) = valid_att {
                            sess.attachment_keys.insert(att.meta.hash, att.clone());
                        }
                        build_decrypted_msg(&raw, plain.body, plain.reply_to, valid_att, None)
                    }
                    Err(e) => build_decrypted_msg(&raw, String::new(), None, None, Some(e)),
                }
            } else {
                build_decrypted_msg(
                    &raw,
                    String::new(),
                    None,
                    None,
                    Some(format!(
                        "[Pesan terenkripsi Epoch #{} — kunci tidak dibagikan ke sesi Anda]",
                        env.epoch
                    )),
                )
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

use crate::core::e2ee_ctrl::ensure_channel_epoch;
use crate::core::state::{
    ActiveSession, BgOpResult, DecodedImageReady, DecryptedChatMessage, PendingEditRetry,
    QueuedE2eeWrite, ViewMode,
};
use cescord_crypto::e2ee_text::{
    decrypt_attachment_bytes, encrypt_attachment_bytes, open_chat_payload_stateless,
    seal_chat_payload,
};
use cescord_crypto::group_keys::ChannelEpochKey;
use cescord_proto::{
    ChannelId, ControlClientFrame, EncryptedAttachmentRef, EncryptedChatMessage,
    EncryptedChatPayload, MAX_ATTACHMENT_BYTES, MessageBody, MessageId, PlainChatContent,
    PublicIdentityKeys, ReactionCount, UserId,
};
use image::ImageReader;
use std::collections::HashSet;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::mpsc;

const MAX_CHANNEL_MESSAGES: usize = 600;
const MAX_CHANNEL_HISTORY_CACHE: usize = 1200;
const MAX_PENDING_DECRYPT_QUEUE: usize = 256;
const MAX_IMAGE_DIM: u32 = 4096;
const MAX_IMAGE_PIXELS: u64 = 16_777_216;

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
    let content = PlainChatContent {
        body,
        reply_to: sess.ui.reply_to.take(),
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
    ensure_channel_epoch(sess, ch_id, false);
    if sess.loaded_history_channels.insert(ch_id) {
        sess.conn.send(ControlClientFrame::LoadOlderMessages {
            channel_id: ch_id,
            before_message_id: u64::MAX,
            limit: 50,
        });
    }
}

fn detect_mime(fname: &str) -> String {
    let lower = fname.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else {
        "application/octet-stream"
    }
    .to_string()
}

/// Seals `bytes` via channel- and sender-bound E2EE ChaCha20-Poly1305 (`CCORDATT5`) and posts
/// the prepared upload onto `bg_tx`, waking the UI event loop cleanly from a background thread.
pub fn seal_and_send_upload_op(
    channel_id: ChannelId,
    sender_id: cescord_proto::UserId,
    tid: u64,
    fname: String,
    bytes: &[u8],
    bg_tx: &mpsc::UnboundedSender<BgOpResult>,
    wakeup: &crate::core::state::WakeupSlot,
) {
    let op = (|| -> Result<BgOpResult, String> {
        if bytes.is_empty() || bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err("Ukuran file harus antara 1 byte sampai 8 MiB.".into());
        }
        let mime = detect_mime(&fname);
        let original_size_bytes = bytes.len() as u64;
        let (cipher_bytes, file_key, file_nonce) =
            encrypt_attachment_bytes(bytes, channel_id, sender_id)?;
        let expected_blake3 = *blake3::hash(&cipher_bytes).as_bytes();
        let ticket = crate::net::EncryptedUploadTicket {
            transfer_id: tid,
            channel_id,
            sender_id,
            original_filename: fname,
            mime,
            original_size_bytes,
            file_key,
            file_nonce,
        };
        Ok(BgOpResult::PreparedUpload {
            ticket,
            cipher_bytes,
            expected_blake3,
        })
    })();

    match op {
        Ok(res) => {
            let _ = bg_tx.send(res);
        }
        Err(e) => {
            let _ = bg_tx.send(BgOpResult::Error(e));
        }
    }
    if let Ok(g) = wakeup.read()
        && let Some(cb) = g.as_ref()
    {
        cb();
    }
}

/// Validates file size upfront via metadata, then offloads file I/O + E2EE ChaCha20-Poly1305 encryption
/// onto the blocking worker pool so large attachments never freeze the UI frame loop.
pub fn upload_file_for_session(sess: &mut ActiveSession, path: &Path) {
    let md = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            let _ = sess
                .bg_tx
                .send(BgOpResult::Error(format!("Gagal mengakses file: {e}")));
            sess.notify_wakeup();
            return;
        }
    };
    if md.len() == 0 || md.len() as usize > MAX_ATTACHMENT_BYTES {
        let _ = sess.bg_tx.send(BgOpResult::Error(
            "Ukuran file harus antara 1 byte sampai 8 MiB.".into(),
        ));
        sess.notify_wakeup();
        return;
    }

    let channel_id = sess.selected_channel;
    let sender_id = sess.me.id;
    let tid = sess.next_transfer_id;
    sess.next_transfer_id += 1;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.bin")
        .to_string();

    let path_owned = path.to_path_buf();
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);

    sess.rt_handle
        .spawn_blocking(move || match std::fs::read(&path_owned) {
            Ok(bytes) => {
                seal_and_send_upload_op(channel_id, sender_id, tid, fname, &bytes, &tx, &wakeup);
            }
            Err(e) => {
                let _ = tx.send(BgOpResult::Error(format!("Gagal baca file: {e}")));
                if let Ok(g) = wakeup.read()
                    && let Some(cb) = g.as_ref()
                {
                    cb();
                }
            }
        });
}

fn verified_sender_keys(sess: &ActiveSession, sender_id: UserId) -> Option<PublicIdentityKeys> {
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

fn insert_sorted_unique_msg(list: &mut Vec<DecryptedChatMessage>, incoming: DecryptedChatMessage) {
    if let Some(existing) = list.iter_mut().find(|m| m.id == incoming.id) {
        if incoming.locked_notice.is_none() || existing.locked_notice.is_some() {
            *existing = incoming;
        }
        return;
    }
    list.push(incoming);
    list.sort_by_key(|m| m.id);
}

struct HistoryDecryptJob {
    raw: EncryptedChatMessage,
    epoch_key: ChannelEpochKey,
    sender_keys: PublicIdentityKeys,
}

/// Routes historical messages (`OlderMessages` / `DmOpened`) without touching the live `ReplayWindow`:
/// ready E2EE batches run signature verification (`Ed25519 + ML-DSA-65`) + AEAD off the UI thread.
pub fn ingest_history_batch(
    sess: &mut ActiveSession,
    ch_id: ChannelId,
    messages: Vec<EncryptedChatMessage>,
) {
    let mut jobs = Vec::new();
    let mut immediate = Vec::new();
    let mut wait_queue = sess.pending_history_raw.remove(&ch_id).unwrap_or_default();

    for raw in messages {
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
                immediate.push(build_decrypted_msg(&raw, body, None, None, locked));
            }
            MessageBody::E2ee(env) => {
                if let Some(epoch_key) = sess.keyring.get_key(raw.channel_id, env.epoch).cloned() {
                    if let Some(sender_keys) = verified_sender_keys(sess, raw.sender_id) {
                        jobs.push(HistoryDecryptJob {
                            raw,
                            epoch_key,
                            sender_keys,
                        });
                    } else if sess.peer_trust.has_conflict(raw.sender_id) {
                        immediate.push(build_decrypted_msg(
                            &raw,
                            String::new(),
                            None,
                            None,
                            Some("DITOLAK: Konflik kunci identitas TOFU pengirim pesan!".into()),
                        ));
                    } else if wait_queue.len() < MAX_PENDING_DECRYPT_QUEUE
                        && !wait_queue.iter().any(|w| w.id == raw.id)
                    {
                        wait_queue.push(raw);
                    }
                } else if sess
                    .epoch_rosters
                    .contains_key(&(raw.channel_id, env.epoch))
                {
                    immediate.push(build_decrypted_msg(
                        &raw,
                        String::new(),
                        None,
                        None,
                        Some(format!(
                            "[Pesan terenkripsi Epoch #{} — kunci tidak dibagikan ke sesi Anda]",
                            env.epoch
                        )),
                    ));
                } else if wait_queue.len() < MAX_PENDING_DECRYPT_QUEUE
                    && !wait_queue.iter().any(|w| w.id == raw.id)
                {
                    wait_queue.push(raw);
                }
            }
        }
    }

    if !wait_queue.is_empty() {
        sess.pending_history_raw.insert(ch_id, wait_queue);
    }
    if !immediate.is_empty() {
        let list = sess.messages.entry(ch_id).or_default();
        for dec in immediate {
            insert_sorted_unique_msg(list, dec);
        }
        sess.trim_channel_messages(ch_id, MAX_CHANNEL_HISTORY_CACHE);
    }
    if !jobs.is_empty() {
        let tx = sess.bg_tx.clone();
        let wakeup = Arc::clone(&sess.wakeup);
        sess.rt_handle.spawn_blocking(move || {
            let mut decoded = Vec::with_capacity(jobs.len());
            let mut unlocked_attachments = Vec::new();
            for job in jobs {
                let MessageBody::E2ee(ref env) = job.raw.payload else {
                    continue;
                };
                match open_chat_payload_stateless(
                    &job.epoch_key,
                    &job.sender_keys,
                    job.raw.sender_id,
                    env,
                ) {
                    Ok(plain) => {
                        let valid_att = validated_attachment(
                            plain.attachment,
                            job.raw.channel_id,
                            job.raw.sender_id,
                        );
                        if let Some(ref att) = valid_att {
                            unlocked_attachments.push((att.meta.hash, att.clone()));
                        }
                        decoded.push(build_decrypted_msg(
                            &job.raw,
                            plain.body,
                            plain.reply_to,
                            valid_att,
                            None,
                        ));
                    }
                    Err(e) => {
                        decoded.push(build_decrypted_msg(
                            &job.raw,
                            String::new(),
                            None,
                            None,
                            Some(e),
                        ));
                    }
                }
            }
            let _ = tx.send(BgOpResult::HistoryBatchDecrypted {
                channel_id: ch_id,
                messages: decoded,
                unlocked_attachments,
            });
            if let Ok(g) = wakeup.read()
                && let Some(cb) = g.as_ref()
            {
                cb();
            }
        });
    }
}

pub fn retry_pending_history(sess: &mut ActiveSession, ch_id: ChannelId) {
    if let Some(waiting) = sess.pending_history_raw.remove(&ch_id)
        && !waiting.is_empty()
    {
        ingest_history_batch(sess, ch_id, waiting);
    }
}

pub fn retry_pending_history_all(sess: &mut ActiveSession) {
    let cids: Vec<ChannelId> = sess.pending_history_raw.keys().copied().collect();
    for cid in cids {
        retry_pending_history(sess, cid);
    }
}

pub fn merge_decrypted_history_batch(
    sess: &mut ActiveSession,
    channel_id: ChannelId,
    messages: Vec<DecryptedChatMessage>,
    unlocked_attachments: Vec<([u8; 32], EncryptedAttachmentRef)>,
) {
    if !sess.channels.iter().any(|c| c.id == channel_id) {
        return;
    }
    for (hash, att) in unlocked_attachments {
        sess.attachment_keys.insert(hash, att);
    }
    let list = sess.messages.entry(channel_id).or_default();
    let mut existing_ids: HashSet<MessageId> = list.iter().map(|m| m.id).collect();
    for msg in messages {
        if existing_ids.contains(&msg.id) {
            if let Some(slot) = list.iter_mut().find(|m| m.id == msg.id)
                && (msg.locked_notice.is_none() || slot.locked_notice.is_some())
            {
                *slot = msg;
            }
        } else {
            existing_ids.insert(msg.id);
            list.push(msg);
        }
    }
    list.sort_by_key(|m| m.id);
    sess.trim_channel_messages(channel_id, MAX_CHANNEL_HISTORY_CACHE);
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
                sess.trim_channel_messages(ch_id, MAX_CHANNEL_MESSAGES);
            }
            Err(r) => still_waiting.push(*r),
        }
    }
    sess.pending_decrypt_raw = still_waiting;

    let edit_drained = std::mem::take(&mut sess.pending_edit_retries);
    for item in edit_drained {
        if item.channel_id != ch_id {
            sess.pending_edit_retries.push(item);
            continue;
        }
        decrypt_edit_into_message(
            sess,
            item.channel_id,
            item.message_id,
            item.edited_at_ms,
            item.envelope,
        );
    }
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
                match open_chat_payload_stateless(&key, &sender_keys, sender_id, &envelope) {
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
            {
                msg.edited_at_ms = Some(edited_at_ms);
                msg.body = plain.body;
                msg.attachment = valid_att;
                msg.locked_notice = None;
            }
        }
        Ok(None) => {
            if sess.pending_edit_retries.len() < MAX_PENDING_DECRYPT_QUEUE {
                sess.pending_edit_retries.push(PendingEditRetry {
                    channel_id,
                    message_id,
                    edited_at_ms,
                    envelope,
                });
            }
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
        meta.mime = ticket.mime.clone();
        let att_ref = EncryptedAttachmentRef {
            meta,
            channel_id: ticket.channel_id,
            sender_id: ticket.sender_id,
            file_key: ticket.file_key,
            file_nonce: ticket.file_nonce,
        };
        sess.attachment_keys
            .insert(att_ref.meta.hash, att_ref.clone());
        sess.pending_attachment = Some((ticket.channel_id, ticket.original_filename, att_ref));
    }
}

/// Decrypts attachment ciphertext using E2EE-authenticated `att_ref.meta.{filename, mime}`
/// (never trusting plaintext server metadata strings) and decodes images asynchronously
/// with decompression bomb dimension guards.
pub fn handle_attachment_data(
    sess: &mut ActiveSession,
    hash: [u8; 32],
    bytes: Vec<u8>,
    save_dialogs: &mut Vec<(String, Vec<u8>)>,
) -> bool {
    let Some(att_ref) = sess.attachment_keys.get(&hash).cloned() else {
        return false;
    };
    let Ok(plain_bytes) = decrypt_attachment_bytes(
        &bytes,
        &att_ref.file_key,
        &att_ref.file_nonce,
        att_ref.channel_id,
        att_ref.sender_id,
    ) else {
        return false;
    };

    let trusted_filename = att_ref.meta.filename;
    let trusted_mime = att_ref.meta.mime;

    sess.insert_downloaded_file(hash, trusted_filename.clone(), plain_bytes.clone());
    if sess.pending_save_dialog_hash == Some(hash) {
        sess.pending_save_dialog_hash = None;
        save_dialogs.push((trusted_filename, plain_bytes.clone()));
    }

    if trusted_mime.starts_with("image/") {
        let tx = sess.bg_tx.clone();
        let wakeup = Arc::clone(&sess.wakeup);
        sess.rt_handle.spawn_blocking(move || {
            if let Ok(reader) = ImageReader::new(Cursor::new(&plain_bytes)).with_guessed_format()
                && let Ok((w, h)) = reader.into_dimensions()
                && w > 0
                && h > 0
                && w <= MAX_IMAGE_DIM
                && h <= MAX_IMAGE_DIM
                && (w as u64).saturating_mul(h as u64) <= MAX_IMAGE_PIXELS
                && let Ok(img) = image::load_from_memory(&plain_bytes)
            {
                let rgba = img.to_rgba8();
                let _ = tx.send(BgOpResult::ImageDecoded(DecodedImageReady {
                    hash,
                    width: rgba.width(),
                    height: rgba.height(),
                    rgba: rgba.into_raw(),
                }));
                if let Ok(g) = wakeup.read()
                    && let Some(cb) = g.as_ref()
                {
                    cb();
                }
            }
        });
    }
    true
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
            let Some(sender_keys) = verified_sender_keys(sess, raw.sender_id) else {
                if sess.peer_trust.has_conflict(raw.sender_id) {
                    return Ok(build_decrypted_msg(
                        raw,
                        String::new(),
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
                    Some("DITOLAK: Replay / sequence pesan duplikat.".into()),
                ));
            }
            match open_chat_payload_stateless(&key, &sender_keys, raw.sender_id, env) {
                Ok(plain) => {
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
                        valid_att,
                        None,
                    ))
                }
                Err(e) => Ok(build_decrypted_msg(raw, String::new(), None, None, Some(e))),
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

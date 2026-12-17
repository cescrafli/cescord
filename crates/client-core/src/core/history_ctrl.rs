use crate::core::chat_ctrl::{
    MAX_CHANNEL_MESSAGES, MAX_PENDING_DECRYPT_QUEUE, build_decrypted_msg,
    decrypt_edit_into_message, decrypt_live_msg, insert_sorted_unique_msg, merge_message_slot,
    validated_attachment, verified_sender_keys,
};
use crate::core::state::{ActiveSession, BgOpResult, DecryptedHistoryItem};
use cescord_crypto::e2ee_text::{ChatOpContext, open_chat_payload_stateless};
use cescord_crypto::group_keys::ChannelEpochKey;
use cescord_proto::{
    ChannelId, EncryptedAttachmentRef, EncryptedChatMessage, MessageBody, MessageId,
    PublicIdentityKeys,
};
use std::collections::HashSet;
use std::sync::Arc;

const MAX_CHANNEL_HISTORY_CACHE: usize = 1200;

struct HistoryDecryptJob {
    raw: EncryptedChatMessage,
    epoch_key: ChannelEpochKey,
    sender_keys: PublicIdentityKeys,
}

/// Routes historical messages (`OlderMessages` / `DmOpened`) without touching the live `ReplayWindow`:
/// ready E2EE batches run signature verification (`Ed25519 + ML-DSA-65`) + operation-bound AEAD off the UI thread.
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
                immediate.push(build_decrypted_msg(&raw, 0, body, None, None, None, locked));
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
                            env.edit_revision,
                            String::new(),
                            None,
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
                        env.edit_revision,
                        String::new(),
                        None,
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
            let mut items = Vec::with_capacity(jobs.len());
            let mut unlocked_attachments = Vec::new();
            for job in jobs {
                let MessageBody::E2ee(ref env) = job.raw.payload else {
                    continue;
                };
                let op_ctx = if job.raw.edited_at_ms.is_some() || env.edit_revision > 0 {
                    ChatOpContext::Edit {
                        message_id: job.raw.id,
                        edit_revision: env.edit_revision,
                    }
                } else {
                    ChatOpContext::New
                };
                let env_rev = env.edit_revision;
                let env_signed_ms = env.signed_at_unix_ms;
                match open_chat_payload_stateless(
                    &job.epoch_key,
                    &job.sender_keys,
                    job.raw.sender_id,
                    op_ctx,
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
                        let is_edited = job.raw.edited_at_ms.is_some() || env_rev > 0;
                        let new_seq_proof = if !is_edited {
                            Some((env.epoch, env.sender_instance_id, env.sender_seq))
                        } else {
                            None
                        };
                        let edit_proof = if is_edited && env_rev > 0 {
                            Some((env_rev, env_signed_ms))
                        } else {
                            None
                        };
                        let mut dec_msg = build_decrypted_msg(
                            &job.raw,
                            env_rev,
                            plain.body,
                            plain.reply_to,
                            plain.reply_preview,
                            valid_att,
                            None,
                        );
                        if is_edited {
                            dec_msg.edited_at_ms = Some(env_signed_ms);
                        }
                        items.push(DecryptedHistoryItem {
                            msg: dec_msg,
                            new_seq_proof,
                            edit_proof,
                        });
                    }
                    Err(e) => items.push(DecryptedHistoryItem {
                        msg: build_decrypted_msg(
                            &job.raw,
                            env_rev,
                            String::new(),
                            None,
                            None,
                            None,
                            Some(e),
                        ),
                        new_seq_proof: None,
                        edit_proof: None,
                    }),
                }
            }
            let _ = tx.send(BgOpResult::HistoryBatchDecrypted {
                channel_id: ch_id,
                items,
                unlocked_attachments,
            });
            crate::notify_wakeup_slot(&wakeup);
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
    items: Vec<DecryptedHistoryItem>,
    unlocked_attachments: Vec<([u8; 32], EncryptedAttachmentRef)>,
) {
    if !sess.channels.iter().any(|c| c.id == channel_id) {
        return;
    }
    for (hash, att) in unlocked_attachments {
        sess.attachment_keys.insert(hash, att);
    }

    let mut verified_msgs = Vec::with_capacity(items.len());
    let mut edit_ledger_updates = Vec::new();
    for mut item in items {
        let incoming_rev = item
            .edit_proof
            .map(|(r, _)| r)
            .unwrap_or(item.msg.edit_revision);
        let incoming_ts = item.edit_proof.map(|(_, t)| t).unwrap_or(0);
        if item.msg.locked_notice.is_none()
            && let Some(&(ledger_rev, ledger_ts)) =
                sess.edit_revisions.get(&(channel_id, item.msg.id))
            && (incoming_rev < ledger_rev
                || (incoming_rev == ledger_rev && ledger_rev > 0 && incoming_ts != ledger_ts))
        {
            item.msg.body.clear();
            item.msg.attachment = None;
            item.msg.reply_to = None;
            item.msg.reply_preview = None;
            item.msg.locked_notice = Some(format!(
                "DITOLAK: Server mencoba rollback pesan ke revisi #{incoming_rev} (lokal #{ledger_rev})."
            ));
        } else if let Some((rev, ts)) = item.edit_proof
            && item.msg.locked_notice.is_none()
            && rev > 0
        {
            sess.edit_revisions
                .insert((channel_id, item.msg.id), (rev, ts));
            edit_ledger_updates.push((channel_id, item.msg.id, rev, ts));
        }

        if let Some((ep, inst, seq)) = item.new_seq_proof
            && item.msg.locked_notice.is_none()
            && let Err(err) = sess.verify_and_record_history_seq(
                channel_id,
                ep,
                item.msg.sender_id,
                inst,
                item.msg.id,
                seq,
            )
        {
            item.msg.body.clear();
            item.msg.attachment = None;
            item.msg.reply_to = None;
            item.msg.reply_preview = None;
            item.msg.locked_notice = Some(err);
        }
        verified_msgs.push(item.msg);
    }

    if !edit_ledger_updates.is_empty()
        && let Some(ref st) = sess.trust_store
    {
        let store = Arc::clone(st);
        let scope = sess.server_scope.clone();
        sess.rt_handle.spawn_blocking(move || {
            let _ = store.record_edit_revisions_batch(&scope, &edit_ledger_updates);
        });
    }

    let list = sess.messages.entry(channel_id).or_default();
    let mut existing_ids: HashSet<MessageId> = list.iter().map(|m| m.id).collect();
    for msg in verified_msgs {
        if existing_ids.contains(&msg.id) {
            if let Some(slot) = list.iter_mut().find(|m| m.id == msg.id) {
                merge_message_slot(slot, msg);
            }
        } else {
            existing_ids.insert(msg.id);
            list.push(msg);
        }
    }
    list.sort_by_key(|m| m.id);
    sess.trim_channel_messages(channel_id, MAX_CHANNEL_HISTORY_CACHE);

    // Replay any live edits that arrived while this channel's history batch was decrypting off-thread.
    let edit_drained = std::mem::take(&mut sess.pending_edit_retries);
    for item in edit_drained {
        if item.channel_id != channel_id {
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
                insert_sorted_unique_msg(sess.messages.entry(ch_id).or_default(), dec);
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

use crate::core::history_ctrl::merge_decrypted_history_batch;
use crate::core::state::{ActiveSession, BgOpResult, DecodedImageReady, QueuedE2eeWrite};
use crate::image_guard::decode_guarded_image;
use cescord_crypto::e2ee_text::{decrypt_attachment_bytes, encrypt_attachment_bytes};
use cescord_proto::{
    ChannelId, ControlClientFrame, EncryptedAttachmentRef, MAX_ATTACHMENT_BYTES, UserId,
};
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const MAX_INFLIGHT_DOWNLOADS: usize = 8;
const MAX_WIRE_CONCURRENT_DOWNLOADS: usize = 2;
const DOWNLOAD_TTL: Duration = Duration::from_secs(60);
const DOWNLOAD_RETRY_COOLDOWN: Duration = Duration::from_secs(15);

fn image_decode_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(2)))
}

pub fn detect_mime(fname: &str) -> String {
    let lower = fname.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else {
        "application/octet-stream"
    }
    .to_string()
}

/// Opens and reads up to `max_bytes` without TOCTOU metadata races against growing files.
pub fn read_bounded_attachment_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("Failed to open file: {e}"))?;
    let mut limited = file.take(max_bytes as u64 + 1);
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read file: {e}"))?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err("File size must be between 1 byte and 8 MiB.".into());
    }
    Ok(bytes)
}

/// Drains queued outgoing messages after epoch creation fails and restores the latest draft backup
/// if the composer is currently empty so user text is never silently lost.
pub fn fail_pending_outgoing_for_channel(sess: &mut ActiveSession, cid: ChannelId) {
    let Some(queued) = sess.history.pending_outgoing.remove(&cid) else {
        return;
    };
    if sess.selected_channel == cid
        && sess.ui.draft.is_empty()
        && sess.transfers.pending_attachment.is_none()
    {
        for item in queued.into_iter().rev() {
            if let QueuedE2eeWrite::New {
                backup: Some(b), ..
            } = item
            {
                sess.ui.draft = b.raw_draft;
                sess.ui.reply_to = b.reply_to;
                sess.transfers.pending_attachment = b.attachment;
                break;
            }
        }
    }
}

/// Seals `bytes` via channel- and sender-bound E2EE ChaCha20-Poly1305 (`CCORDATT4`) and posts
/// the prepared upload onto `bg_tx`, waking the UI event loop cleanly from a background thread.
pub fn seal_and_send_upload_op(
    channel_id: ChannelId,
    sender_id: UserId,
    tid: u64,
    fname: String,
    bytes: &[u8],
    bg_tx: &crate::core::bounded_queue::BgOpSender,
    wakeup: &crate::core::state::WakeupSlot,
) {
    let op = (|| -> Result<BgOpResult, String> {
        if bytes.is_empty() || bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err("File size must be between 1 byte and 8 MiB.".into());
        }
        let mime = detect_mime(&fname);
        let original_size_bytes = bytes.len() as u64;
        let (cipher_bytes, file_key, file_nonce) =
            encrypt_attachment_bytes(bytes, channel_id, sender_id).map_err(|e| e.to_string())?;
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
            started_at: Instant::now(),
        };
        Ok(BgOpResult::PreparedUpload {
            ticket,
            cipher_bytes,
            expected_blake3,
        })
    })();

    let _ = match op {
        Ok(res) => bg_tx.send_worker_blocking(res),
        Err(e) => bg_tx.send_worker_blocking(BgOpResult::Error(e)),
    };
    crate::notify_wakeup_slot(wakeup);
}

/// Offloads bounded file I/O + E2EE ChaCha20-Poly1305 encryption (`CCORDATT4`) onto the worker pool.
pub fn upload_file_for_session(sess: &mut ActiveSession, path: &Path) {
    let channel_id = sess.selected_channel;
    let sender_id = sess.me.id;
    let tid = sess.transfers.next_transfer_id;
    sess.transfers.next_transfer_id += 1;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.bin")
        .to_string();

    let path_owned = path.to_path_buf();
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);

    sess.rt_handle.spawn_blocking(move || {
        match read_bounded_attachment_file(&path_owned, MAX_ATTACHMENT_BYTES) {
            Ok(bytes) => {
                seal_and_send_upload_op(channel_id, sender_id, tid, fname, &bytes, &tx, &wakeup);
            }
            Err(e) => {
                let _ = tx.send_worker_blocking(BgOpResult::Error(e));
                crate::notify_wakeup_slot(&wakeup);
            }
        }
    });
}

pub fn handle_attachment_uploaded(
    sess: &mut ActiveSession,
    transfer_id: u64,
    mut meta: cescord_proto::AttachmentMeta,
) {
    if let Some(ticket) = sess.transfers.pending_uploads.remove(&transfer_id) {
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
        sess.transfers
            .insert_attachment_key(att_ref.meta.hash, att_ref.clone());
        sess.transfers.pending_attachment =
            Some((ticket.channel_id, ticket.original_filename.clone(), att_ref));
    }
}

pub fn prune_stale_downloads(sess: &mut ActiveSession) {
    let mut expired = Vec::new();
    sess.transfers
        .inflight_downloads
        .retain(|hash, (_, _, ts)| {
            let keep = ts.elapsed() < DOWNLOAD_TTL;
            if !keep {
                expired.push(*hash);
            }
            keep
        });
    sess.transfers.wire_downloads_inflight.retain(|hash, ts| {
        let keep = ts.elapsed() < DOWNLOAD_TTL;
        if !keep && !expired.contains(hash) {
            expired.push(*hash);
        }
        keep
    });
    sess.transfers
        .failed_attachments
        .retain(|_, ts| ts.elapsed() < DOWNLOAD_RETRY_COOLDOWN);
    sess.transfers
        .pending_uploads
        .retain(|_, t| t.started_at.elapsed() < DOWNLOAD_TTL * 2);
    sess.transfers.decrypting_attachments.retain(|hash, ts| {
        let keep = ts.elapsed() < DOWNLOAD_TTL;
        if !keep && !expired.contains(hash) {
            expired.push(*hash);
        }
        keep
    });
    sess.transfers
        .decoding_images
        .retain(|_, ts| ts.elapsed() < DOWNLOAD_TTL);
    for h in &expired {
        sess.transfers.requested_attachments.remove(h);
        sess.transfers.pending_save_dialogs.remove(h);
    }
    if !expired.is_empty() {
        pump_download_queue(sess);
    }
}

pub fn enqueue_attachment_download(sess: &mut ActiveSession, hash: [u8; 32], save_dialog: bool) {
    if save_dialog {
        sess.transfers.pending_save_dialogs.insert(hash);
        sess.transfers.failed_attachments.remove(&hash);
    } else if sess
        .transfers
        .failed_attachments
        .get(&hash)
        .is_some_and(|ts| ts.elapsed() < DOWNLOAD_RETRY_COOLDOWN)
    {
        return;
    }

    let already_active = sess.transfers.wire_downloads_inflight.contains_key(&hash)
        || sess.transfers.inflight_downloads.contains_key(&hash)
        || sess.transfers.decrypting_attachments.contains_key(&hash);
    let newly_requested = sess.transfers.requested_attachments.insert(hash);
    if !already_active {
        if save_dialog {
            sess.transfers.download_queue.retain(|&h| h != hash);
            sess.transfers.download_queue.push_front(hash);
        } else if newly_requested {
            sess.transfers.download_queue.push_back(hash);
        }
    }
    pump_download_queue(sess);
}

pub fn ensure_inline_image_ready(sess: &mut ActiveSession, hash: [u8; 32]) {
    if sess.transfers.decrypting_attachments.contains_key(&hash)
        || sess.transfers.decoding_images.contains_key(&hash)
        || sess.transfers.undecodable_images.contains(&hash)
    {
        return;
    }
    if let Some((_, plain_bytes)) = sess.transfers.file_downloads.get(&hash) {
        let data = plain_bytes.clone();
        let tx = sess.bg_tx.clone();
        let wakeup = Arc::clone(&sess.wakeup);
        sess.transfers.decoding_images.insert(hash, Instant::now());
        let sem = Arc::clone(image_decode_semaphore());
        sess.rt_handle.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                let _ = tx
                    .send_worker_async(BgOpResult::ImageDecodeFailed { hash })
                    .await;
                crate::notify_wakeup_slot(&wakeup);
                return;
            };
            let decoded = tokio::task::spawn_blocking(move || decode_guarded_image(hash, &data))
                .await
                .ok()
                .flatten();
            let op = match decoded {
                Some(img) => BgOpResult::ImageDecoded(img),
                None => BgOpResult::ImageDecodeFailed { hash },
            };
            let _ = tx.send_worker_async(op).await;
            crate::notify_wakeup_slot(&wakeup);
        });
        return;
    }
    if sess.transfers.requested_attachments.contains(&hash)
        || sess.transfers.wire_downloads_inflight.contains_key(&hash)
        || sess.transfers.inflight_downloads.contains_key(&hash)
        || sess
            .transfers
            .failed_attachments
            .get(&hash)
            .is_some_and(|ts| ts.elapsed() < DOWNLOAD_RETRY_COOLDOWN)
    {
        return;
    }
    enqueue_attachment_download(sess, hash, false);
}

pub fn pump_download_queue(sess: &mut ActiveSession) {
    while sess.transfers.wire_downloads_inflight.len() < MAX_WIRE_CONCURRENT_DOWNLOADS {
        let Some(next_hash) = sess.transfers.download_queue.pop_front() else {
            break;
        };
        if !sess.transfers.requested_attachments.contains(&next_hash)
            || sess
                .transfers
                .wire_downloads_inflight
                .contains_key(&next_hash)
        {
            continue;
        }
        sess.transfers
            .wire_downloads_inflight
            .insert(next_hash, Instant::now());
        sess.conn
            .send(ControlClientFrame::DownloadAttachment { hash: next_hash });
    }
}

pub fn handle_download_start(sess: &mut ActiveSession, hash: [u8; 32], total_bytes: u64) {
    prune_stale_downloads(sess);
    let authorized = sess.transfers.requested_attachments.contains(&hash)
        || sess.transfers.pending_save_dialogs.contains(&hash);
    if !authorized {
        return;
    }
    if sess.transfers.inflight_downloads.len() >= MAX_INFLIGHT_DOWNLOADS
        && !sess.transfers.inflight_downloads.contains_key(&hash)
    {
        sess.transfers.wire_downloads_inflight.remove(&hash);
        sess.transfers.requested_attachments.remove(&hash);
        sess.transfers.pending_save_dialogs.remove(&hash);
        pump_download_queue(sess);
        return;
    }
    if total_bytes == 0 || (total_bytes as usize) > MAX_ATTACHMENT_BYTES + 64 {
        sess.transfers.wire_downloads_inflight.remove(&hash);
        sess.transfers.requested_attachments.remove(&hash);
        sess.transfers
            .failed_attachments
            .insert(hash, Instant::now());
        sess.transfers.pending_save_dialogs.remove(&hash);
        pump_download_queue(sess);
        return;
    }
    let cap = (total_bytes as usize).min(cescord_proto::ATTACHMENT_DOWNLOAD_CHUNK_SIZE);
    sess.transfers.inflight_downloads.insert(
        hash,
        (
            total_bytes as usize,
            Vec::with_capacity(cap),
            Instant::now(),
        ),
    );
}

pub fn handle_download_chunk(sess: &mut ActiveSession, hash: [u8; 32], data: Vec<u8>) {
    if let Some((expected, buf, last_active)) = sess.transfers.inflight_downloads.get_mut(&hash) {
        if let Some(t) = sess.transfers.wire_downloads_inflight.get_mut(&hash) {
            *t = Instant::now();
        }
        if buf.len().saturating_add(data.len()) <= *expected {
            buf.extend_from_slice(&data);
            *last_active = Instant::now();
        } else {
            sess.transfers.inflight_downloads.remove(&hash);
            sess.transfers.wire_downloads_inflight.remove(&hash);
            sess.transfers.requested_attachments.remove(&hash);
            sess.transfers
                .failed_attachments
                .insert(hash, Instant::now());
            sess.transfers.pending_save_dialogs.remove(&hash);
            pump_download_queue(sess);
        }
    }
}

pub fn handle_download_failed(
    sess: &mut ActiveSession,
    hash: [u8; 32],
    reason: String,
    banner: &mut Option<(String, bool)>,
) {
    sess.transfers.inflight_downloads.remove(&hash);
    sess.transfers.wire_downloads_inflight.remove(&hash);
    sess.transfers.requested_attachments.remove(&hash);
    sess.transfers.decoding_images.remove(&hash);
    sess.transfers
        .failed_attachments
        .insert(hash, Instant::now());
    sess.schedule_paced_wakeup(DOWNLOAD_RETRY_COOLDOWN);
    sess.transfers.pending_save_dialogs.remove(&hash);
    *banner = Some((reason, true));
    pump_download_queue(sess);
}

pub fn handle_download_end(sess: &mut ActiveSession, hash: [u8; 32]) {
    sess.transfers.wire_downloads_inflight.remove(&hash);
    let want_save = sess.transfers.pending_save_dialogs.remove(&hash);

    let Some((expected, cipher_bytes, _)) = sess.transfers.inflight_downloads.remove(&hash) else {
        sess.transfers.requested_attachments.remove(&hash);
        pump_download_queue(sess);
        return;
    };

    if cipher_bytes.len() != expected {
        sess.transfers.requested_attachments.remove(&hash);
        sess.transfers
            .failed_attachments
            .insert(hash, Instant::now());
        pump_download_queue(sess);
        return;
    }

    let Some(att_ref) = sess.transfers.get_attachment_key(&hash).cloned() else {
        sess.transfers.requested_attachments.remove(&hash);
        sess.transfers
            .failed_attachments
            .insert(hash, Instant::now());
        pump_download_queue(sess);
        return;
    };

    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);
    let is_image = att_ref.meta.mime.starts_with("image/");
    let now = Instant::now();
    sess.transfers.decrypting_attachments.insert(hash, now);
    if is_image {
        sess.transfers.decoding_images.insert(hash, now);
    }

    let sem = Arc::clone(image_decode_semaphore());
    sess.rt_handle.spawn(async move {
        let dec = tokio::task::spawn_blocking(move || {
            decrypt_attachment_bytes(
                &cipher_bytes,
                &att_ref.file_key,
                &att_ref.file_nonce,
                att_ref.channel_id,
                att_ref.sender_id,
            )
            .map(|plain| (Zeroizing::new(plain), att_ref.meta.filename.clone()))
            .map_err(|e| e.to_string())
        })
        .await;

        let op = match dec {
            Ok(Ok((plain_bytes, filename))) => {
                // Move Zeroizing<Vec<u8>> into the decode closure and back to avoid cloning 8 MiB.
                let (plain_bytes, decoded_image) = if is_image {
                    if let Ok(_permit) = sem.acquire_owned().await {
                        match tokio::task::spawn_blocking(move || {
                            let img = decode_guarded_image(hash, &plain_bytes);
                            (plain_bytes, img)
                        })
                        .await
                        {
                            Ok(pair) => pair,
                            Err(_) => {
                                let _ = tx
                                    .send_worker_async(BgOpResult::AttachmentDecryptFailed {
                                        hash,
                                        reason: "Image preview worker failed.".into(),
                                    })
                                    .await;
                                crate::notify_wakeup_slot(&wakeup);
                                return;
                            }
                        }
                    } else {
                        (plain_bytes, None)
                    }
                } else {
                    (plain_bytes, None)
                };
                BgOpResult::AttachmentDecrypted {
                    hash,
                    filename,
                    plain_bytes,
                    decoded_image,
                    open_save_dialog: want_save,
                }
            }
            Ok(Err(reason)) => BgOpResult::AttachmentDecryptFailed { hash, reason },
            Err(e) => BgOpResult::AttachmentDecryptFailed {
                hash,
                reason: format!("Attachment decrypt worker error: {e}"),
            },
        };
        let _ = tx.send_worker_async(op).await;
        crate::notify_wakeup_slot(&wakeup);
    });
    pump_download_queue(sess);
}

pub fn handle_bg_op_result(
    sess: &mut ActiveSession,
    bg: BgOpResult,
    images: &mut Vec<DecodedImageReady>,
    save_dialogs: &mut Vec<(String, Zeroizing<Vec<u8>>)>,
    bg_errors: &mut Vec<String>,
) {
    match bg {
        BgOpResult::PreparedUpload {
            ticket,
            cipher_bytes,
            expected_blake3,
        } => {
            let tid = ticket.transfer_id;
            let conn = sess.conn.clone();
            if let Err(err) = conn.stream_prepared_upload(&ticket, cipher_bytes, expected_blake3) {
                bg_errors.push(err);
            } else {
                sess.transfers.pending_uploads.insert(tid, ticket);
            }
        }
        BgOpResult::HistoryBatchDecrypted {
            channel_id,
            items,
            unlocked_attachments,
        } => {
            merge_decrypted_history_batch(sess, channel_id, items, unlocked_attachments);
        }
        BgOpResult::AttachmentDecrypted {
            hash,
            filename,
            plain_bytes,
            decoded_image,
            open_save_dialog,
        } => {
            sess.transfers.decrypting_attachments.remove(&hash);
            sess.transfers.requested_attachments.remove(&hash);
            sess.transfers.decoding_images.remove(&hash);
            if open_save_dialog || sess.transfers.pending_save_dialogs.remove(&hash) {
                save_dialogs.push((filename.clone(), plain_bytes.clone()));
            }
            sess.transfers
                .insert_downloaded_file(hash, filename, plain_bytes);
            if let Some(img) = decoded_image {
                images.push(img);
            } else if sess
                .transfers
                .get_attachment_key(&hash)
                .is_some_and(|att| att.meta.mime.starts_with("image/"))
            {
                sess.transfers.undecodable_images.insert(hash);
            }
        }
        BgOpResult::AttachmentDecryptFailed { hash, reason } => {
            sess.transfers.decrypting_attachments.remove(&hash);
            sess.transfers.pending_save_dialogs.remove(&hash);
            sess.transfers.requested_attachments.remove(&hash);
            sess.transfers.decoding_images.remove(&hash);
            sess.transfers
                .failed_attachments
                .insert(hash, Instant::now());
            bg_errors.push(reason);
        }
        BgOpResult::ImageDecodeFailed { hash } => {
            sess.transfers.decoding_images.remove(&hash);
            sess.transfers.undecodable_images.insert(hash);
        }
        BgOpResult::ImageDecoded(img) => {
            sess.transfers.decoding_images.remove(&img.hash);
            images.push(img);
        }
        BgOpResult::AudioDevicesListed { inputs, outputs } => {
            sess.audio_inputs_cache = inputs;
            sess.audio_outputs_cache = outputs;
            sess.audio_devices_loading = false;
            sess.audio_devices_probed = true;
        }
        BgOpResult::EpochProposalReady {
            channel_id,
            proposal,
            epoch_key,
        } => {
            let ph = cescord_crypto::group_keys::group_proposal_hash(&proposal);
            if sess.e2ee.proposed_epoch_keys.len() >= 64
                && let Some(old_k) = sess.e2ee.proposed_epoch_keys.keys().next().copied()
            {
                sess.e2ee.proposed_epoch_keys.remove(&old_k);
            }
            sess.e2ee
                .proposed_epoch_keys
                .insert((channel_id, proposal.new_epoch, ph), epoch_key);
            if let Err(err) = sess
                .conn
                .try_send_checked(ControlClientFrame::ProposeGroupEpoch(*proposal))
            {
                sess.e2ee.epoch_proposal_inflight.remove(&channel_id);
                fail_pending_outgoing_for_channel(sess, channel_id);
                bg_errors.push(err);
            }
        }
        BgOpResult::EpochProposalFailed { channel_id, reason } => {
            sess.e2ee.epoch_proposal_inflight.remove(&channel_id);
            fail_pending_outgoing_for_channel(sess, channel_id);
            bg_errors.push(reason);
        }
        BgOpResult::PrekeyRotated {
            secrets,
            active_bundle,
            active_is_imported,
            imported_prekey_ids,
            grace_count,
            notice,
        } => {
            sess.e2ee.prekey_secrets = secrets;
            sess.e2ee.active_prekey = Some(active_bundle.clone());
            sess.e2ee.active_is_imported = active_is_imported;
            sess.e2ee.imported_prekey_ids = imported_prekey_ids;
            sess.e2ee.prekey_grace_count = grace_count;
            sess.e2ee.prekey_publish_confirmed = false;
            sess.e2ee.last_prekey_publish_attempt = Some(Instant::now());
            if let Err(err) = sess
                .conn
                .try_send_checked(ControlClientFrame::PublishSignedPrekey(active_bundle))
            {
                bg_errors.push(err);
            } else {
                sess.pending_banner_notice = Some(notice.unwrap_or_else(|| {
                    "Signed prekey rotated and published to the server (1 grace key kept for 24 hours)."
                        .into()
                }));
            }
        }
        BgOpResult::PrekeyFastForwardFailed(err) => {
            sess.e2ee.prekey_recovery_halted = true;
            sess.e2ee.prekey_publish_confirmed = true;
            bg_errors.push(err);
        }
        BgOpResult::EpochCachePurged { removed } => {
            sess.pending_banner_notice = Some(format!(
                "Local epoch key cache cleared ({removed} DPAPI entries removed)."
            ));
        }
        BgOpResult::Notice(msg) => {
            sess.pending_banner_notice = Some(msg);
        }
        BgOpResult::Error(err) => bg_errors.push(err),
    }
}

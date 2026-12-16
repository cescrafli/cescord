use crate::core::history_ctrl::merge_decrypted_history_batch;
use crate::core::state::{ActiveSession, BgOpResult, DecodedImageReady};
use cescord_crypto::e2ee_text::{decrypt_attachment_bytes, encrypt_attachment_bytes};
use cescord_proto::{
    ChannelId, ControlClientFrame, EncryptedAttachmentRef, MAX_ATTACHMENT_BYTES, UserId,
};
use image::ImageReader;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const MAX_INFLIGHT_DOWNLOADS: usize = 8;
const MAX_WIRE_CONCURRENT_DOWNLOADS: usize = 2;
const DOWNLOAD_TTL: Duration = Duration::from_secs(60);
const DOWNLOAD_RETRY_COOLDOWN: Duration = Duration::from_secs(15);
const MAX_IMAGE_DIM: u32 = 4096;
const MAX_IMAGE_PIXELS: u64 = 16_777_216;

pub fn detect_mime(fname: &str) -> String {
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

/// Opens and reads up to `max_bytes` without TOCTOU metadata races against growing files.
pub fn read_bounded_attachment_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("Gagal mengakses file: {e}"))?;
    let mut limited = file.take(max_bytes as u64 + 1);
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Gagal baca file: {e}"))?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err("Ukuran file harus antara 1 byte sampai 8 MiB.".into());
    }
    Ok(bytes)
}

/// Seals `bytes` via channel- and sender-bound E2EE ChaCha20-Poly1305 (`CCORDATT4`) and posts
/// the prepared upload onto `bg_tx`, waking the UI event loop cleanly from a background thread.
pub fn seal_and_send_upload_op(
    channel_id: ChannelId,
    sender_id: UserId,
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

    let _ = match op {
        Ok(res) => bg_tx.send(res),
        Err(e) => bg_tx.send(BgOpResult::Error(e)),
    };
    if let Ok(g) = wakeup.read()
        && let Some(cb) = g.as_ref()
    {
        cb();
    }
}

/// Offloads bounded file I/O + E2EE ChaCha20-Poly1305 encryption (`CCORDATT4`) onto the worker pool.
pub fn upload_file_for_session(sess: &mut ActiveSession, path: &Path) {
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

    sess.rt_handle.spawn_blocking(move || {
        match read_bounded_attachment_file(&path_owned, MAX_ATTACHMENT_BYTES) {
            Ok(bytes) => {
                seal_and_send_upload_op(channel_id, sender_id, tid, fname, &bytes, &tx, &wakeup);
            }
            Err(e) => {
                let _ = tx.send(BgOpResult::Error(e));
                if let Ok(g) = wakeup.read()
                    && let Some(cb) = g.as_ref()
                {
                    cb();
                }
            }
        }
    });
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

pub fn prune_stale_downloads(sess: &mut ActiveSession) {
    let mut expired = Vec::new();
    sess.inflight_downloads.retain(|hash, (_, _, ts)| {
        let keep = ts.elapsed() < DOWNLOAD_TTL;
        if !keep {
            expired.push(*hash);
        }
        keep
    });
    sess.wire_downloads_inflight.retain(|hash, ts| {
        let keep = ts.elapsed() < DOWNLOAD_TTL;
        if !keep && !expired.contains(hash) {
            expired.push(*hash);
        }
        keep
    });
    sess.failed_attachments
        .retain(|_, ts| ts.elapsed() < DOWNLOAD_RETRY_COOLDOWN);
    for h in &expired {
        sess.requested_attachments.remove(h);
        if sess.pending_save_dialog_hash == Some(*h) {
            sess.pending_save_dialog_hash = None;
        }
    }
    if !expired.is_empty() {
        pump_download_queue(sess);
    }
}

pub fn enqueue_attachment_download(sess: &mut ActiveSession, hash: [u8; 32], save_dialog: bool) {
    if save_dialog {
        sess.pending_save_dialog_hash = Some(hash);
        sess.failed_attachments.remove(&hash);
    } else if sess
        .failed_attachments
        .get(&hash)
        .is_some_and(|ts| ts.elapsed() < DOWNLOAD_RETRY_COOLDOWN)
    {
        return;
    }

    let already_active = sess.wire_downloads_inflight.contains_key(&hash)
        || sess.inflight_downloads.contains_key(&hash);
    let was_requested = sess
        .requested_attachments
        .insert(hash, save_dialog)
        .is_some();
    if !already_active && !was_requested {
        if save_dialog {
            sess.download_queue.push_front(hash);
        } else {
            sess.download_queue.push_back(hash);
        }
    }
    pump_download_queue(sess);
}

pub fn ensure_inline_image_ready(sess: &mut ActiveSession, hash: [u8; 32]) {
    if sess.decoding_images.contains(&hash) {
        return;
    }
    if let Some((_, plain_bytes)) = sess.file_downloads.get(&hash) {
        let data = plain_bytes.clone();
        let tx = sess.bg_tx.clone();
        let wakeup = Arc::clone(&sess.wakeup);
        sess.decoding_images.insert(hash);
        sess.rt_handle.spawn_blocking(move || {
            if let Some(decoded) = decode_guarded_image(hash, &data) {
                let _ = tx.send(BgOpResult::ImageDecoded(decoded));
            } else {
                let _ = tx.send(BgOpResult::AttachmentDecryptFailed {
                    hash,
                    reason: "Dekode gambar lampiran gagal atau melebihi batas dimensi.".into(),
                });
            }
            if let Ok(g) = wakeup.read()
                && let Some(cb) = g.as_ref()
            {
                cb();
            }
        });
        return;
    }
    if sess.requested_attachments.contains_key(&hash)
        || sess.wire_downloads_inflight.contains_key(&hash)
        || sess.inflight_downloads.contains_key(&hash)
        || sess
            .failed_attachments
            .get(&hash)
            .is_some_and(|ts| ts.elapsed() < DOWNLOAD_RETRY_COOLDOWN)
    {
        return;
    }
    enqueue_attachment_download(sess, hash, false);
}

pub fn pump_download_queue(sess: &mut ActiveSession) {
    while sess.wire_downloads_inflight.len() < MAX_WIRE_CONCURRENT_DOWNLOADS {
        let Some(next_hash) = sess.download_queue.pop_front() else {
            break;
        };
        if !sess.requested_attachments.contains_key(&next_hash)
            || sess.wire_downloads_inflight.contains_key(&next_hash)
        {
            continue;
        }
        sess.wire_downloads_inflight
            .insert(next_hash, Instant::now());
        sess.conn
            .send(ControlClientFrame::DownloadAttachment { hash: next_hash });
    }
}

pub fn handle_download_start(sess: &mut ActiveSession, hash: [u8; 32], total_bytes: u64) {
    prune_stale_downloads(sess);
    let authorized = sess.requested_attachments.contains_key(&hash)
        || sess.pending_save_dialog_hash == Some(hash);
    if !authorized {
        return;
    }
    if sess.inflight_downloads.len() >= MAX_INFLIGHT_DOWNLOADS
        && !sess.inflight_downloads.contains_key(&hash)
    {
        sess.wire_downloads_inflight.remove(&hash);
        sess.requested_attachments.remove(&hash);
        if sess.pending_save_dialog_hash == Some(hash) {
            sess.pending_save_dialog_hash = None;
        }
        pump_download_queue(sess);
        return;
    }
    if total_bytes == 0 || (total_bytes as usize) > MAX_ATTACHMENT_BYTES + 64 {
        sess.wire_downloads_inflight.remove(&hash);
        sess.requested_attachments.remove(&hash);
        sess.failed_attachments.insert(hash, Instant::now());
        if sess.pending_save_dialog_hash == Some(hash) {
            sess.pending_save_dialog_hash = None;
        }
        pump_download_queue(sess);
        return;
    }
    let cap = (total_bytes as usize).min(cescord_proto::ATTACHMENT_DOWNLOAD_CHUNK_SIZE);
    sess.inflight_downloads.insert(
        hash,
        (
            total_bytes as usize,
            Vec::with_capacity(cap),
            Instant::now(),
        ),
    );
}

pub fn handle_download_chunk(sess: &mut ActiveSession, hash: [u8; 32], data: Vec<u8>) {
    if let Some((expected, buf, last_active)) = sess.inflight_downloads.get_mut(&hash) {
        if let Some(t) = sess.wire_downloads_inflight.get_mut(&hash) {
            *t = Instant::now();
        }
        if buf.len().saturating_add(data.len()) <= *expected {
            buf.extend_from_slice(&data);
            *last_active = Instant::now();
        } else {
            sess.inflight_downloads.remove(&hash);
            sess.wire_downloads_inflight.remove(&hash);
            sess.requested_attachments.remove(&hash);
            sess.failed_attachments.insert(hash, Instant::now());
            if sess.pending_save_dialog_hash == Some(hash) {
                sess.pending_save_dialog_hash = None;
            }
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
    sess.inflight_downloads.remove(&hash);
    sess.wire_downloads_inflight.remove(&hash);
    sess.requested_attachments.remove(&hash);
    sess.decoding_images.remove(&hash);
    sess.failed_attachments.insert(hash, Instant::now());
    sess.schedule_paced_wakeup(DOWNLOAD_RETRY_COOLDOWN);
    if sess.pending_save_dialog_hash == Some(hash) {
        sess.pending_save_dialog_hash = None;
    }
    *banner = Some((reason, true));
    pump_download_queue(sess);
}

pub fn handle_download_end(sess: &mut ActiveSession, hash: [u8; 32]) {
    sess.wire_downloads_inflight.remove(&hash);
    let want_save = sess.pending_save_dialog_hash == Some(hash);
    if want_save {
        sess.pending_save_dialog_hash = None;
    }

    let Some((expected, cipher_bytes, _)) = sess.inflight_downloads.remove(&hash) else {
        sess.requested_attachments.remove(&hash);
        pump_download_queue(sess);
        return;
    };

    if cipher_bytes.len() != expected {
        sess.requested_attachments.remove(&hash);
        sess.failed_attachments.insert(hash, Instant::now());
        pump_download_queue(sess);
        return;
    }

    let Some(att_ref) = sess.attachment_keys.get(&hash).cloned() else {
        sess.requested_attachments.remove(&hash);
        sess.failed_attachments.insert(hash, Instant::now());
        pump_download_queue(sess);
        return;
    };

    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);
    let is_image = att_ref.meta.mime.starts_with("image/");
    if is_image {
        sess.decoding_images.insert(hash);
    }

    sess.rt_handle.spawn_blocking(move || {
        match decrypt_attachment_bytes(
            &cipher_bytes,
            &att_ref.file_key,
            &att_ref.file_nonce,
            att_ref.channel_id,
            att_ref.sender_id,
        ) {
            Ok(plain_bytes) => {
                let decoded_image = if is_image {
                    decode_guarded_image(hash, &plain_bytes)
                } else {
                    None
                };
                let _ = tx.send(BgOpResult::AttachmentDecrypted {
                    hash,
                    filename: att_ref.meta.filename,
                    plain_bytes,
                    decoded_image,
                    open_save_dialog: want_save,
                });
            }
            Err(reason) => {
                let _ = tx.send(BgOpResult::AttachmentDecryptFailed { hash, reason });
            }
        }
        if let Ok(g) = wakeup.read()
            && let Some(cb) = g.as_ref()
        {
            cb();
        }
    });
    pump_download_queue(sess);
}

fn decode_guarded_image(hash: [u8; 32], plain_bytes: &[u8]) -> Option<DecodedImageReady> {
    let reader = ImageReader::new(Cursor::new(plain_bytes))
        .with_guessed_format()
        .ok()?;
    let (w, h) = reader.into_dimensions().ok()?;
    if w == 0
        || h == 0
        || w > MAX_IMAGE_DIM
        || h > MAX_IMAGE_DIM
        || (w as u64).saturating_mul(h as u64) > MAX_IMAGE_PIXELS
    {
        return None;
    }
    let img = image::load_from_memory(plain_bytes).ok()?;
    let rgba = img.to_rgba8();
    Some(DecodedImageReady {
        hash,
        width: rgba.width(),
        height: rgba.height(),
        rgba: rgba.into_raw(),
    })
}

pub fn handle_bg_op_result(
    sess: &mut ActiveSession,
    bg: BgOpResult,
    images: &mut Vec<DecodedImageReady>,
    save_dialogs: &mut Vec<(String, Vec<u8>)>,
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
            conn.stream_prepared_upload(&ticket, cipher_bytes, expected_blake3);
            sess.pending_uploads.insert(tid, ticket);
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
            sess.requested_attachments.remove(&hash);
            sess.decoding_images.remove(&hash);
            if open_save_dialog {
                save_dialogs.push((filename.clone(), plain_bytes.clone()));
            }
            sess.insert_downloaded_file(hash, filename, plain_bytes);
            if let Some(img) = decoded_image {
                images.push(img);
            }
        }
        BgOpResult::AttachmentDecryptFailed { hash, reason } => {
            sess.requested_attachments.remove(&hash);
            sess.decoding_images.remove(&hash);
            sess.failed_attachments.insert(hash, Instant::now());
            bg_errors.push(reason);
        }
        BgOpResult::ImageDecoded(img) => {
            sess.decoding_images.remove(&img.hash);
            images.push(img);
        }
        BgOpResult::AudioDevicesListed { inputs, outputs } => {
            sess.audio_inputs_cache = inputs;
            sess.audio_outputs_cache = outputs;
            sess.audio_devices_loading = false;
            sess.audio_devices_probed = true;
        }
        BgOpResult::Error(err) => bg_errors.push(err),
    }
}

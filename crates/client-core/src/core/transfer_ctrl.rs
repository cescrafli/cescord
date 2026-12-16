use crate::core::chat_ctrl::{handle_attachment_data, merge_decrypted_history_batch};
use crate::core::state::{ActiveSession, BgOpResult, DecodedImageReady};
use cescord_proto::MAX_ATTACHMENT_BYTES;
use std::time::{Duration, Instant};

const MAX_INFLIGHT_DOWNLOADS: usize = 8;
const DOWNLOAD_TTL: Duration = Duration::from_secs(60);

pub fn prune_stale_downloads(sess: &mut ActiveSession) {
    let mut expired = Vec::new();
    sess.inflight_downloads.retain(|hash, (_, _, ts)| {
        let keep = ts.elapsed() < DOWNLOAD_TTL;
        if !keep {
            expired.push(*hash);
        }
        keep
    });
    for h in expired {
        sess.requested_attachments.remove(&h);
        if sess.pending_save_dialog_hash == Some(h) {
            sess.pending_save_dialog_hash = None;
        }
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
        sess.requested_attachments.remove(&hash);
        if sess.pending_save_dialog_hash == Some(hash) {
            sess.pending_save_dialog_hash = None;
        }
        return;
    }
    if total_bytes == 0 || (total_bytes as usize) > MAX_ATTACHMENT_BYTES + 64 {
        sess.requested_attachments.remove(&hash);
        if sess.pending_save_dialog_hash == Some(hash) {
            sess.pending_save_dialog_hash = None;
        }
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
        if buf.len().saturating_add(data.len()) <= *expected {
            buf.extend_from_slice(&data);
            *last_active = Instant::now();
        } else {
            sess.inflight_downloads.remove(&hash);
            sess.requested_attachments.remove(&hash);
            if sess.pending_save_dialog_hash == Some(hash) {
                sess.pending_save_dialog_hash = None;
            }
        }
    }
}

pub fn handle_download_end(
    sess: &mut ActiveSession,
    hash: [u8; 32],
    save_dialogs: &mut Vec<(String, Vec<u8>)>,
) {
    if let Some((expected, bytes, _)) = sess.inflight_downloads.remove(&hash) {
        let ok = bytes.len() == expected && handle_attachment_data(sess, hash, bytes, save_dialogs);
        if !ok {
            sess.requested_attachments.remove(&hash);
            if sess.pending_save_dialog_hash == Some(hash) {
                sess.pending_save_dialog_hash = None;
            }
        }
    }
}

pub fn handle_bg_op_result(
    sess: &mut ActiveSession,
    bg: BgOpResult,
    images: &mut Vec<DecodedImageReady>,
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
            messages,
            unlocked_attachments,
        } => {
            merge_decrypted_history_batch(sess, channel_id, messages, unlocked_attachments);
        }
        BgOpResult::ImageDecoded(img) => images.push(img),
        BgOpResult::AudioDevicesListed { inputs, outputs } => {
            sess.audio_inputs_cache = inputs;
            sess.audio_outputs_cache = outputs;
            sess.audio_devices_loading = false;
            sess.audio_devices_probed = true;
        }
        BgOpResult::Error(e) => bg_errors.push(e),
    }
}

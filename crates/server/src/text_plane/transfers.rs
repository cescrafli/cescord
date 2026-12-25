use super::{BUCKET_CAP, BUCKET_REFILL, check_cost_with_error};
use crate::audit::SecurityEventKind;
use crate::rate_limit::TokenBucket;
use crate::rooms::{OutboundTx, SharedState};
use cescord_proto::{
    ATTACHMENT_CHUNK_SIZE, ATTACHMENT_DOWNLOAD_CHUNK_SIZE, ChannelId, ControlClientFrame,
    ControlServerFrame, MAX_ATTACHMENT_BYTES, UserProfile,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const MAX_CONCURRENT_UPLOADS_PER_CONN: usize = 2;
const UPLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UPLOAD_HARD_CEILING: Duration = Duration::from_secs(15 * 60);

/// RAII byte reservation ensuring abandoned, timed-out, or dropped uploads always free global heap quota.
pub struct UploadMemoryLease {
    counter: Arc<AtomicUsize>,
    reserved: usize,
}

impl UploadMemoryLease {
    pub fn try_acquire(
        counter: &Arc<AtomicUsize>,
        global_cap: usize,
        bytes: usize,
    ) -> Result<Self, String> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(bytes);
            if next > global_cap {
                return Err(
                    "Server global in-flight upload memory cap is full; retry shortly.".into(),
                );
            }
            match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Ok(Self {
                        counter: Arc::clone(counter),
                        reserved: bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for UploadMemoryLease {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.reserved, Ordering::AcqRel);
    }
}

pub struct PendingUpload {
    pub channel_id: ChannelId,
    pub transfer_id: u64,
    pub filename: String,
    pub mime: String,
    pub total_bytes: usize,
    pub expected_blake3: [u8; 32],
    pub buf: Vec<u8>,
    pub started_at: Instant,
    pub last_chunk_at: Instant,
    pub _mem_lease: UploadMemoryLease,
}

impl PendingUpload {
    pub fn is_expired(&self) -> bool {
        self.last_chunk_at.elapsed() > UPLOAD_IDLE_TIMEOUT
            || self.started_at.elapsed() > UPLOAD_HARD_CEILING
    }
}

async fn send_upload_failed(out_tx: &OutboundTx, transfer_id: u64, reason: impl Into<String>) {
    let _ = out_tx
        .send(ControlServerFrame::AttachmentUploadFailed {
            transfer_id,
            reason: reason.into(),
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_transfer_frame(
    frame: ControlClientFrame,
    user_profile: &UserProfile,
    state: &Arc<SharedState>,
    out_tx: &OutboundTx,
    pending_uploads: &mut HashMap<u64, PendingUpload>,
    bucket: &mut TokenBucket,
    download_tasks: &mut JoinSet<()>,
    download_semaphore: &Arc<Semaphore>,
) {
    match frame {
        ControlClientFrame::UploadAttachmentStart {
            channel_id,
            transfer_id,
            filename,
            mime,
            total_bytes,
            expected_blake3,
        } => {
            if !check_cost_with_error(
                bucket,
                1.5 + (total_bytes as f64 / (1024.0 * 1024.0)) * 0.5,
                state,
                user_profile.id,
                "upload attachment",
                out_tx,
                |reason| ControlServerFrame::AttachmentUploadFailed {
                    transfer_id,
                    reason,
                },
            )
            .await
            {
                return;
            }
            if total_bytes == 0 || total_bytes as usize > MAX_ATTACHMENT_BYTES + 64 {
                send_upload_failed(
                    out_tx,
                    transfer_id,
                    "Attachment size must be between 1 B and 8 MiB.",
                )
                .await;
                return;
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let allowed = tokio::task::spawn_blocking(move || {
                matches!(
                    st.storage.topology().get_channel(channel_id),
                    Ok(Some(ch)) if ch.allows_user(uid)
                )
            })
            .await
            .unwrap_or(false);

            if !allowed {
                send_upload_failed(
                    out_tx,
                    transfer_id,
                    "Not authorized to upload attachments to this channel.",
                )
                .await;
                return;
            }

            if !pending_uploads.contains_key(&transfer_id)
                && pending_uploads.len() >= MAX_CONCURRENT_UPLOADS_PER_CONN
            {
                send_upload_failed(
                    out_tx,
                    transfer_id,
                    "Maximum 2 concurrent attachment uploads allowed.",
                )
                .await;
                return;
            }

            pending_uploads.remove(&transfer_id);
            let mem_lease = match UploadMemoryLease::try_acquire(
                &state.global_upload_bytes_inflight,
                state.limits.max_global_upload_inflight_bytes,
                total_bytes as usize,
            ) {
                Ok(lease) => lease,
                Err(reason) => {
                    send_upload_failed(out_tx, transfer_id, reason).await;
                    return;
                }
            };

            let now = Instant::now();
            let initial_cap = (total_bytes as usize).min(ATTACHMENT_CHUNK_SIZE);
            pending_uploads.insert(
                transfer_id,
                PendingUpload {
                    channel_id,
                    transfer_id,
                    filename,
                    mime,
                    total_bytes: total_bytes as usize,
                    expected_blake3,
                    buf: Vec::with_capacity(initial_cap),
                    started_at: now,
                    last_chunk_at: now,
                    _mem_lease: mem_lease,
                },
            );
            let _ = out_tx
                .send(ControlServerFrame::AttachmentUploadReady { transfer_id })
                .await;
        }
        ControlClientFrame::UploadAttachmentChunk { transfer_id, data } => {
            // Total upload token budget was charged upfront in `UploadAttachmentStart` so active
            // chat traffic during an 8 MiB upload can never kill an authorized in-flight transfer.
            let Some(mut up) = pending_uploads.remove(&transfer_id) else {
                send_upload_failed(out_tx, transfer_id, "No active upload transfer.").await;
                return;
            };
            if up.transfer_id != transfer_id
                || data.is_empty()
                || up.buf.len().saturating_add(data.len()) > up.total_bytes
            {
                send_upload_failed(out_tx, transfer_id, "Invalid attachment chunk.").await;
                return;
            }
            up.last_chunk_at = Instant::now();
            up.buf.extend_from_slice(&data);
            if up.buf.len() == up.total_bytes {
                let st = Arc::clone(state);
                let uid = user_profile.id;
                let res = tokio::task::spawn_blocking(move || {
                    let _lease = up._mem_lease;
                    st.storage.blobs().store_blob(
                        up.channel_id,
                        uid,
                        &up.filename,
                        &up.mime,
                        up.expected_blake3,
                        &up.buf,
                    )
                })
                .await
                .map_err(|e| format!("Blob store worker error: {e}"));

                match res {
                    Ok(Ok(meta)) => {
                        let _ = out_tx
                            .send(ControlServerFrame::AttachmentUploaded { transfer_id, meta })
                            .await;
                    }
                    Ok(Err(e)) => {
                        send_upload_failed(out_tx, transfer_id, e.to_string()).await;
                    }
                    Err(e) => {
                        send_upload_failed(out_tx, transfer_id, e).await;
                    }
                }
            } else {
                pending_uploads.insert(transfer_id, up);
            }
        }
        ControlClientFrame::DownloadAttachment { hash } => {
            if !bucket.allow_cost(BUCKET_CAP, BUCKET_REFILL, 3.0) {
                state.audit.record(
                    SecurityEventKind::ActionRateLimited,
                    format!(
                        "Rate limited UID {} on download attachment",
                        user_profile.id
                    ),
                );
                let _ = out_tx
                    .send(ControlServerFrame::AttachmentDownloadFailed {
                        hash,
                        reason: "Download request rate limited; retry shortly.".into(),
                    })
                    .await;
                return;
            }
            let Ok(dl_permit) = Arc::clone(download_semaphore).try_acquire_owned() else {
                let _ = out_tx
                    .send(ControlServerFrame::AttachmentDownloadFailed {
                        hash,
                        reason: "Maximum 2 concurrent attachment downloads allowed.".into(),
                    })
                    .await;
                return;
            };

            let st = Arc::clone(state);
            let uid = user_profile.id;
            let tx = out_tx.clone();
            download_tasks.spawn(async move {
                let _permit = dl_permit;
                let res = tokio::task::spawn_blocking(move || {
                    st.storage.blobs().open_blob_for_streaming_user(&hash, uid)
                })
                .await
                .map_err(|e| format!("Blob load worker error: {e}"));

                match res {
                    Ok(Ok((meta, std_file))) => {
                        if let Err(err) = tx
                            .send_bulk(ControlServerFrame::AttachmentDownloadStart {
                                hash,
                                total_bytes: meta.size_bytes,
                            })
                            .await
                        {
                            let _ = tx
                                .send_non_evicting(ControlServerFrame::AttachmentDownloadFailed {
                                    hash,
                                    reason: err,
                                })
                                .await;
                            return;
                        }
                        let mut file = tokio::fs::File::from_std(std_file);
                        let mut chunk_buf = vec![0u8; ATTACHMENT_DOWNLOAD_CHUNK_SIZE];
                        let mut hasher = blake3::Hasher::new();
                        let mut stream_ok = true;
                        loop {
                            match file.read(&mut chunk_buf).await {
                                Ok(0) => break,
                                Ok(n) => {
                                    hasher.update(&chunk_buf[..n]);
                                    if let Err(err) = tx
                                        .send_bulk(ControlServerFrame::AttachmentDownloadChunk {
                                            hash,
                                            data: chunk_buf[..n].to_vec(),
                                        })
                                        .await
                                    {
                                        let _ = tx
                                            .send_non_evicting(
                                                ControlServerFrame::AttachmentDownloadFailed {
                                                    hash,
                                                    reason: err,
                                                },
                                            )
                                            .await;
                                        stream_ok = false;
                                        break;
                                    }
                                }
                                Err(e) => {
                                    let _ = tx
                                        .send_non_evicting(
                                            ControlServerFrame::AttachmentDownloadFailed {
                                                hash,
                                                reason: format!(
                                                    "Failed reading attachment chunk: {e}"
                                                ),
                                            },
                                        )
                                        .await;
                                    stream_ok = false;
                                    break;
                                }
                            }
                        }
                        if stream_ok {
                            if *hasher.finalize().as_bytes() != hash {
                                let _ = tx
                                    .send_non_evicting(
                                        ControlServerFrame::AttachmentDownloadFailed {
                                            hash,
                                            reason: "Attachment blob integrity check failed."
                                                .into(),
                                        },
                                    )
                                    .await;
                            } else if let Err(err) = tx
                                .send_bulk(ControlServerFrame::AttachmentDownloadEnd { hash })
                                .await
                            {
                                let _ = tx
                                    .send_non_evicting(
                                        ControlServerFrame::AttachmentDownloadFailed {
                                            hash,
                                            reason: err,
                                        },
                                    )
                                    .await;
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        let _ = tx
                            .send_non_evicting(ControlServerFrame::AttachmentDownloadFailed {
                                hash,
                                reason: e.to_string(),
                            })
                            .await;
                    }
                    Err(e) => {
                        let _ = tx
                            .send_non_evicting(ControlServerFrame::AttachmentDownloadFailed {
                                hash,
                                reason: e,
                            })
                            .await;
                    }
                }
            });
        }
        _ => {}
    }
}

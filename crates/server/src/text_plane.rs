use crate::audit::SecurityEventKind;
use crate::rate_limit::TokenBucket;
use crate::rooms::{OutboundTx, SharedState};
use crate::storage::repo::epochs::EpochCasOutcome;
use cescord_proto::{
    ATTACHMENT_CHUNK_SIZE, ATTACHMENT_DOWNLOAD_CHUNK_SIZE, ActionErrorScope, ChannelId,
    ControlClientFrame, ControlServerFrame, MAX_ATTACHMENT_BYTES, UserProfile,
};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const BUCKET_CAP: f64 = 40.0;
const BUCKET_REFILL: f64 = 15.0;
const MAX_HISTORY_MESSAGES_BYTES: usize = 1_536 * 1024;
const MAX_HISTORY_EPOCHS_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONCURRENT_UPLOADS_PER_CONN: usize = 2;

fn bound_messages_for_wire(
    messages: &mut Vec<cescord_proto::EncryptedChatMessage>,
    max_bytes: usize,
) {
    if messages.len() <= 1 {
        return;
    }
    let mut total = 0usize;
    let mut keep_from = messages.len();
    for (idx, m) in messages.iter().enumerate().rev() {
        let est = match &m.payload {
            cescord_proto::MessageBody::E2ee(e) => 3648 + e.ciphertext.len(),
            cescord_proto::MessageBody::SystemNotice(s) => 224 + s.len(),
        };
        if idx < messages.len() - 1 && total.saturating_add(est) > max_bytes {
            break;
        }
        total = total.saturating_add(est);
        keep_from = idx;
    }
    if keep_from > 0 {
        messages.drain(..keep_from);
    }
}

fn load_bounded_history_with_epochs(
    storage: &crate::storage::ServerStorage,
    channel_id: ChannelId,
    before_message_id: Option<u64>,
    limit: usize,
) -> Result<
    (
        Vec<cescord_proto::SignedGroupEpoch>,
        Vec<cescord_proto::EncryptedChatMessage>,
    ),
    String,
> {
    let mut messages = storage
        .messages()
        .load_messages(channel_id, before_message_id, limit)
        .unwrap_or_default();
    bound_messages_for_wire(&mut messages, MAX_HISTORY_MESSAGES_BYTES);
    let mut needed_epochs: BTreeSet<u64> = messages
        .iter()
        .filter_map(|m| match &m.payload {
            cescord_proto::MessageBody::E2ee(env) => Some(env.epoch),
            cescord_proto::MessageBody::SystemNotice(_) => None,
        })
        .collect();
    if before_message_id.is_none()
        && let Ok(Some(latest)) = storage.epochs().latest_channel_epoch(channel_id)
    {
        needed_epochs.insert(latest.proposal.new_epoch);
    }
    let epochs = storage
        .epochs()
        .load_specific_epochs_byte_bounded(channel_id, &needed_epochs, MAX_HISTORY_EPOCHS_BYTES)
        .unwrap_or_default();
    Ok((epochs, messages))
}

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
                    "Batas memori unggahan aktif global server penuh; coba lagi beberapa detik."
                        .into(),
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
    pub _mem_lease: UploadMemoryLease,
}

async fn check_cost_with_error<F>(
    bucket: &mut TokenBucket,
    cost: f64,
    state: &SharedState,
    user_id: u64,
    action: &str,
    out_tx: &OutboundTx,
    make_frame: F,
) -> bool
where
    F: FnOnce(String) -> ControlServerFrame,
{
    if bucket.allow_cost(BUCKET_CAP, BUCKET_REFILL, cost) {
        return true;
    }
    state.audit.record(
        SecurityEventKind::ActionRateLimited,
        format!("Rate limited UID {user_id} on {action}"),
    );
    let _ = out_tx
        .send(make_frame(format!(
            "Permintaan '{action}' terlalu cepat, silakan tunggu sebentar."
        )))
        .await;
    false
}

async fn check_cost(
    bucket: &mut TokenBucket,
    cost: f64,
    state: &SharedState,
    user_id: u64,
    action: &str,
    out_tx: &OutboundTx,
) -> bool {
    check_cost_with_error(
        bucket,
        cost,
        state,
        user_id,
        action,
        out_tx,
        ControlServerFrame::ActionError,
    )
    .await
}

async fn send_upload_failed(out_tx: &OutboundTx, transfer_id: u64, reason: impl Into<String>) {
    let _ = out_tx
        .send(ControlServerFrame::AttachmentUploadFailed {
            transfer_id,
            reason: reason.into(),
        })
        .await;
}

/// Handles Text Plane, Hash-Chained Group Epochs, & Channel-Scoped Encrypted Attachment Blobs.
#[allow(clippy::too_many_arguments)]
pub async fn handle_text_plane_frame(
    frame: ControlClientFrame,
    user_profile: &UserProfile,
    state: &Arc<SharedState>,
    out_tx: &OutboundTx,
    pending_uploads: &mut HashMap<u64, PendingUpload>,
    bucket: &mut TokenBucket,
    download_tasks: &mut JoinSet<()>,
    download_semaphore: &Arc<Semaphore>,
) -> Result<(), Box<ControlClientFrame>> {
    pending_uploads.retain(|_, u| u.started_at.elapsed() <= Duration::from_secs(60));

    match frame {
        ControlClientFrame::SendMessage {
            channel_id,
            envelope,
            blob_hashes,
        } => {
            if !check_cost(bucket, 1.0, state, user_profile.id, "kirim pesan", out_tx).await {
                return Ok(());
            }
            let st = Arc::clone(state);
            let prof = user_profile.clone();
            let res = tokio::task::spawn_blocking(move || {
                st.storage.messages().add_encrypted_message(
                    channel_id,
                    &prof,
                    envelope,
                    blob_hashes,
                )
            })
            .await
            .map_err(|e| format!("DB worker error: {e}"));

            match res {
                Ok(Ok((ch, msg))) => {
                    state
                        .broadcast_for_channel(&ch, ControlServerFrame::MessageAdded(msg))
                        .await;
                }
                Ok(Err(e)) | Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::EditMessage {
            channel_id,
            message_id,
            envelope,
        } => {
            if !check_cost(bucket, 1.0, state, user_profile.id, "edit pesan", out_tx).await {
                return Ok(());
            }
            let st = Arc::clone(state);
            let prof = user_profile.clone();
            let env_clone = envelope.clone();
            let res = tokio::task::spawn_blocking(move || {
                st.storage
                    .messages()
                    .edit_encrypted_message(channel_id, message_id, &prof, env_clone)
            })
            .await
            .map_err(|e| format!("DB worker error: {e}"));

            match res {
                Ok(Ok((ch, edited_at_ms))) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ControlServerFrame::MessageEdited {
                                channel_id,
                                message_id,
                                edited_at_ms,
                                envelope,
                            },
                        )
                        .await;
                }
                Ok(Err(e)) | Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::TogglePinMessage {
            channel_id,
            message_id,
        } => {
            if !check_cost(bucket, 1.0, state, user_profile.id, "pin pesan", out_tx).await {
                return Ok(());
            }
            let st = Arc::clone(state);
            let prof = user_profile.clone();
            let res = tokio::task::spawn_blocking(move || {
                st.storage
                    .messages()
                    .toggle_pin_message(channel_id, message_id, &prof)
            })
            .await
            .map_err(|e| format!("DB worker error: {e}"));

            match res {
                Ok(Ok((ch, pinned))) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ControlServerFrame::MessagePinned {
                                channel_id,
                                message_id,
                                pinned,
                            },
                        )
                        .await;
                }
                Ok(Err(e)) | Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::DeleteMessage {
            channel_id,
            message_id,
        } => {
            if !check_cost(bucket, 1.0, state, user_profile.id, "hapus pesan", out_tx).await {
                return Ok(());
            }
            let st = Arc::clone(state);
            let prof = user_profile.clone();
            let res = tokio::task::spawn_blocking(move || {
                let (ch, deleted_blobs) = st
                    .storage
                    .messages()
                    .delete_message(channel_id, message_id, &prof)?;
                let _ = st.storage.blobs().delete_if_unreferenced(&deleted_blobs);
                Ok::<_, String>(ch)
            })
            .await
            .map_err(|e| format!("DB worker error: {e}"));

            match res {
                Ok(Ok(ch)) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ControlServerFrame::MessageDeleted {
                                channel_id,
                                message_id,
                            },
                        )
                        .await;
                }
                Ok(Err(e)) | Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::ToggleReaction {
            channel_id,
            message_id,
            kind,
        } => {
            if !check_cost(bucket, 0.5, state, user_profile.id, "reaksi", out_tx).await {
                return Ok(());
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let res = tokio::task::spawn_blocking(move || {
                st.storage
                    .messages()
                    .toggle_reaction(channel_id, message_id, uid, kind)
            })
            .await
            .map_err(|e| format!("DB worker error: {e}"));

            match res {
                Ok(Ok((ch, reactions))) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ControlServerFrame::ReactionUpdated {
                                channel_id,
                                message_id,
                                reactions,
                            },
                        )
                        .await;
                }
                Ok(Err(e)) | Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::TypingStart { channel_id } => {
            if !bucket.allow_cost(BUCKET_CAP, BUCKET_REFILL, 0.5) {
                return Ok(());
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let ch_opt =
                tokio::task::spawn_blocking(move || st.storage.topology().get_channel(channel_id))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .flatten();
            if let Some(ch) = ch_opt
                && ch.allows_user(uid)
            {
                state
                    .broadcast_for_channel(
                        &ch,
                        ControlServerFrame::UserTyping {
                            channel_id,
                            user_id: uid,
                            display_name: user_profile.display_name.clone(),
                        },
                    )
                    .await;
            }
            Ok(())
        }
        ControlClientFrame::OpenDm { peer_user_id } => {
            if !check_cost_with_error(
                bucket,
                2.0,
                state,
                user_profile.id,
                "buka DM",
                out_tx,
                |message| ControlServerFrame::ScopedActionError {
                    scope: ActionErrorScope::OpenDm,
                    message,
                },
            )
            .await
            {
                return Ok(());
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let res = tokio::task::spawn_blocking(move || {
                let (channel, newly_created) =
                    st.storage.topology().open_or_create_dm(uid, peer_user_id)?;
                let (epochs, messages) =
                    load_bounded_history_with_epochs(&st.storage, channel.id, None, 50)?;
                Ok::<_, String>((channel, newly_created, epochs, messages))
            })
            .await
            .map_err(|e| format!("DB worker error: {e}"));

            match res {
                Ok(Ok((channel, newly_created, epochs, messages))) => {
                    let requester_frame = ControlServerFrame::DmOpened {
                        channel: channel.clone(),
                        epochs,
                        messages,
                    };
                    state.send_to_user(user_profile.id, requester_frame).await;
                    if newly_created && peer_user_id != user_profile.id {
                        state
                            .send_to_user(
                                peer_user_id,
                                ControlServerFrame::DmOpened {
                                    channel,
                                    epochs: Vec::new(),
                                    messages: Vec::new(),
                                },
                            )
                            .await;
                    }
                }
                Ok(Err(message)) | Err(message) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::OpenDm,
                            message,
                        })
                        .await;
                }
            }
            Ok(())
        }
        ControlClientFrame::ProposeGroupEpoch(mut prop) => {
            let channel_id = prop.channel_id;
            if !check_cost_with_error(
                bucket,
                3.0,
                state,
                user_profile.id,
                "rotasi epoch",
                out_tx,
                |message| ControlServerFrame::ScopedActionError {
                    scope: ActionErrorScope::EpochProposal(channel_id),
                    message,
                },
            )
            .await
            {
                return Ok(());
            }
            prop.proposer_id = user_profile.id;
            let st = Arc::clone(state);
            let res = tokio::task::spawn_blocking(move || {
                let outcome = st.storage.epochs().propose_epoch_cas(prop)?;
                let ch = st.storage.topology().get_channel(channel_id)?;
                Ok::<_, String>((outcome, ch))
            })
            .await
            .map_err(|e| format!("DB worker error: {e}"));

            match res {
                Ok(Ok((EpochCasOutcome::Confirmed(signed), Some(ch)))) => {
                    state
                        .broadcast_for_channel(&ch, ControlServerFrame::GroupEpochConfirmed(signed))
                        .await;
                }
                Ok(Ok((EpochCasOutcome::Confirmed(_), None))) => {}
                Ok(Ok((EpochCasOutcome::Collision(active_epoch), _))) => {
                    state.audit.record(
                        SecurityEventKind::EpochCollision,
                        format!(
                            "Channel {channel_id} CAS collision by UID {}",
                            user_profile.id
                        ),
                    );
                    let _ = out_tx
                        .send(ControlServerFrame::EpochCollision {
                            channel_id,
                            active_epoch,
                        })
                        .await;
                }
                Ok(Ok((EpochCasOutcome::ChainMismatch(msg), _))) => {
                    state.audit.record(
                        SecurityEventKind::EquivocationRejected,
                        format!(
                            "Channel {channel_id} chain mismatch by UID {}: {msg}",
                            user_profile.id
                        ),
                    );
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::EpochProposal(channel_id),
                            message: msg,
                        })
                        .await;
                }
                Ok(Err(message)) | Err(message) => {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::EpochProposal(channel_id),
                            message,
                        })
                        .await;
                }
            }
            Ok(())
        }
        ControlClientFrame::RequestChannelEpochs {
            channel_id,
            from_epoch,
        } => {
            if !check_cost(bucket, 1.5, state, user_profile.id, "sinkron epoch", out_tx).await {
                return Ok(());
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let epochs_opt = tokio::task::spawn_blocking(move || {
                let ch = st
                    .storage
                    .topology()
                    .get_channel(channel_id)
                    .ok()
                    .flatten()?;
                if !ch.allows_user(uid) {
                    return None;
                }
                st.storage
                    .epochs()
                    .load_channel_epochs_byte_bounded(channel_id, from_epoch, 2 * 1024 * 1024, 64)
                    .ok()
            })
            .await
            .ok()
            .flatten();

            if let Some(epochs) = epochs_opt {
                let _ = out_tx
                    .send(ControlServerFrame::ChannelEpochs { channel_id, epochs })
                    .await;
            }
            Ok(())
        }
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
                4.0,
                state,
                user_profile.id,
                "upload lampiran",
                out_tx,
                |reason| ControlServerFrame::AttachmentUploadFailed {
                    transfer_id,
                    reason,
                },
            )
            .await
            {
                return Ok(());
            }
            if total_bytes == 0 || total_bytes as usize > MAX_ATTACHMENT_BYTES + 64 {
                send_upload_failed(out_tx, transfer_id, "Ukuran lampiran harus 1 B - 8 MiB.").await;
                return Ok(());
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
                    "Tidak punya akses upload lampiran ke channel ini.",
                )
                .await;
                return Ok(());
            }

            if !pending_uploads.contains_key(&transfer_id)
                && pending_uploads.len() >= MAX_CONCURRENT_UPLOADS_PER_CONN
            {
                send_upload_failed(
                    out_tx,
                    transfer_id,
                    "Maksimal 2 unggahan lampiran berjalan bersamaan.",
                )
                .await;
                return Ok(());
            }

            // Release any prior entry for the same `transfer_id` before reacquiring global memory quota.
            pending_uploads.remove(&transfer_id);
            let mem_lease = match UploadMemoryLease::try_acquire(
                &state.global_upload_bytes_inflight,
                state.limits.max_global_upload_inflight_bytes,
                total_bytes as usize,
            ) {
                Ok(lease) => lease,
                Err(reason) => {
                    send_upload_failed(out_tx, transfer_id, reason).await;
                    return Ok(());
                }
            };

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
                    started_at: Instant::now(),
                    _mem_lease: mem_lease,
                },
            );
            let _ = out_tx
                .send(ControlServerFrame::AttachmentUploadReady { transfer_id })
                .await;
            Ok(())
        }
        ControlClientFrame::UploadAttachmentChunk { transfer_id, data } => {
            if !check_cost_with_error(
                bucket,
                0.02,
                state,
                user_profile.id,
                "chunk lampiran",
                out_tx,
                |reason| ControlServerFrame::AttachmentUploadFailed {
                    transfer_id,
                    reason,
                },
            )
            .await
            {
                pending_uploads.remove(&transfer_id);
                return Ok(());
            }
            let Some(mut up) = pending_uploads.remove(&transfer_id) else {
                send_upload_failed(out_tx, transfer_id, "Tidak ada transfer aktif.").await;
                return Ok(());
            };
            if up.transfer_id != transfer_id
                || data.is_empty()
                || up.buf.len().saturating_add(data.len()) > up.total_bytes
            {
                send_upload_failed(out_tx, transfer_id, "Chunk lampiran tidak valid.").await;
                return Ok(());
            }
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
                    Ok(Err(e)) | Err(e) => {
                        send_upload_failed(out_tx, transfer_id, e).await;
                    }
                }
            } else {
                pending_uploads.insert(transfer_id, up);
            }
            Ok(())
        }
        ControlClientFrame::DownloadAttachment { hash } => {
            if !bucket.allow_cost(BUCKET_CAP, BUCKET_REFILL, 3.0) {
                state.audit.record(
                    SecurityEventKind::ActionRateLimited,
                    format!("Rate limited UID {} on unduh lampiran", user_profile.id),
                );
                let _ = out_tx
                    .send(ControlServerFrame::AttachmentDownloadFailed {
                        hash,
                        reason:
                            "Permintaan 'unduh lampiran' terlalu cepat, silakan tunggu sebentar."
                                .into(),
                    })
                    .await;
                return Ok(());
            }
            let Ok(dl_permit) = Arc::clone(download_semaphore).try_acquire_owned() else {
                let _ = out_tx
                    .send(ControlServerFrame::AttachmentDownloadFailed {
                        hash,
                        reason: "Maksimal 2 unduhan lampiran berjalan bersamaan.".into(),
                    })
                    .await;
                return Ok(());
            };

            // Offload single-pass BLAKE3 verification and 64 KiB chunked streaming onto a bounded per-connection task,
            // holding the concurrency permit until `AttachmentDownloadEnd` completes and never evicting on slow-queue backpressure.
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
                                                    "Gagal membaca chunk lampiran: {e}"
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
                                            reason: "Integritas blob lampiran di disk rusak."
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
                    Ok(Err(e)) | Err(e) => {
                        let _ = tx
                            .send_non_evicting(ControlServerFrame::AttachmentDownloadFailed {
                                hash,
                                reason: e,
                            })
                            .await;
                    }
                }
            });
            Ok(())
        }
        ControlClientFrame::LoadOlderMessages {
            channel_id,
            before_message_id,
            limit,
        } => {
            if !check_cost_with_error(
                bucket,
                1.5,
                state,
                user_profile.id,
                "riwayat pesan",
                out_tx,
                |message| ControlServerFrame::ScopedActionError {
                    scope: ActionErrorScope::HistoryLoad(channel_id),
                    message,
                },
            )
            .await
            {
                return Ok(());
            }
            let st = Arc::clone(state);
            let uid = user_profile.id;
            let loaded = tokio::task::spawn_blocking(move || {
                let ch = st
                    .storage
                    .topology()
                    .get_channel(channel_id)
                    .ok()
                    .flatten()?;
                if !ch.allows_user(uid) {
                    return None;
                }
                let bounded = (limit as usize).clamp(1, 100);
                load_bounded_history_with_epochs(
                    &st.storage,
                    channel_id,
                    Some(before_message_id),
                    bounded,
                )
                .ok()
            })
            .await
            .ok()
            .flatten();

            if let Some((epochs, messages)) = loaded {
                let _ = out_tx
                    .send(ControlServerFrame::OlderMessages {
                        channel_id,
                        epochs,
                        messages,
                    })
                    .await;
            }
            Ok(())
        }
        other => Err(Box::new(other)),
    }
}

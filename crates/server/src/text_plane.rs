use crate::rooms::SharedState;
use cescord_proto::{ControlClientFrame, ControlServerFrame, MAX_ATTACHMENT_BYTES, UserProfile};
use tokio::sync::mpsc;

pub struct PendingUpload {
    pub transfer_id: u64,
    pub filename: String,
    pub mime: String,
    pub total_bytes: usize,
    pub expected_blake3: [u8; 32],
    pub buf: Vec<u8>,
}

/// Handles all Text Plane, E2EE Group Epoch, & Encrypted Attachment Blob frames.
/// Returns `true` if handled, or `false` for connection/guild/voice control frames.
pub async fn handle_text_plane_frame(
    frame: ControlClientFrame,
    user_profile: &UserProfile,
    state: &SharedState,
    out_tx: &mpsc::Sender<ControlServerFrame>,
    pending_upload: &mut Option<PendingUpload>,
) -> Result<(), ControlClientFrame> {
    match frame {
        ControlClientFrame::SendMessage {
            channel_id,
            envelope,
        } => {
            match state
                .storage
                .messages()
                .add_encrypted_message(channel_id, user_profile, envelope)
            {
                Ok((ch, msg)) => {
                    state
                        .broadcast_for_channel(&ch, ControlServerFrame::MessageAdded(msg))
                        .await;
                }
                Err(e) => {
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
            match state.storage.messages().edit_encrypted_message(
                channel_id,
                message_id,
                user_profile,
                envelope.clone(),
            ) {
                Ok((ch, edited_at_ms)) => {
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
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::TogglePinMessage {
            channel_id,
            message_id,
        } => {
            match state
                .storage
                .messages()
                .toggle_pin_message(channel_id, message_id, user_profile)
            {
                Ok((ch, pinned)) => {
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
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::DeleteMessage {
            channel_id,
            message_id,
        } => {
            match state
                .storage
                .messages()
                .delete_message(channel_id, message_id, user_profile)
            {
                Ok(ch) => {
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
                Err(e) => {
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
            match state.storage.messages().toggle_reaction(
                channel_id,
                message_id,
                user_profile.id,
                kind,
            ) {
                Ok((ch, reactions)) => {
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
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::TypingStart { channel_id } => {
            if let Ok(Some(ch)) = state.storage.topology().get_channel(channel_id)
                && ch.allows_user(user_profile.id)
            {
                state
                    .broadcast_for_channel(
                        &ch,
                        ControlServerFrame::UserTyping {
                            channel_id,
                            user_id: user_profile.id,
                            display_name: user_profile.display_name.clone(),
                        },
                    )
                    .await;
            }
            Ok(())
        }
        ControlClientFrame::OpenDm { peer_user_id } => {
            match state
                .storage
                .topology()
                .open_or_create_dm(user_profile.id, peer_user_id)
            {
                Ok(channel) => {
                    let epochs = state
                        .storage
                        .epochs()
                        .load_channel_epochs(channel.id, 1)
                        .unwrap_or_default();
                    let messages = state
                        .storage
                        .messages()
                        .load_messages(channel.id, None, 50)
                        .unwrap_or_default();
                    let frame = ControlServerFrame::DmOpened {
                        channel,
                        epochs,
                        messages,
                    };
                    state.send_to_user(user_profile.id, frame.clone()).await;
                    state.send_to_user(peer_user_id, frame).await;
                }
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::ProposeGroupEpoch(mut prop) => {
            prop.proposer_id = user_profile.id;
            let channel_id = prop.channel_id;
            match state.storage.epochs().propose_epoch_cas(prop) {
                Ok(Ok(signed)) => {
                    if let Ok(Some(ch)) = state.storage.topology().get_channel(channel_id) {
                        state
                            .broadcast_for_channel(
                                &ch,
                                ControlServerFrame::GroupEpochConfirmed(signed),
                            )
                            .await;
                    }
                }
                Ok(Err(active_epoch)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::EpochCollision {
                            channel_id,
                            active_epoch,
                        })
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::RequestChannelEpochs {
            channel_id,
            from_epoch,
        } => {
            if let Ok(Some(ch)) = state.storage.topology().get_channel(channel_id)
                && ch.allows_user(user_profile.id)
                && let Ok(epochs) = state
                    .storage
                    .epochs()
                    .load_channel_epochs(channel_id, from_epoch)
            {
                let _ = out_tx
                    .send(ControlServerFrame::ChannelEpochs { channel_id, epochs })
                    .await;
            }
            Ok(())
        }
        ControlClientFrame::UploadAttachmentStart {
            transfer_id,
            filename,
            mime,
            total_bytes,
            expected_blake3,
        } => {
            if total_bytes as usize > MAX_ATTACHMENT_BYTES + 64 || total_bytes == 0 {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Ukuran lampiran harus 1 B - 8 MiB.".into(),
                    ))
                    .await;
                return Ok(());
            }
            *pending_upload = Some(PendingUpload {
                transfer_id,
                filename,
                mime,
                total_bytes: total_bytes as usize,
                expected_blake3,
                buf: Vec::with_capacity(total_bytes as usize),
            });
            let _ = out_tx
                .send(ControlServerFrame::AttachmentUploadReady { transfer_id })
                .await;
            Ok(())
        }
        ControlClientFrame::UploadAttachmentChunk { transfer_id, data } => {
            let Some(mut up) = pending_upload.take() else {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Tidak ada transfer aktif.".into(),
                    ))
                    .await;
                return Ok(());
            };
            if up.transfer_id != transfer_id || up.buf.len().saturating_add(data.len()) > up.total_bytes
            {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Chunk lampiran tidak valid.".into(),
                    ))
                    .await;
                return Ok(());
            }
            up.buf.extend_from_slice(&data);
            if up.buf.len() == up.total_bytes {
                match state.storage.blobs().store_blob(
                    &up.filename,
                    &up.mime,
                    up.expected_blake3,
                    &up.buf,
                ) {
                    Ok(meta) => {
                        let _ = out_tx
                            .send(ControlServerFrame::AttachmentUploaded { transfer_id, meta })
                            .await;
                    }
                    Err(e) => {
                        let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                    }
                }
            } else {
                *pending_upload = Some(up);
            }
            Ok(())
        }
        ControlClientFrame::DownloadAttachment { hash } => {
            match state.storage.blobs().load_blob(&hash) {
                Ok((meta, bytes)) => {
                    let _ = out_tx
                        .send(ControlServerFrame::AttachmentData {
                            hash,
                            filename: meta.filename,
                            mime: meta.mime,
                            bytes,
                        })
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                }
            }
            Ok(())
        }
        ControlClientFrame::LoadOlderMessages {
            channel_id,
            before_message_id,
            limit,
        } => {
            let allowed = matches!(
                state.storage.topology().get_channel(channel_id),
                Ok(Some(ch)) if ch.allows_user(user_profile.id)
            );
            if allowed {
                let bounded = (limit as usize).clamp(1, 100);
                let epochs = state
                    .storage
                    .epochs()
                    .load_channel_epochs(channel_id, 1)
                    .unwrap_or_default();
                if let Ok(messages) =
                    state
                        .storage
                        .messages()
                        .load_messages(channel_id, Some(before_message_id), bounded)
                {
                    let _ = out_tx
                        .send(ControlServerFrame::OlderMessages {
                            channel_id,
                            epochs,
                            messages,
                        })
                        .await;
                }
            }
            Ok(())
        }
        other => Err(other),
    }
}
